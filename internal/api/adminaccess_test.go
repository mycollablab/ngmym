package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/store"
)

// The access list that guards the admin interface cannot be turned into one
// that shuts out the administrator changing it, emptied, or deleted.
func TestAdminAccessListIsGuarded(t *testing.T) {
	inner, st, _ := newServer(t)
	ctx := context.Background()
	// As in production: requests arrive through nginx, which names the visitor.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.Config.Handler.ServeHTTP(w, r.WithContext(ThroughNginx(r.Context())))
	}))
	t.Cleanup(srv.Close)

	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	if err := st.SetAdminSite(ctx, store.AdminSite{FQDN: "ngmym.test", Port: 8443}); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureAdminAccess(ctx); err != nil {
		t.Fatal(err)
	}
	c := browser(t, srv.URL)
	c.ip = "192.168.7.20"
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}

	// The default shows up as an ordinary access list, and in the settings.
	var lists []store.AccessList
	c.do("GET", "/api/v1/access-lists", nil, &lists)
	if len(lists) != 1 || lists[0].Name != store.PrivateNetworksName {
		t.Fatalf("access lists: %+v", lists)
	}
	id := lists[0].ID
	var site adminSiteView
	c.do("GET", "/api/v1/admin-site", nil, &site)
	if site.Open || site.AccessListID == nil || *site.AccessListID != id || strings.Join(site.Allowed, " ") != "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7" {
		t.Fatalf("admin site: %+v", site)
	}

	path := "/api/v1/access-lists/" + jsonNumber(id)
	rules := func(cidrs ...string) map[string]any {
		out := []map[string]string{}
		for _, c := range cidrs {
			out = append(out, map[string]string{"action": "allow", "cidr": c})
		}
		return map[string]any{"name": store.PrivateNetworksName, "rules": out}
	}
	var fail struct{ Error string }
	// Dropping the network the administrator is on: refused, with the address named.
	if code := c.do("PUT", path, rules("10.0.0.0/8"), &fail); code != 409 || !strings.Contains(fail.Error, "192.168.7.20") {
		t.Errorf("locking oneself out: %d %q", code, fail.Error)
	}
	if code := c.do("PUT", path, rules(), nil); code != 409 && code != 400 {
		t.Errorf("emptying the list: %d", code)
	}
	if code := c.do("DELETE", path, nil, nil); code != 409 {
		t.Errorf("deleting the list: %d", code)
	}
	// Narrowing it to a network that still includes the administrator is fine,
	// and so is renaming it: the admin interface keeps following it.
	narrow := rules("192.168.7.0/24")
	narrow["name"] = "Management LAN"
	if code := c.do("PUT", path, narrow, nil); code != 200 {
		t.Fatalf("narrowing the list: %d", code)
	}
	c.do("GET", "/api/v1/admin-site", nil, &site)
	if len(site.Allowed) != 1 || site.Allowed[0] != "192.168.7.0/24" {
		t.Errorf("allowed after narrowing: %v", site.Allowed)
	}
	if a, _ := st.AdminSite(ctx); a.AccessListName != "Management LAN" {
		t.Errorf("the admin interface lost track of its renamed list: %+v", a)
	}
	// From the server itself nothing can lock anyone out: loopback always may.
	c.ip = "127.0.0.1"
	if code := c.do("PUT", path, rules("10.0.0.0/8"), nil); code != 200 {
		t.Errorf("a change made on the server itself: %d", code)
	}

	// A list the admin interface does not use is not guarded.
	c.ip = "192.168.7.20"
	if code := c.do("POST", "/api/v1/access-lists", map[string]any{"name": "Other", "rules": []map[string]string{{"action": "allow", "cidr": "10.9.0.0/16"}}}, nil); code != 201 {
		t.Fatalf("create: %d", code)
	}
	var other store.AccessList
	all, _ := st.ListAccessLists(ctx)
	for _, l := range all {
		if l.Name == "Other" {
			other = l
		}
	}
	if code := c.do("DELETE", "/api/v1/access-lists/"+jsonNumber(other.ID), nil, nil); code/100 != 2 {
		t.Errorf("deleting an unrelated list: %d", code)
	}

	// lockedOut itself, as the settings page uses it.
	req := httptest.NewRequest("PUT", "/api/v1/admin-site", nil)
	req.Header.Set("X-Real-IP", "8.8.4.4")
	req = req.WithContext(ThroughNginx(req.Context()))
	private := store.AdminRules(store.AdminSite{}, nil)
	if lockedOut(req, private) == "" {
		t.Error("a public address choosing private networks should be warned off")
	}
	if lockedOut(req, nil) != "" {
		t.Error("opening the interface locks nobody out")
	}
}
