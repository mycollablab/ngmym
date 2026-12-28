package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/mycollablab/ngmym/internal/store"
)

// Regression tests for the findings of the security review of December 2026.

// A token for one purpose (sign-in only, or analytics only) must not manage
// its user's credentials: tokens, linked accounts, consents, the password.
func TestNarrowTokensCannotManageAccount(t *testing.T) {
	srv, _, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	user := userOf(t, admin, srv, "alice@example.com", []string{"config_read", "analytics"}, nil)
	var tk struct {
		Token string
		Info  struct{ ID int64 }
	}
	if code := user.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": "hosts:read"}, &tk); code != 201 {
		t.Fatalf("token: %d", code)
	}
	var narrow struct{ Token string }
	if code := user.do("POST", "/api/v1/tokens", map[string]any{"name": "dash", "scopes": "analytics:read"}, &narrow); code != 201 {
		t.Fatalf("token: %d", code)
	}
	var created struct{ Client store.OAuthClient }
	if code := admin.do("POST", "/api/v1/oauth/clients", map[string]any{"name": "Sign-in app", "redirect_uris": []string{"https://app.example/cb"},
		"grants": []string{"authorization_code"}, "scopes": []string{"openid"}}, &created); code != 201 {
		t.Fatalf("client: %d", code)
	}
	v, ch := pkce()
	q := url.Values{"client_id": {created.Client.ClientID}, "redirect_uri": {"https://app.example/cb"}, "response_type": {"code"},
		"code_challenge": {ch}, "code_challenge_method": {"S256"}}

	// A client allowed only openid cannot get a refresh token.
	q.Set("scope", "openid offline_access")
	if loc := authorizeRedirect(t, user, q); !strings.Contains(loc, "error=invalid_scope") {
		t.Fatalf("offline_access for a client not allowed it: %s", loc)
	}
	q.Set("scope", "openid")
	u := authorizeCode(t, user, q)
	code, out := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"authorization_code"}, "client_id": {created.Client.ClientID},
		"code": {u.Query().Get("code")}, "redirect_uri": {"https://app.example/cb"}, "code_verifier": {v}}, "", "")
	if code != 200 || out["refresh_token"] != nil {
		t.Fatalf("token: %d %v", code, out)
	}
	for name, tok := range map[string]string{"openid-only OAuth token": out["access_token"].(string), "analytics-only API token": narrow.Token} {
		app := bearer(t, srv.URL, tok, nil)
		for _, rq := range []struct{ method, path string }{
			{"GET", "/api/v1/tokens"}, {"DELETE", "/api/v1/tokens/" + itoa(tk.Info.ID)}, {"POST", "/api/v1/tokens"},
			{"GET", "/api/v1/auth/identities"}, {"GET", "/api/v1/oauth/consents"}, {"POST", "/api/v1/auth/password"},
		} {
			if code := app.do(rq.method, rq.path, map[string]any{}, nil); code != http.StatusForbidden {
				t.Errorf("%s: %s %s = %d, want 403", name, rq.method, rq.path, code)
			}
		}
		if code := app.do("GET", "/api/v1/auth/me", nil, nil); code != 200 {
			t.Errorf("%s: /auth/me = %d", name, code)
		}
	}
	if code := bearer(t, srv.URL, tk.Token, nil).do("GET", "/api/v1/proxy-hosts", nil, nil); code != 200 {
		t.Errorf("the user's token stopped working: %d", code)
	}
}

// authorizeRedirect returns where the authorization endpoint sends a signed-in
// browser (an error goes straight back to the client).
func authorizeRedirect(t *testing.T, c *client, q url.Values) string {
	t.Helper()
	nf := &http.Client{Jar: c.http.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := nf.Get(c.base + "/oauth/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Location")
}

// A client acting for itself has no account: it must not see anyone's.
func TestClientCannotListIdentities(t *testing.T) {
	srv, st, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	userOf(t, admin, srv, "bob@example.com", []string{"config_read"}, nil)
	u, _ := st.UserByEmail(context.Background(), "bob@example.com")
	if err := st.LinkIdentity(context.Background(), u.ID, "corp", "sub-123", "bob@corp.example"); err != nil {
		t.Fatal(err)
	}
	var created struct {
		Client       store.OAuthClient
		ClientSecret string `json:"client_secret"`
	}
	admin.do("POST", "/api/v1/oauth/clients", map[string]any{"name": "Monitoring", "confidential": true,
		"grants": []string{"client_credentials"}, "scopes": []string{"analytics:read"}}, &created)
	_, tok := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"client_credentials"}}, created.Client.ClientID, created.ClientSecret)
	c := bearer(t, srv.URL, tok["access_token"].(string), nil)
	var out map[string]any
	if code := c.do("GET", "/api/v1/auth/identities", nil, &out); code != http.StatusForbidden {
		t.Fatalf("client listed identities: %d %v", code, out)
	}
}

// A client that registered itself must not turn the admin address into an
// open redirect: a bad request gets an error page, not a redirect.
func TestDynamicClientNoRedirectOnError(t *testing.T) {
	srv, st, _ := newOAuthServer(t, false, nil)
	cert := int64(1)
	if err := st.SetMCPSite(context.Background(), store.MCPSite{Enabled: true, FQDN: "mcp.example.com", Port: 443, CertificateID: &cert}); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"redirect_uris":["https://evil.example/phish"],"client_name":"Claude"}`))
	if err != nil {
		t.Fatal(err)
	}
	var reg map[string]any
	json.NewDecoder(resp.Body).Decode(&reg)
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	nf := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r2, err := nf.Get(srv.URL + "/oauth/authorize?client_id=" + reg["client_id"].(string) + "&response_type=x")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusBadRequest || r2.Header.Get("Location") != "" {
		t.Fatalf("authorize: %d Location=%s", r2.StatusCode, r2.Header.Get("Location"))
	}
}

// Taking the mcp role away ends an assistant's access, POST /api/graphql
// and token refresh included.
func TestMCPRoleRemovalEndsAccess(t *testing.T) {
	srv, st, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	addHost(t, admin, "app.example.com")
	dana := userOf(t, admin, srv, "dana@example.com", []string{"config_read", "analytics", "mcp"}, []string{"*"})
	tok := mcpToken(t, srv, st, dana)
	c := bearer(t, srv.URL, tok, nil)
	if code := c.do("POST", "/api/graphql", map[string]any{"query": "{hosts{id}}"}, nil); code != 200 {
		t.Fatalf("graphql with the role: %d", code)
	}
	u, _ := st.UserByEmail(context.Background(), "dana@example.com")
	admin.do("PUT", "/api/v1/users/"+itoa(u.ID), map[string]any{"roles": []string{"config_read", "analytics"}, "scope": []string{"*"}}, nil)
	if code := c.do("POST", "/api/graphql", map[string]any{"query": "{hosts{id}}"}, nil); code != http.StatusForbidden {
		t.Fatalf("POST /api/graphql after the mcp role was removed: %d", code)
	}
}

// Administrator rights cannot be confined to domains: a domain-limited
// credential never has them.
func TestAdminScopeDroppedWithDomainLimit(t *testing.T) {
	u := store.User{ID: 1, IsAdmin: true, Scope: []string{"*"}}
	id := newIdentity(u, "token", "", []string{ScopeAdmin, ScopeHostsWrite}, []string{"app.example.com"})
	if id.User.IsAdmin || id.has(ScopeAdmin) {
		t.Fatal("a domain-limited token kept administrator rights")
	}
	id = newIdentity(u, "token", "", []string{ScopeAdmin}, nil)
	if !id.User.IsAdmin {
		t.Fatal("an unlimited admin token lost its rights")
	}
}

// Analytics another node asks for run with the caller's own scopes and
// domain limit (they used to fail for everyone, see federate.go).
func TestAnalyticsAsKeepsLimits(t *testing.T) {
	s, _, _ := docsServer(t)
	st := s.Store
	s.AnalyticsOff = "off in this test" // past the checks, it answers 404 instead of querying
	u, err := st.CreateFirstUser(context.Background(), "a@example.com", "A", "x")
	if err != nil {
		t.Fatal(err)
	}
	full := callerOf(&identity{User: u, Kind: "session", scopes: roleScopes(u)})
	if code, body := s.AnalyticsAs(context.Background(), full, "GET", "/api/analytics/summary", nil); code != http.StatusNotFound {
		t.Fatalf("an administrator's session was refused: %s", body)
	}
	noAnalytics := callerOf(&identity{User: u, Kind: "token", scopes: map[string]bool{ScopeHostsRead: true}})
	if code, _ := s.AnalyticsAs(context.Background(), noAnalytics, "GET", "/api/analytics/summary", nil); code != http.StatusForbidden {
		t.Fatalf("a token without analytics:read got analytics from another node: %d", code)
	}
}

func TestLimitKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9": "203.0.113.9", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64", "2001:db8:1:2::ffff": "2001:db8:1:2::/64", "nginx": "nginx",
	} {
		if got := limitKey(in); got != want {
			t.Errorf("limitKey(%s) = %s, want %s", in, got, want)
		}
	}
}

// A user who may only edit some hosts cannot point one at this machine
// (ngmym's own listener, the nginx probe) or at link-local addresses such
// as the cloud metadata service. Administrators can.
func TestNonAdminCannotTargetLoopback(t *testing.T) {
	old := lookupTarget
	lookupTarget = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "sneaky.example.net" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
	}
	t.Cleanup(func() { lookupTarget = old })
	srv, _, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	user := userOf(t, admin, srv, "sam@example.com", []string{"config_write"}, []string{"*.scoped.com"})
	host := func(c *client, name, upstream string) int {
		return c.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{name},
			"upstreams": []map[string]any{{"host": upstream, "port": 8181}}}, nil)
	}
	for _, up := range []string{"127.0.0.1", "::1", "localhost", "169.254.169.254", "0.0.0.0", "::ffff:127.0.0.1", "sneaky.example.net"} {
		if code := host(user, "x.scoped.com", up); code != http.StatusForbidden {
			t.Errorf("upstream %s: %d, want 403", up, code)
		}
	}
	if code := host(user, "ok.scoped.com", "10.0.0.5"); code != 201 {
		t.Errorf("a private backend: %d", code)
	}
	if code := host(user, "ok2.scoped.com", "backend.example.net"); code != 201 {
		t.Errorf("a named backend: %d", code)
	}
	if code := host(admin, "local.example.com", "127.0.0.1"); code != 201 {
		t.Errorf("an administrator's loopback backend: %d", code)
	}
	// Host is ngmym's to set.
	if code := admin.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"h.example.com"},
		"upstreams": []map[string]any{{"host": "10.0.0.5", "port": 80}}, "headers": []map[string]any{{"name": "host", "value": "127.0.0.1:8181"}}}, nil); code != 400 {
		t.Errorf("a custom Host header: %d, want 400", code)
	}
}

// ngmym's TCP listener refuses what a proxy host forwarded to it.
func TestDirectOnly(t *testing.T) {
	h := DirectOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, c := range []struct {
		remote, host string
		want         int
	}{
		{"127.0.0.1:5000", "127.0.0.1:8181", 204},
		{"127.0.0.1:5000", "localhost:8181", 204},
		{"[::1]:5000", "[::1]:8181", 204},
		{"127.0.0.1:5000", "x.scoped.com", 403},
		{"192.0.2.7:5000", "ngmym.lan:8181", 204}, // a remote client of a listener opened on purpose
	} {
		r := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
		r.RemoteAddr, r.Host = c.remote, c.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s with Host %s: %d, want %d", c.remote, c.host, w.Code, c.want)
		}
	}
}
