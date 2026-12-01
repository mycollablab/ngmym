package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/store"
)

type client struct {
	t     *testing.T
	base  string
	http  *http.Client
	token string
	csrf  bool
	ip    string // sent as X-Real-IP, which counts only behind nginx
}

// do sends a request and decodes the JSON response into out (if not nil).
func (c *client) do(method, path string, body, out any) int {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, r)
	if c.csrf {
		req.Header.Set(csrfHeader, "ngmym")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.ip != "" {
		req.Header.Set("X-Real-IP", c.ip)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: bad JSON %q", method, path, raw)
		}
	}
	return resp.StatusCode
}

func newServer(t *testing.T) (*httptest.Server, *store.Store, string) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	setup, hash, _ := auth.NewToken("setup_")
	st.SetSetting(context.Background(), SetupTokenKey, hex.EncodeToString(hash))
	srv := httptest.NewServer(New(Deps{
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Version:     "test",
		UI:          fstest.MapFS{"index.html": {Data: []byte("<html>ui</html>")}},
		Store:       st,
		WriterStats: func() analytics.WriterStats { return analytics.WriterStats{RowsAppended: 5} },
		IngestStats: func() ingest.Stats { return ingest.Stats{} },
		Retention:   func() time.Duration { return time.Duration(st.RetentionHours(context.Background(), 72)) * time.Hour },
	}))
	t.Cleanup(srv.Close)
	return srv, st, setup
}

func browser(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: t, base: base, http: &http.Client{Jar: jar}, csrf: true}
}

func TestAuthFlow(t *testing.T) {
	srv, _, setup := newServer(t)
	anon := browser(t, srv.URL)

	// Public endpoints work, everything else needs a session.
	var health map[string]any
	if code := anon.do("GET", "/healthz", nil, &health); code != 200 || health["status"] != "ok" {
		t.Fatalf("healthz: %d %v", code, health)
	}
	for _, path := range []string{"/api/v1/proxy-hosts", "/api/analytics/summary", "/api/v1/auth/me", "/api/v1/users", "/api/v1/nginx/revisions"} {
		if code := anon.do("GET", path, nil, nil); code != 401 {
			t.Errorf("GET %s without a session: %d, want 401", path, code)
		}
	}
	var st map[string]bool
	anon.do("GET", "/api/v1/setup", nil, &st)
	if !st["needs_setup"] {
		t.Error("needs_setup should be true")
	}

	// Setup needs the right token and a decent password.
	creds := map[string]string{"token": "wrong", "email": "admin@example.com", "password": "correct horse battery"}
	if code := anon.do("POST", "/api/v1/setup", creds, nil); code != 403 {
		t.Errorf("setup with a wrong token: %d", code)
	}
	creds["token"], creds["password"] = setup, "short"
	if code := anon.do("POST", "/api/v1/setup", creds, nil); code != 400 {
		t.Errorf("setup with a weak password: %d", code)
	}
	creds["password"] = "correct horse battery"
	admin := browser(t, srv.URL)
	var me store.User
	if code := admin.do("POST", "/api/v1/setup", creds, &me); code != 200 || !me.IsAdmin {
		t.Fatalf("setup: %d %+v", code, me)
	}
	if code := anon.do("POST", "/api/v1/setup", creds, nil); code != 409 {
		t.Errorf("second setup: %d, want 409", code)
	}
	if code := admin.do("GET", "/api/v1/auth/me", nil, &me); code != 200 || me.Email != "admin@example.com" {
		t.Errorf("me after setup: %d %+v", code, me)
	}

	// CSRF: a cookie alone must not be enough to change anything.
	noHeader := &client{t: t, base: srv.URL, http: admin.http}
	if code := noHeader.do("POST", "/api/v1/auth/logout", nil, nil); code != 403 {
		t.Errorf("mutation without the CSRF header: %d, want 403", code)
	}
	if code := noHeader.do("GET", "/api/v1/auth/me", nil, nil); code != 200 {
		t.Errorf("read without the CSRF header: %d", code)
	}

	// A normal user cannot manage users.
	if code := admin.do("POST", "/api/v1/users", map[string]any{"email": "bob@example.com", "password": "bobs long password"}, nil); code != 201 {
		t.Fatalf("create user: %d", code)
	}
	bob := browser(t, srv.URL)
	if code := bob.do("POST", "/api/v1/auth/login", map[string]string{"email": "bob@example.com", "password": "bobs long password"}, nil); code != 200 {
		t.Fatalf("bob login: %d", code)
	}
	if code := bob.do("GET", "/api/v1/users", nil, nil); code != 403 {
		t.Errorf("non-admin listing users: %d, want 403", code)
	}

	// Tokens: the secret is returned once; a read token cannot write.
	var created struct {
		Token string `json:"token"`
	}
	if code := bob.do("POST", "/api/v1/tokens", map[string]any{"name": "ro"}, &created); code != 201 || !strings.HasPrefix(created.Token, "ngmym_") {
		t.Fatalf("create token: %d %+v", code, created)
	}
	ro := &client{t: t, base: srv.URL, http: http.DefaultClient, token: created.Token}
	if code := ro.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 200 {
		t.Errorf("read token GET: %d", code)
	}
	if code := ro.do("POST", "/api/v1/proxy-hosts", map[string]any{}, nil); code != 403 {
		t.Errorf("read token POST: %d, want 403", code)
	}
	bad := &client{t: t, base: srv.URL, http: http.DefaultClient, token: "ngmym_not-a-real-token"}
	if code := bad.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 401 {
		t.Errorf("unknown token: %d, want 401", code)
	}

	// Logout ends the session; wrong passwords get rate limited.
	if code := bob.do("POST", "/api/v1/auth/logout", nil, nil); code != 204 {
		t.Errorf("logout: %d", code)
	}
	if code := bob.do("GET", "/api/v1/auth/me", nil, nil); code != 401 {
		t.Errorf("me after logout: %d", code)
	}
	last := 0
	for range 6 {
		last = anon.do("POST", "/api/v1/auth/login", map[string]string{"email": "bob@example.com", "password": "wrong password!"}, nil)
	}
	if last != 429 {
		t.Errorf("sixth failed login: %d, want 429", last)
	}
	if code := anon.do("POST", "/api/v1/auth/login", map[string]string{"email": "bob@example.com", "password": "bobs long password"}, nil); code != 429 {
		t.Errorf("login while rate limited: %d, want 429", code)
	}
}

func TestProxyHostAPI(t *testing.T) {
	srv, st, _ := newServer(t)
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(context.Background(), "admin@example.com", "Admin", hash)
	c := browser(t, srv.URL)
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}

	var host hostResponse
	in := map[string]any{"domains": []string{"App.Example.com"}, "upstreams": []map[string]any{{"host": "10.0.0.5", "port": 8080}}}
	if code := c.do("POST", "/api/v1/proxy-hosts", in, &host); code != 201 {
		t.Fatalf("create: %d", code)
	}
	// Defaults applied, domain normalized, no apply result without nginx.
	if host.ID == 0 || host.Domains[0] != "app.example.com" || !host.Enabled || !host.Analytics || !host.HTTP2 || host.ForwardScheme != "http" || host.Apply != nil {
		t.Errorf("created host: %+v", host)
	}

	var errBody map[string]string
	if code := c.do("POST", "/api/v1/proxy-hosts", in, &errBody); code != 409 || !strings.Contains(errBody["error"], "app.example.com") {
		t.Errorf("duplicate domain: %d %v", code, errBody)
	}
	for name, bad := range map[string]map[string]any{
		"injection in domain":   {"domains": []string{"x.com; } server {"}, "upstreams": in["upstreams"]},
		"injection in upstream": {"domains": []string{"y.example.com"}, "upstreams": []map[string]any{{"host": "a;b", "port": 80}}},
		"unknown field":         {"domains": []string{"z.example.com"}, "upstreams": in["upstreams"], "is_admin": true},
		"unbalanced advanced":   {"domains": []string{"w.example.com"}, "upstreams": in["upstreams"], "advanced_config": "} evil {"},
		"unknown certificate":   {"domains": []string{"v.example.com"}, "upstreams": in["upstreams"], "certificate_id": 42},
	} {
		if code := c.do("POST", "/api/v1/proxy-hosts", bad, nil); code != 400 {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}

	in["websockets"] = true
	in["domains"] = []string{"app.example.com", "www.example.com"}
	if code := c.do("PUT", "/api/v1/proxy-hosts/1", in, &host); code != 200 || !host.Websockets || len(host.Domains) != 2 {
		t.Errorf("update: %d %+v", code, host)
	}
	if code := c.do("PUT", "/api/v1/proxy-hosts/999", in, nil); code != 409 && code != 404 {
		t.Errorf("update of a missing host: %d", code)
	}
	var list []store.ProxyHost
	if code := c.do("GET", "/api/v1/proxy-hosts", nil, &list); code != 200 || len(list) != 1 {
		t.Errorf("list: %d %+v", code, list)
	}
	if code := c.do("DELETE", "/api/v1/proxy-hosts/1", nil, nil); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code := c.do("GET", "/api/v1/proxy-hosts/1", nil, nil); code != 404 {
		t.Errorf("get after delete: %d", code)
	}

	// Settings feed the retention used everywhere else.
	if code := c.do("PUT", "/api/v1/settings", map[string]int{"analytics_retention_hours": 24}, nil); code != 200 {
		t.Errorf("settings: %d", code)
	}
	var settings struct {
		Hours   int  `json:"analytics_retention_hours"`
		Enabled bool `json:"analytics_enabled"`
	}
	c.do("GET", "/api/v1/settings", nil, &settings)
	if settings.Hours != 24 || !settings.Enabled {
		t.Errorf("settings read back: %v", settings)
	}
	if code := c.do("POST", "/api/v1/nginx/apply", nil, nil); code != 503 {
		t.Errorf("apply without nginx: %d, want 503", code)
	}
	// The UI is served for unknown paths; unknown API paths are JSON 404s.
	if code := c.do("GET", "/hosts/12", nil, nil); code != 200 {
		t.Errorf("SPA fallback: %d", code)
	}
	if code := c.do("GET", "/api/v1/nope", nil, &errBody); code != 404 {
		t.Errorf("unknown API path: %d", code)
	}
}

func TestMetrics(t *testing.T) {
	srv, st, _ := newServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	u, _ := st.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	token, tokenHash, _ := auth.NewToken(auth.TokenPrefix)
	st.CreateAPIToken(ctx, u.ID, "prometheus", tokenHash, "read", nil)
	st.SaveDeadHost(ctx, store.DeadHost{Enabled: true, Domains: []string{"gone.example.com"}})

	scrape := func(tok string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL+"/metrics", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := scrape(""); code != 401 {
		t.Errorf("metrics without a token: %d, want 401", code)
	}
	code, body := scrape(token)
	if code != 200 {
		t.Fatalf("metrics with a read token: %d", code)
	}
	for _, want := range []string{
		"# TYPE ngmym_build_info gauge\nngmym_build_info{version=\"test\"} 1\n",
		"# TYPE ngmym_writer_rows_appended_total counter\nngmym_writer_rows_appended_total 5\n",
		"ngmym_ingest_dropped_total{stage=\"receive\"} 0\nngmym_ingest_dropped_total{stage=\"parse\"} 0\n",
		"ngmym_hosts{kind=\"404\"} 1\n",
		"ngmym_certificates{status=\"valid\"} 0\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q\n%s", want, body)
		}
	}
	// Every metric name is declared exactly once, and every line is a
	// comment or "name[{labels}] value".
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if name, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name = strings.Fields(name)[0]
			if seen[name] {
				t.Errorf("metric %s is declared twice", name)
			}
			seen[name] = true
		} else if !strings.HasPrefix(line, "# HELP ") && len(strings.Fields(line)) < 2 {
			t.Errorf("malformed line %q", line)
		}
	}
}

// Raw nginx configuration and error pages are for administrators only; a
// normal user keeps full use of everything else.
func TestNonAdminCannotReachRawNginxConfig(t *testing.T) {
	srv, st, _ := newServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	st.CreateUser(ctx, "bob@example.com", "Bob", hash, false)
	login := func(email string) *client {
		c := browser(t, srv.URL)
		if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": "correct horse battery"}, nil); code != 200 {
			t.Fatalf("login %s: %d", email, code)
		}
		return c
	}
	admin, bob := login("admin@example.com"), login("bob@example.com")
	up := []map[string]any{{"host": "10.0.0.5", "port": 80}}
	var errBody map[string]string

	// Bob can create a plain host, but not one with raw configuration,
	// neither on the host nor on a location.
	if code := bob.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"plain.example.com"}, "upstreams": up}, nil); code != 201 {
		t.Fatalf("non-admin plain host: %d", code)
	}
	for name, body := range map[string]map[string]any{
		"host":     {"domains": []string{"a.example.com"}, "upstreams": up, "advanced_config": "access_log /etc/cron.d/x ngmym_json;"},
		"location": {"domains": []string{"b.example.com"}, "upstreams": up, "locations": []map[string]any{{"match": "/x", "advanced_config": "root /;"}}},
	} {
		if code := bob.do("POST", "/api/v1/proxy-hosts", body, &errBody); code != 403 || !strings.Contains(errBody["error"], "administrators") {
			t.Errorf("non-admin raw config on %s: %d %v", name, code, errBody)
		}
	}
	if code := bob.do("POST", "/api/v1/redirection-hosts", map[string]any{"domains": []string{"r.example.com"}, "forward_domain": "x.example.com", "advanced_config": "root /;"}, nil); code != 403 {
		t.Errorf("non-admin raw config on a redirection host: %d", code)
	}

	// The admin sets raw configuration. Bob can still edit that host's other
	// settings, as long as the raw part is sent back unchanged.
	var host hostResponse
	withRaw := map[string]any{"domains": []string{"raw.example.com"}, "upstreams": up, "advanced_config": "client_max_body_size 5m;"}
	if code := admin.do("POST", "/api/v1/proxy-hosts", withRaw, &host); code != 201 {
		t.Fatalf("admin raw config: %d", code)
	}
	path := fmt.Sprintf("/api/v1/proxy-hosts/%d", host.ID)
	withRaw["websockets"] = true
	if code := bob.do("PUT", path, withRaw, nil); code != 200 {
		t.Errorf("non-admin editing other fields of a host with raw config: %d", code)
	}
	withRaw["advanced_config"] = "client_max_body_size 5m; root /;"
	if code := bob.do("PUT", path, withRaw, nil); code != 403 {
		t.Errorf("non-admin changing raw config: %d", code)
	}
	delete(withRaw, "advanced_config")
	if code := bob.do("PUT", path, withRaw, nil); code != 403 {
		t.Errorf("non-admin removing raw config: %d", code)
	}

	// Error pages: HTML served from every proxied site.
	if code := bob.do("PUT", "/api/v1/error-pages/404", map[string]string{"body": "<script>x</script>"}, nil); code != 403 {
		t.Errorf("non-admin error page: %d", code)
	}
	if code := admin.do("PUT", "/api/v1/error-pages/404", map[string]string{"body": "<h1>gone</h1>"}, nil); code != 200 {
		t.Errorf("admin error page: %d", code)
	}
	if code := bob.do("DELETE", "/api/v1/error-pages/404", nil, nil); code != 403 {
		t.Errorf("non-admin deleting an error page: %d", code)
	}

	// nginx's error text is kept from non-admins.
	st.SaveRevision(ctx, 7, "h", "failed_test", "nginx: [emerg] ... in /root/secret:1", 0)
	var revs []store.Revision
	bob.do("GET", "/api/v1/nginx/revisions", nil, &revs)
	if len(revs) != 1 || revs[0].Error == nil || strings.Contains(*revs[0].Error, "secret") {
		t.Errorf("revision error shown to a non-admin: %+v", revs)
	}
	admin.do("GET", "/api/v1/nginx/revisions", nil, &revs)
	if !strings.Contains(*revs[0].Error, "secret") {
		t.Errorf("revision error hidden from the admin: %+v", revs)
	}
}

func TestSecurityHeadersAndLockout(t *testing.T) {
	srv, st, _ := newServer(t)
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(context.Background(), "admin@example.com", "Admin", hash)

	for _, path := range []string{"/", "/healthz", "/api/v1/setup", "/hosts/1"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		csp := resp.Header.Get("Content-Security-Policy")
		if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'self'") ||
			resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: security headers missing: %v", path, resp.Header)
		}
	}

	// Someone guessing an administrator's password from one address must
	// not lock the administrator out at another. (ngmym sees the client
	// address in X-Real-IP when it is reached through its own nginx.)
	// Only requests that came through nginx's socket may name the client
	// address; "direct" is the TCP listener, where any local program could
	// set the header.
	viaNginx := httptest.NewUnstartedServer(srv.Config.Handler)
	viaNginx.Config.BaseContext = func(net.Listener) context.Context { return ThroughNginx(context.Background()) }
	viaNginx.Start()
	t.Cleanup(viaNginx.Close)
	base := viaNginx.URL
	login := func(ip, password string) int {
		body, _ := json.Marshal(map[string]string{"email": "admin@example.com", "password": password})
		req, _ := http.NewRequest("POST", base+"/api/v1/auth/login", bytes.NewReader(body))
		req.Header.Set(csrfHeader, "ngmym")
		req.Header.Set("X-Real-IP", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	last := 0
	for range 8 {
		last = login("203.0.113.66", "a wrong guess")
	}
	if last != 429 {
		t.Errorf("the guessing address was not limited: %d", last)
	}
	if code := login("198.51.100.7", "correct horse battery"); code != 200 {
		t.Errorf("the real administrator was locked out by someone else's guesses: %d", code)
	}
	// On the direct listener the header is ignored, so changing it on every
	// attempt does not dodge the limit.
	base = srv.URL
	for i := range 8 {
		last = login(fmt.Sprintf("192.0.2.%d", i+1), "a wrong guess")
	}
	if last != 429 {
		t.Errorf("a local client dodged the login limit by sending X-Real-IP: %d", last)
	}
}

func TestRolesAndScopes(t *testing.T) {
	srv, st, _ := newServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	admin := browser(t, srv.URL)
	admin.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil)

	// The administrator creates users through the API.
	mk := func(email string, body map[string]any) *client {
		body["email"], body["password"] = email, "correct horse battery"
		var u store.User
		if code := admin.do("POST", "/api/v1/users", body, &u); code != 201 {
			t.Fatalf("create %s: %d", email, code)
		}
		c := browser(t, srv.URL)
		if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": "correct horse battery"}, nil); code != 200 {
			t.Fatalf("login %s: %d", email, code)
		}
		return c
	}
	reader := mk("reader@example.com", map[string]any{"roles": []string{"config_read"}})
	team := mk("team@example.com", map[string]any{"roles": []string{"config_write"}, "scope": []string{"*.team.example.com", "team.example.com"}})
	analyst := mk("analyst@example.com", map[string]any{"roles": []string{"analytics"}, "scope": []string{"all"}})

	var me store.User
	team.do("GET", "/api/v1/auth/me", nil, &me)
	if me.IsAdmin || len(me.Roles) != 1 || me.Roles[0] != "config_write" || len(me.Scope) != 2 {
		t.Errorf("stored access: %+v", me)
	}
	for name, body := range map[string]map[string]any{
		"unknown role": {"roles": []string{"root"}},
		"no role":      {"roles": []string{}},
		"bad scope":    {"roles": []string{"analytics"}, "scope": []string{"not a domain"}},
	} {
		body["email"], body["password"] = "x@example.com", "correct horse battery"
		if code := admin.do("POST", "/api/v1/users", body, nil); code != 400 {
			t.Errorf("creating a user with %s: %d", name, code)
		}
	}

	up := []map[string]any{{"host": "10.0.0.5", "port": 80}}
	host := func(domain string) map[string]any {
		return map[string]any{"domains": []string{domain}, "upstreams": up}
	}
	var outside, inside hostResponse
	if code := admin.do("POST", "/api/v1/proxy-hosts", host("shop.example.com"), &outside); code != 201 {
		t.Fatal(code)
	}

	// --- config_read: sees everything, changes nothing ---
	var list []store.ProxyHost
	if code := reader.do("GET", "/api/v1/proxy-hosts", nil, &list); code != 200 || len(list) != 1 {
		t.Errorf("reader list: %d %d hosts", code, len(list))
	}
	if code := reader.do("POST", "/api/v1/proxy-hosts", host("r.example.com"), nil); code != 403 {
		t.Errorf("reader creating a host: %d", code)
	}
	if code := reader.do("DELETE", fmt.Sprintf("/api/v1/proxy-hosts/%d", outside.ID), nil, nil); code != 403 {
		t.Errorf("reader deleting a host: %d", code)
	}
	if code := reader.do("GET", "/api/analytics/summary", nil, nil); code != 403 {
		t.Errorf("reader viewing analytics: %d", code)
	}

	// --- config_write limited to *.team.example.com ---
	if code := team.do("POST", "/api/v1/proxy-hosts", host("app.team.example.com"), &inside); code != 201 {
		t.Fatalf("scoped writer creating a host in scope: %d", code)
	}
	for name, body := range map[string]map[string]any{
		"outside the scope":        host("evil.example.com"),
		"parent of the scope":      host("example.com"),
		"look-alike suffix":        host("xteam.example.com"),
		"one domain in, one out":   {"domains": []string{"b.team.example.com", "shop2.example.com"}, "upstreams": up},
		"a wildcard above its own": host("*.example.com"),
	} {
		if code := team.do("POST", "/api/v1/proxy-hosts", body, nil); code != 403 {
			t.Errorf("scoped writer, %s: %d, want 403", name, code)
		}
	}
	if code := team.do("POST", "/api/v1/proxy-hosts", host("*.team.example.com"), nil); code != 201 {
		t.Errorf("scoped writer creating its own wildcard host: %d", code)
	}
	if code := team.do("POST", "/api/v1/proxy-hosts", host("team.example.com"), nil); code != 201 {
		t.Errorf("scoped writer creating the bare domain it was given: %d", code)
	}
	// It sees only its own hosts, and another host does not exist for it.
	team.do("GET", "/api/v1/proxy-hosts", nil, &list)
	if len(list) != 3 {
		t.Errorf("scoped writer sees %d hosts, want its 3", len(list))
	}
	other := fmt.Sprintf("/api/v1/proxy-hosts/%d", outside.ID)
	if code := team.do("GET", other, nil, nil); code != 404 {
		t.Errorf("scoped writer reading a host outside its scope: %d", code)
	}
	if code := team.do("PUT", other, host("app2.team.example.com"), nil); code != 404 {
		t.Errorf("scoped writer taking over a host outside its scope: %d", code)
	}
	if code := team.do("DELETE", other, nil, nil); code != 404 {
		t.Errorf("scoped writer deleting a host outside its scope: %d", code)
	}
	// It cannot move its own host out of the scope either.
	if code := team.do("PUT", fmt.Sprintf("/api/v1/proxy-hosts/%d", inside.ID), host("moved.example.com"), nil); code != 403 {
		t.Errorf("scoped writer moving a host out of scope: %d", code)
	}
	// Redirections and 404 hosts follow the same rule.
	if code := team.do("POST", "/api/v1/dead-hosts", map[string]any{"domains": []string{"old.team.example.com"}}, nil); code != 201 {
		t.Errorf("scoped writer, 404 host in scope: %d", code)
	}
	if code := team.do("POST", "/api/v1/redirection-hosts", map[string]any{"domains": []string{"r.example.com"}, "forward_domain": "x.example.org"}, nil); code != 403 {
		t.Errorf("scoped writer, redirection outside scope: %d", code)
	}
	admin.do("POST", "/api/v1/dead-hosts", map[string]any{"domains": []string{"gone.example.com"}}, nil)
	var dead []store.DeadHost
	team.do("GET", "/api/v1/dead-hosts", nil, &dead)
	if len(dead) != 1 || dead[0].Domains[0] != "old.team.example.com" {
		t.Errorf("scoped writer sees 404 hosts %+v", dead)
	}
	// Things that belong to no domain need an unlimited scope to change,
	// but can be read (an access list must be visible to be assigned).
	if code := team.do("POST", "/api/v1/access-lists", map[string]any{"name": "x", "rules": []map[string]string{{"action": "allow", "cidr": "all"}}}, nil); code != 403 {
		t.Errorf("scoped writer creating an access list: %d", code)
	}
	if code := team.do("GET", "/api/v1/access-lists", nil, nil); code != 200 {
		t.Errorf("scoped writer listing access lists: %d", code)
	}
	if code := team.do("POST", "/api/v1/nginx/revisions/1/rollback", nil, nil); code != 403 && code != 503 {
		t.Errorf("scoped writer rolling back: %d", code)
	}
	if code := team.do("GET", "/api/v1/users", nil, nil); code != 403 {
		t.Errorf("scoped writer listing users: %d", code)
	}

	// --- analytics only: no configuration at all, but their own account works ---
	if code := analyst.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 403 {
		t.Errorf("analyst viewing configuration: %d", code)
	}
	if code := analyst.do("POST", "/api/v1/tokens", map[string]any{"name": "mine"}, nil); code != 201 {
		t.Errorf("analyst creating their own token: %d", code)
	}
	if code := analyst.do("POST", "/api/v1/auth/password", map[string]string{"current_password": "correct horse battery", "new_password": "another long password"}, nil); code != 200 {
		t.Errorf("analyst changing their own password: %d", code)
	}

	// --- changing access ---
	var users []store.User
	admin.do("GET", "/api/v1/users", nil, &users)
	var readerID, adminID int64
	for _, u := range users {
		switch u.Email {
		case "reader@example.com":
			readerID = u.ID
		case "admin@example.com":
			adminID = u.ID
		}
	}
	if code := admin.do("PUT", fmt.Sprintf("/api/v1/users/%d", readerID), map[string]any{"roles": []string{"config_write", "analytics"}, "scope": []string{"*"}}, nil); code != 200 {
		t.Errorf("promoting a user: %d", code)
	}
	if code := reader.do("POST", "/api/v1/proxy-hosts", host("r.example.com"), nil); code != 201 {
		t.Errorf("the new role did not take effect on the existing session: %d", code)
	}
	if code := admin.do("PUT", fmt.Sprintf("/api/v1/users/%d", adminID), map[string]any{"roles": []string{"config_read"}}, nil); code != 409 {
		t.Errorf("demoting the last administrator: %d, want 409", code)
	}
	if code := team.do("PUT", fmt.Sprintf("/api/v1/users/%d", readerID), map[string]any{"is_admin": true}, nil); code != 403 {
		t.Errorf("a non-admin changing access: %d", code)
	}
}

func TestNginxOptionsAPI(t *testing.T) {
	srv, st, _ := newServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	admin := browser(t, srv.URL)
	admin.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil)
	mk := func(email string, body map[string]any) *client {
		body["email"], body["password"] = email, "correct horse battery"
		if code := admin.do("POST", "/api/v1/users", body, nil); code != 201 {
			t.Fatalf("create %s: %d", email, code)
		}
		c := browser(t, srv.URL)
		c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": "correct horse battery"}, nil)
		return c
	}
	reader := mk("reader@example.com", map[string]any{"roles": []string{"config_read"}})
	team := mk("team@example.com", map[string]any{"roles": []string{"config_write"}, "scope": []string{"*.team.example.com"}})

	// Defaults: empty at first, writable by an unscoped writer only.
	var o store.NginxOptions
	if code := reader.do("GET", "/api/v1/nginx/options", nil, &o); code != 200 || o.MaxBodyMB != nil {
		t.Fatalf("initial defaults: %d %+v", code, o)
	}
	body := map[string]any{"max_body_mb": 64, "gzip": true, "tls_profile": "modern", "hide_version": true}
	if code := reader.do("PUT", "/api/v1/nginx/options", body, nil); code != 403 {
		t.Errorf("read-only user changed the defaults: %d", code)
	}
	if code := team.do("PUT", "/api/v1/nginx/options", body, nil); code != 403 {
		t.Errorf("scoped user changed the server-wide defaults: %d", code)
	}
	for name, bad := range map[string]map[string]any{
		"range":    {"max_body_mb": -5},
		"per host": {"lb_method": "least_conn"},
		"profile":  {"tls_profile": "ssl3"},
	} {
		if code := admin.do("PUT", "/api/v1/nginx/options", bad, nil); code != 400 {
			t.Errorf("bad defaults (%s): %d", name, code)
		}
	}
	if code := admin.do("PUT", "/api/v1/nginx/options", body, nil); code != 200 {
		t.Fatalf("save defaults: %d", code)
	}
	if got := st.NginxDefaults(ctx); got.MaxBodyMB == nil || *got.MaxBodyMB != 64 || got.TLSProfile == nil || *got.TLSProfile != "modern" {
		t.Errorf("stored defaults: %+v", got)
	}

	// Host options: validated, stored, and within the user's scope.
	up := []map[string]any{{"host": "10.0.0.5", "port": 80}}
	var h hostResponse
	in := map[string]any{"domains": []string{"app.team.example.com"}, "upstreams": up, "caching": true,
		"options": map[string]any{"read_timeout_s": 300, "rate_limit_rps": 5, "cache_epoch": 77}}
	if code := team.do("POST", "/api/v1/proxy-hosts", in, &h); code != 201 {
		t.Fatalf("create with options: %d", code)
	}
	if h.Options.ReadTimeoutS == nil || *h.Options.ReadTimeoutS != 300 || h.Options.CacheEpoch != 0 {
		t.Errorf("saved options: %+v (the epoch is not the client's to set)", h.Options)
	}
	in["options"] = map[string]any{"tls_profile": "modern"}
	if code := team.do("POST", "/api/v1/proxy-hosts", in, nil); code != 400 {
		t.Errorf("server-wide option on a host: %d", code)
	}

	// Purge raises the epoch, and an ordinary save keeps it.
	path := fmt.Sprintf("/api/v1/proxy-hosts/%d", h.ID)
	if code := team.do("POST", path+"/purge-cache", nil, nil); code != 200 {
		t.Fatalf("purge: %d", code)
	}
	in["options"] = map[string]any{"read_timeout_s": 30}
	if code := team.do("PUT", path, in, &h); code != 200 || h.Options.CacheEpoch != 1 || *h.Options.ReadTimeoutS != 30 {
		t.Errorf("save after purge: %d %+v", code, h.Options)
	}
	if code := reader.do("POST", path+"/purge-cache", nil, nil); code != 403 {
		t.Errorf("read-only purge: %d", code)
	}
	var other hostResponse
	admin.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"shop.example.com"}, "upstreams": up, "caching": true}, &other)
	if code := team.do("POST", fmt.Sprintf("/api/v1/proxy-hosts/%d/purge-cache", other.ID), nil, nil); code != 404 {
		t.Errorf("purge outside the scope: %d", code)
	}
	admin.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"plain.example.com"}, "upstreams": up}, &other)
	if code := admin.do("POST", fmt.Sprintf("/api/v1/proxy-hosts/%d/purge-cache", other.ID), nil, nil); code != 400 {
		t.Errorf("purge on a host without caching: %d", code)
	}
}

func TestReviewRound2API(t *testing.T) {
	srv, st, _ := newServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	admin := browser(t, srv.URL)
	admin.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil)
	var team store.User
	body := map[string]any{"email": "team@example.com", "password": "correct horse battery", "roles": []string{"config_write"}, "scope": []string{"*.team.example.com"}}
	if code := admin.do("POST", "/api/v1/users", body, &team); code != 201 {
		t.Fatal(code)
	}
	login := func(password string) (*client, int) {
		c := browser(t, srv.URL)
		return c, c.do("POST", "/api/v1/auth/login", map[string]string{"email": "team@example.com", "password": password}, nil)
	}
	c, code := login("correct horse battery")
	if code != 200 {
		t.Fatal(code)
	}

	// A certificate for names outside the scope cannot be put on a host.
	foreign, err := st.CreateCustomCertificate(ctx, "shop", []string{"shop.example.com"}, 1, 2, "fp1")
	if err != nil {
		t.Fatal(err)
	}
	own, err := st.CreateCustomCertificate(ctx, "team", []string{"app.team.example.com"}, 1, 2, "fp2")
	if err != nil {
		t.Fatal(err)
	}
	up := []map[string]any{{"host": "10.0.0.5", "port": 80}}
	host := map[string]any{"domains": []string{"app.team.example.com"}, "upstreams": up, "certificate_id": foreign.ID}
	if code := c.do("POST", "/api/v1/proxy-hosts", host, nil); code != 403 {
		t.Errorf("host with a certificate outside the scope: %d", code)
	}
	for _, path := range []string{"/api/v1/redirection-hosts", "/api/v1/dead-hosts"} {
		in := map[string]any{"domains": []string{"old.team.example.com"}, "certificate_id": foreign.ID, "forward_domain": "app.team.example.com", "http_code": 301, "forward_scheme": "auto"}
		if strings.Contains(path, "dead") {
			in = map[string]any{"domains": []string{"gone.team.example.com"}, "certificate_id": foreign.ID}
		}
		if code := c.do("POST", path, in, nil); code != 403 {
			t.Errorf("%s with a certificate outside the scope: %d", path, code)
		}
	}
	host["certificate_id"] = own.ID
	var saved hostResponse
	if code := c.do("POST", "/api/v1/proxy-hosts", host, &saved); code != 201 {
		t.Fatalf("host with the team's own certificate: %d", code)
	}

	// The administrator sets a new password: the old one and the old session stop working.
	path := fmt.Sprintf("/api/v1/users/%d", team.ID)
	access := map[string]any{"roles": []string{"config_write"}, "scope": []string{"*.team.example.com"}}
	access["password"] = "short"
	if code := admin.do("PUT", path, access, nil); code != 400 {
		t.Errorf("a short password was accepted: %d", code)
	}
	access["password"] = "a brand new password"
	if code := admin.do("PUT", path, access, nil); code != 200 {
		t.Fatalf("password reset: %d", code)
	}
	if code := c.do("GET", "/api/v1/auth/me", nil, nil); code != 401 {
		t.Errorf("session survived a password reset: %d", code)
	}
	if _, code := login("correct horse battery"); code != 401 {
		t.Errorf("old password still works: %d", code)
	}
	c, code = login("a brand new password")
	if code != 200 {
		t.Fatalf("new password: %d", code)
	}
	// Disabling: sessions and tokens end, and signing in is refused.
	var tok struct{ Token string }
	if code := c.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": "read"}, &tok); code != 201 || tok.Token == "" {
		t.Fatalf("token: %d", code)
	}
	delete(access, "password")
	access["disabled"] = true
	if code := admin.do("PUT", path, access, nil); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if code := c.do("GET", "/api/v1/auth/me", nil, nil); code != 401 {
		t.Errorf("session of a disabled account: %d", code)
	}
	bearer := &client{t: t, base: srv.URL, http: http.DefaultClient, token: tok.Token}
	if code := bearer.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 401 {
		t.Errorf("API token of a disabled account: %d", code)
	}
	if _, code := login("a brand new password"); code != 401 {
		t.Errorf("a disabled account signed in: %d", code)
	}
	var me store.User
	admin.do("GET", "/api/v1/auth/me", nil, &me)
	self := map[string]any{"is_admin": true, "disabled": true}
	if code := admin.do("PUT", fmt.Sprintf("/api/v1/users/%d", me.ID), self, nil); code != 409 {
		t.Errorf("an administrator disabled their own account: %d", code)
	}
	// A user with history can be deleted.
	st.SaveRevision(ctx, 1, "h", "applied", "", team.ID)
	if code := admin.do("DELETE", path, nil, nil); code != 204 {
		t.Errorf("deleting a user who applied changes: %d", code)
	}
}

// A server without analytics: the analytics routes say so, everything else works.
func TestAnalyticsOff(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := httptest.NewServer(New(Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test", UI: fstest.MapFS{"index.html": {Data: []byte("<html>ui</html>")}}, Store: st,
		AnalyticsOff: "switched off for the test",
		WriterStats:  func() analytics.WriterStats { return analytics.WriterStats{} },
		IngestStats:  func() ingest.Stats { return ingest.Stats{} },
		Retention:    func() time.Duration { return 72 * time.Hour },
	}))
	t.Cleanup(srv.Close)
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateFirstUser(context.Background(), "admin@example.com", "Admin", hash)
	c := browser(t, srv.URL)
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil); code != 200 {
		t.Fatal(code)
	}
	var settings struct {
		Enabled bool   `json:"analytics_enabled"`
		Reason  string `json:"analytics_off_reason"`
	}
	if code := c.do("GET", "/api/v1/settings", nil, &settings); code != 200 || settings.Enabled || settings.Reason == "" {
		t.Errorf("settings: %d %+v", code, settings)
	}
	var e map[string]string
	for _, path := range []string{"/api/analytics/summary", "/api/analytics/requests", "/api/analytics/ingest"} {
		if code := c.do("GET", path, nil, &e); code != 404 || !strings.Contains(e["error"], "analytics are off") {
			t.Errorf("%s: %d %v", path, code, e)
		}
	}
	if code := c.do("POST", "/api/graphql", map[string]any{"query": "{ summary { requests } }"}, &e); code != 404 {
		t.Errorf("graphql: %d %v", code, e)
	}
	// The rest of the server is unaffected.
	if code := c.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"a.example.com"}, "upstreams": []map[string]any{{"host": "10.0.0.5", "port": 80}}}, nil); code != 201 {
		t.Errorf("creating a host: %d", code)
	}
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Errorf("healthz: %v %v", resp, err)
	}
	if resp != nil {
		resp.Body.Close()
	}
}
