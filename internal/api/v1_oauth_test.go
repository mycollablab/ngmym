package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/oauth"
	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
)

// newOAuthServer is newServer with OAuth turned on. tlsSrv serves it over
// HTTPS (an identity provider must be https://).
func newOAuthServer(t *testing.T, tlsSrv bool, oidcClient *http.Client) (*httptest.Server, *store.Store, string) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := make([]byte, 32)
	rand.Read(key)
	box, err := secrets.New(key)
	if err != nil {
		t.Fatal(err)
	}
	setup, hash, _ := auth.NewToken("setup_")
	st.SetSetting(context.Background(), SetupTokenKey, hex.EncodeToString(hash))
	h := New(Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test",
		UI:    fstest.MapFS{"index.html": {Data: []byte("<html>ui</html>")}},
		Store: st, Box: box, OIDCClient: oidcClient,
		WriterStats: func() analytics.WriterStats { return analytics.WriterStats{} },
		IngestStats: func() ingest.Stats { return ingest.Stats{} },
		Retention:   func() time.Duration { return 72 * time.Hour },
	})
	srv := httptest.NewUnstartedServer(h)
	if tlsSrv {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv, st, setup
}

// adminOf completes setup and returns the administrator's browser.
func adminOf(t *testing.T, srv *httptest.Server, setup string) *client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: srv.URL, http: &http.Client{Jar: jar, Transport: srv.Client().Transport}, csrf: true}
	if code := c.do("POST", "/api/v1/setup", map[string]string{"token": setup, "email": "admin@example.com", "name": "Admin", "password": "correct horse battery"}, nil); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	return c
}

// userOf creates a user with roles and returns their browser.
func userOf(t *testing.T, admin *client, srv *httptest.Server, email string, roles, scope []string) *client {
	t.Helper()
	if code := admin.do("POST", "/api/v1/users", map[string]any{"email": email, "name": email, "password": "correct horse battery", "roles": roles, "scope": scope}, nil); code != 201 {
		t.Fatalf("create user %s: %d", email, code)
	}
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: srv.URL, http: &http.Client{Jar: jar, Transport: srv.Client().Transport}, csrf: true}
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": "correct horse battery"}, nil); code != 200 {
		t.Fatalf("login %s: %d", email, code)
	}
	return c
}

func bearer(t *testing.T, base, token string, transport http.RoundTripper) *client {
	return &client{t: t, base: base, http: &http.Client{Transport: transport}, token: token}
}

func addHost(t *testing.T, admin *client, domain string) {
	t.Helper()
	if code := admin.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{domain}, "upstreams": []map[string]any{{"host": "10.0.0.1", "port": 80}}}, nil); code != 201 {
		t.Fatalf("add host %s: %d", domain, code)
	}
}

func TestScopedAPITokens(t *testing.T) {
	srv, _, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	addHost(t, admin, "app.example.com")
	addHost(t, admin, "other.example.net")

	mk := func(c *client, body map[string]any) (string, int) {
		var out struct{ Token string }
		code := c.do("POST", "/api/v1/tokens", body, &out)
		return out.Token, code
	}
	tok, code := mk(admin, map[string]any{"name": "ci", "scopes": "hosts:read"})
	if code != 201 {
		t.Fatalf("create scoped token: %d", code)
	}
	c := bearer(t, srv.URL, tok, nil)
	var hosts []store.ProxyHost
	if code := c.do("GET", "/api/v1/proxy-hosts", nil, &hosts); code != 200 || len(hosts) != 2 {
		t.Fatalf("hosts:read can list hosts: %d %d", code, len(hosts))
	}
	for _, x := range []struct{ method, path string }{
		{"POST", "/api/v1/proxy-hosts"}, {"GET", "/api/v1/users"}, {"GET", "/api/v1/certificates"}, {"GET", "/api/analytics/summary"}, {"GET", "/api/v1/nginx/options"},
	} {
		if code := c.do(x.method, x.path, map[string]any{}, nil); code != 403 {
			t.Errorf("hosts:read token %s %s: %d, want 403", x.method, x.path, code)
		}
	}

	// A domain limit on top: only matching hosts are visible.
	tok, _ = mk(admin, map[string]any{"name": "app only", "scopes": "hosts:read hosts:write", "domains": []string{"*.example.com"}})
	c = bearer(t, srv.URL, tok, nil)
	if code := c.do("GET", "/api/v1/proxy-hosts", nil, &hosts); code != 200 || len(hosts) != 1 || hosts[0].Domains[0] != "app.example.com" {
		t.Fatalf("domain-limited token sees %d hosts (%d)", len(hosts), code)
	}
	if code := c.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"x.example.net"}, "upstreams": []map[string]any{{"host": "10.0.0.1", "port": 80}}}, nil); code != 403 {
		t.Errorf("domain-limited token created a host outside its domains: %d", code)
	}
	// Defaults touch every host: not for a domain-limited token.
	if code := c.do("PUT", "/api/v1/nginx/options", map[string]any{}, nil); code != 403 {
		t.Errorf("domain-limited token changed the defaults: %d", code)
	}

	// An admin token without the admin scope is not an administrator.
	tok, _ = mk(admin, map[string]any{"name": "no admin", "scopes": "hosts:write nginx:write"})
	if code := bearer(t, srv.URL, tok, nil).do("GET", "/api/v1/users", nil, nil); code != 403 {
		t.Errorf("admin's token without the admin scope listed users: %d", code)
	}

	// A user cannot grant what their roles do not allow; the old values still work.
	reader := userOf(t, admin, srv, "reader@example.com", []string{"config_read"}, nil)
	if _, code := mk(reader, map[string]any{"name": "x", "scopes": "hosts:write"}); code != 403 {
		t.Errorf("config_read user granted hosts:write: %d", code)
	}
	if _, code := mk(reader, map[string]any{"name": "x", "scopes": "openid"}); code != 400 {
		t.Errorf("openid on an API token: %d", code)
	}
	tok, code = mk(reader, map[string]any{"name": "legacy", "scopes": "write"})
	if code != 201 {
		t.Fatalf("legacy write token: %d", code)
	}
	// "write" from a reader is still only what the reader may do.
	if code := bearer(t, srv.URL, tok, nil).do("POST", "/api/v1/proxy-hosts", map[string]any{}, nil); code != 403 {
		t.Errorf("reader's write token could write: %d", code)
	}
	// An administrator's old "read" token keeps its old meaning: the read
	// routes, never administrator pages (those always needed a write
	// token), and no changes.
	tok, _ = mk(admin, map[string]any{"name": "legacy read", "scopes": "read"})
	old := bearer(t, srv.URL, tok, nil)
	if code := old.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 200 {
		t.Errorf("admin's read token on hosts: %d", code)
	}
	for _, x := range []struct{ method, path string }{{"GET", "/api/v1/users"}, {"POST", "/api/v1/proxy-hosts"}} {
		if code := old.do(x.method, x.path, map[string]any{}, nil); code != 403 {
			t.Errorf("admin's read token %s %s: %d, want 403", x.method, x.path, code)
		}
	}
	tok, _ = mk(reader, map[string]any{"name": "legacy", "scopes": "write"})
	// A token cannot create tokens.
	if _, code := mk(bearer(t, srv.URL, tok, nil), map[string]any{"name": "y", "scopes": "hosts:read"}); code != 403 {
		t.Errorf("a token created a token: %d", code)
	}
}

// pkce returns a verifier and its S256 challenge.
func pkce() (string, string) {
	b := make([]byte, 32)
	rand.Read(b)
	v := strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(hex.EncodeToString(b)), "=")
	return v, oauth.PKCEChallenge(v)
}

// authorizeCode runs the authorization endpoint and the consent screen as
// the browser user, and returns the redirect the application receives.
func authorizeCode(t *testing.T, user *client, params url.Values) *url.URL {
	t.Helper()
	noFollow := &http.Client{Jar: user.http.Jar, Transport: user.http.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(user.base + "/oauth/authorize?" + params.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 302 || !strings.HasPrefix(loc, "/#/authorize?req=") {
		t.Fatalf("authorize: %d %q", resp.StatusCode, loc)
	}
	req, _ := url.QueryUnescape(strings.TrimPrefix(loc, "/#/authorize?req="))
	var info struct {
		Client struct{ Name string }
		Scopes []struct {
			Name    string
			Granted bool
		}
	}
	if code := user.do("GET", "/api/v1/oauth/authorize?req="+url.QueryEscape(req), nil, &info); code != 200 || info.Client.Name == "" {
		t.Fatalf("consent info: %d %+v", code, info)
	}
	var ans struct{ Redirect string }
	if code := user.do("POST", "/api/v1/oauth/authorize", map[string]any{"req": req, "approve": true}, &ans); code != 200 {
		t.Fatalf("approve: %d", code)
	}
	u, _ := url.Parse(ans.Redirect)
	return u
}

func tokenRequest(t *testing.T, base string, transport http.RoundTripper, form url.Values, basicID, basicSecret string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		req.SetBasicAuth(url.QueryEscape(basicID), url.QueryEscape(basicSecret))
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestOAuthAuthorizationCode(t *testing.T) {
	srv, _, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	addHost(t, admin, "app.example.com")
	user := userOf(t, admin, srv, "alice@example.com", []string{"config_read"}, nil)

	var created struct {
		Client       store.OAuthClient
		ClientSecret string `json:"client_secret"`
	}
	if code := admin.do("POST", "/api/v1/oauth/clients", map[string]any{"name": "Dashboard app", "redirect_uris": []string{"https://app.example/cb"},
		"grants": []string{"authorization_code"}, "scopes": []string{"hosts:read", "hosts:write", "openid", "profile", "email", "offline_access"}}, &created); code != 201 {
		t.Fatalf("create public client: %d", code)
	}
	if created.ClientSecret != "" || created.Client.Confidential {
		t.Fatal("a public client got a secret")
	}
	cid := created.Client.ClientID

	// Errors that must not redirect: unknown client, unregistered redirect URI.
	for _, q := range []url.Values{{"client_id": {"nope"}}, {"client_id": {cid}, "redirect_uri": {"https://evil.example/cb"}}} {
		resp, _ := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Get(srv.URL + "/oauth/authorize?" + q.Encode())
		if resp.StatusCode != 400 {
			t.Errorf("authorize %v: %d, want 400 without a redirect", q, resp.StatusCode)
		}
		resp.Body.Close()
	}

	verifier, challenge := pkce()
	params := url.Values{"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {"https://app.example/cb"}, "state": {"xyz"},
		"scope": {"openid profile email offline_access hosts:read hosts:write"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "nonce": {"n-1"}}
	back := authorizeCode(t, user, params)
	code := back.Query().Get("code")
	if back.Host != "app.example" || back.Query().Get("state") != "xyz" || code == "" || back.Query().Get("iss") != srv.URL {
		t.Fatalf("redirect back: %s", back)
	}

	// Wrong verifier, then the right one; then the code is spent.
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {cid}, "code": {code}, "redirect_uri": {"https://app.example/cb"}, "code_verifier": {verifier + "x"}}
	if st, out := tokenRequest(t, srv.URL, nil, form, "", ""); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", st, out)
	}
	form.Set("code_verifier", verifier)
	st, tok := tokenRequest(t, srv.URL, nil, form, "", "")
	if st != 200 || tok["access_token"] == nil || tok["refresh_token"] == nil || tok["id_token"] == nil {
		t.Fatalf("token: %d %v", st, tok)
	}
	// hosts:write was asked for, but alice may only read: not granted.
	if !strings.Contains(tok["scope"].(string), "hosts:read") || strings.Contains(tok["scope"].(string), "hosts:write") {
		t.Errorf("scope: %v", tok["scope"])
	}
	if st, _ := tokenRequest(t, srv.URL, nil, form, "", ""); st != 400 {
		t.Errorf("code used twice: %d", st)
	}

	// The access token works for what it was given, and nothing else.
	app := bearer(t, srv.URL, tok["access_token"].(string), nil)
	if code := app.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 200 {
		t.Errorf("access token on hosts: %d", code)
	}
	if code := app.do("GET", "/api/v1/certificates", nil, nil); code != 403 {
		t.Errorf("access token on certificates: %d", code)
	}
	var info map[string]any
	if code := app.do("GET", "/oauth/userinfo", nil, &info); code != 200 || info["email"] != "alice@example.com" || info["sub"] == "" {
		t.Errorf("userinfo: %d %v", code, info)
	}

	// The id_token checks out with a standard OpenID Connect client.
	ctx := context.Background()
	prov, err := oidc.NewProvider(ctx, srv.URL)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	idt, err := prov.Verifier(&oidc.Config{ClientID: cid}).Verify(ctx, tok["id_token"].(string))
	if err != nil || idt.Nonce != "n-1" {
		t.Fatalf("id_token: %v %+v", err, idt)
	}

	// Refresh rotates; using the old refresh token again revokes the family.
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {cid}, "refresh_token": {tok["refresh_token"].(string)}}
	st, tok2 := tokenRequest(t, srv.URL, nil, refresh, "", "")
	if st != 200 || tok2["refresh_token"] == nil || tok2["refresh_token"] == tok["refresh_token"] {
		t.Fatalf("refresh: %d %v", st, tok2)
	}
	if st, _ := tokenRequest(t, srv.URL, nil, refresh, "", ""); st != 400 {
		t.Fatalf("old refresh token accepted again: %d", st)
	}
	if st, _ := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"refresh_token"}, "client_id": {cid}, "refresh_token": {tok2["refresh_token"].(string)}}, "", ""); st != 400 {
		t.Fatalf("the family survived a reuse: %d", st)
	}

	// The user can see and withdraw the consent.
	var consents []store.UserConsent
	if user.do("GET", "/api/v1/oauth/consents", nil, &consents); len(consents) != 1 || consents[0].ClientName != "Dashboard app" {
		t.Errorf("consents: %+v", consents)
	}

	// Disabling the client ends its tokens at once.
	created.Client.Enabled = false
	if code := admin.do("PUT", "/api/v1/oauth/clients/"+itoa(created.Client.ID), map[string]any{"name": "Dashboard app", "redirect_uris": []string{"https://app.example/cb"},
		"grants": []string{"authorization_code"}, "scopes": []string{"hosts:read"}, "enabled": false}, nil); code != 200 {
		t.Fatalf("disable client: %d", code)
	}
	if code := app.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 401 {
		t.Errorf("token of a disabled client: %d", code)
	}

	// PKCE is required.
	params.Del("code_challenge")
	created2 := struct{ Client store.OAuthClient }{}
	admin.do("POST", "/api/v1/oauth/clients", map[string]any{"name": "Other", "redirect_uris": []string{"http://localhost:8000/cb"}, "grants": []string{"authorization_code"}, "scopes": []string{"openid"}}, &created2)
	params.Set("client_id", created2.Client.ClientID)
	params.Set("redirect_uri", "http://localhost:8000/cb")
	resp, _ := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Get(srv.URL + "/oauth/authorize?" + params.Encode())
	if loc, _ := url.Parse(resp.Header.Get("Location")); resp.StatusCode != 302 || loc.Query().Get("error") != "invalid_request" {
		t.Errorf("authorize without PKCE: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// On a fresh server every list the Sign-in and OAuth page reads is an empty
// list, never null (the page maps over them).
func TestOAuthPageListsOnFreshServer(t *testing.T) {
	srv, _, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	for _, path := range []string{"/api/v1/auth/providers", "/api/v1/oauth/clients", "/api/v1/oauth/consents", "/api/v1/identities", "/api/v1/auth/identities", "/api/v1/auth/providers/public"} {
		var raw json.RawMessage
		if code := admin.do("GET", path, nil, &raw); code != 200 {
			t.Errorf("%s: %d", path, code)
		}
		if strings.Contains(string(raw), "null") {
			t.Errorf("%s has a null list: %s", path, raw)
		}
	}
}

func TestOAuthClientCredentials(t *testing.T) {
	srv, _, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	var created struct {
		Client       store.OAuthClient
		ClientSecret string `json:"client_secret"`
	}
	if code := admin.do("POST", "/api/v1/oauth/clients", map[string]any{"name": "Monitoring", "confidential": true,
		"grants": []string{"client_credentials"}, "scopes": []string{"nginx:read", "analytics:read"}}, &created); code != 201 || created.ClientSecret == "" {
		t.Fatalf("create confidential client: %d", code)
	}
	cid, secret := created.Client.ClientID, created.ClientSecret
	if st, out := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"client_credentials"}}, cid, "wrong"); st != 401 || out["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", st, out)
	}
	if st, _ := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"client_credentials"}, "scope": {"admin"}}, cid, secret); st != 400 {
		t.Fatalf("asked for a scope it was not given: %d", st)
	}
	st, tok := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"client_credentials"}, "scope": {"nginx:read"}}, cid, secret)
	if st != 200 || tok["refresh_token"] != nil {
		t.Fatalf("client credentials: %d %v", st, tok)
	}
	c := bearer(t, srv.URL, tok["access_token"].(string), nil)
	if code := c.do("GET", "/api/v1/nginx/options", nil, nil); code != 200 {
		t.Errorf("nginx:read client on options: %d", code)
	}
	for _, p := range []string{"/api/v1/proxy-hosts", "/api/v1/users", "/api/analytics/summary"} {
		if code := c.do("GET", p, nil, nil); code != 403 {
			t.Errorf("client on %s: %d, want 403", p, code)
		}
	}
	// Rotating the secret: the old one stops working.
	var rot struct {
		ClientSecret string `json:"client_secret"`
	}
	admin.do("POST", "/api/v1/oauth/clients/"+itoa(created.Client.ID)+"/secret", nil, &rot)
	if st, _ := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"client_credentials"}}, cid, secret); st != 401 {
		t.Errorf("old secret after rotation: %d", st)
	}
	if st, _ := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"client_credentials"}}, cid, rot.ClientSecret); st != 200 {
		t.Errorf("new secret: %d", st)
	}
	// Only administrators manage clients.
	reader := userOf(t, admin, srv, "r@example.com", []string{"config_read"}, nil)
	if code := reader.do("GET", "/api/v1/oauth/clients", nil, nil); code != 403 {
		t.Errorf("non-admin listed clients: %d", code)
	}
}

// TestSignInThroughProvider has one ngmym sign people in to another: the
// first is the identity provider (over TLS), the second the application.
func TestSignInThroughProvider(t *testing.T) {
	idpSrv, _, idpSetup := newOAuthServer(t, true, nil)
	idpAdmin := adminOf(t, idpSrv, idpSetup)
	alice := userOf(t, idpAdmin, idpSrv, "alice@corp.example", []string{"analytics"}, nil)

	appSrv, appStore, appSetup := newOAuthServer(t, false, idpSrv.Client())
	appAdmin := adminOf(t, appSrv, appSetup)

	var created struct {
		Client       store.OAuthClient
		ClientSecret string `json:"client_secret"`
	}
	callback := appSrv.URL + "/auth/oidc/corp/callback"
	if code := idpAdmin.do("POST", "/api/v1/oauth/clients", map[string]any{"name": "ngmym app", "confidential": true, "redirect_uris": []string{callback},
		"grants": []string{"authorization_code"}, "scopes": []string{"openid", "email", "profile"}}, &created); code != 201 {
		t.Fatalf("register the app at the provider: %d", code)
	}
	if code := appAdmin.do("PUT", "/api/v1/auth/providers", []map[string]any{{"id": "corp", "label": "Corp SSO", "issuer": idpSrv.URL,
		"client_id": created.Client.ClientID, "client_secret": created.ClientSecret, "enabled": true}}, nil); code != 200 {
		t.Fatalf("configure the provider: %d", code)
	}
	var public []map[string]string
	if (&client{t: t, base: appSrv.URL, http: http.DefaultClient}).do("GET", "/api/v1/auth/providers/public", nil, &public); len(public) != 1 || public[0]["label"] != "Corp SSO" {
		t.Fatalf("public providers: %v", public)
	}

	// signIn walks a fresh browser through the app, the provider (where
	// alice is signed in) and back, and returns the app's browser.
	signIn := func() (*client, string) {
		jar, _ := cookiejar.New(nil)
		b := &client{t: t, base: appSrv.URL, http: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, csrf: true}
		resp, err := b.http.Get(appSrv.URL + "/auth/oidc/corp/start")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		authURL, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != 302 || !strings.HasPrefix(authURL.String(), idpSrv.URL+"/oauth/authorize") {
			t.Fatalf("start: %d %s", resp.StatusCode, authURL)
		}
		back := authorizeCode(t, alice, authURL.Query())
		if !strings.HasPrefix(back.String(), callback) {
			t.Fatalf("provider sent the browser to %s", back)
		}
		resp, err = b.http.Get(back.String())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return b, resp.Header.Get("Location")
	}
	b, loc := signIn()
	if loc != "/#/" {
		t.Fatalf("callback went to %q", loc)
	}
	var me struct {
		store.User
		HasPassword bool `json:"has_password"`
	}
	if code := b.do("GET", "/api/v1/auth/me", nil, &me); code != 200 || me.Email != "alice@corp.example" || me.HasPassword || len(me.Roles) != 0 {
		t.Fatalf("me after the first sign-in: %d %+v", code, me)
	}
	// No roles until an administrator grants them.
	if code := b.do("GET", "/api/analytics/summary", nil, nil); code != 403 {
		t.Errorf("new account without roles reached analytics: %d", code)
	}
	firstID := me.ID
	// Signing in again finds the same account.
	b2, _ := signIn()
	b2.do("GET", "/api/v1/auth/me", nil, &me)
	if me.ID != firstID {
		t.Fatalf("second sign-in made another account: %d vs %d", me.ID, firstID)
	}
	// The only way in cannot be unlinked; with a password it can.
	ids, _ := appStore.ListIdentities(context.Background(), firstID)
	if len(ids) != 1 || ids[0].Provider != "corp" {
		t.Fatalf("identities: %+v", ids)
	}
	if code := b2.do("DELETE", "/api/v1/auth/identities/"+itoa(ids[0].ID), nil, nil); code != 409 {
		t.Errorf("unlinked the only way in: %d", code)
	}
	if code := b2.do("POST", "/api/v1/auth/password", map[string]string{"new_password": "another good passphrase"}, nil); code != 204 && code != 200 {
		t.Fatalf("first password for an external account: %d", code)
	}

	// An existing local account with the same email is never taken over.
	appStore.DeleteUser(context.Background(), firstID)
	userOf(t, appAdmin, appSrv, "alice@corp.example", []string{"analytics"}, nil)
	_, loc = signIn()
	if msg := signInMessageOf(t, appSrv.URL, loc); !strings.Contains(msg, "already exists") {
		t.Fatalf("sign-in onto an existing email: %q -> %q", loc, msg)
	}
	// The sign-in page only shows messages this server sealed.
	if msg := signInMessageOf(t, appSrv.URL, "/#/login?error=Your+session+expired.+Sign+in+at+evil.example"); strings.Contains(msg, "evil") {
		t.Fatalf("a forged sign-in message was shown: %q", msg)
	}
	// A forged callback (no flow cookie) is refused.
	resp, _ := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Get(callback + "?code=x&state=y")
	if !strings.HasPrefix(resp.Header.Get("Location"), "/#/login?error=") {
		t.Errorf("forged callback: %s", resp.Header.Get("Location"))
	}
	resp.Body.Close()
}

// signInMessageOf reads the message behind a /#/login?error= address.
func signInMessageOf(t *testing.T, base, loc string) string {
	t.Helper()
	v, ok := strings.CutPrefix(loc, "/#/login?error=")
	if !ok {
		t.Fatalf("not a sign-in error address: %q", loc)
	}
	sealed, _ := url.QueryUnescape(v)
	resp, err := http.Get(base + "/api/v1/auth/signin-error?e=" + url.QueryEscape(sealed))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct{ Message string }
	json.NewDecoder(resp.Body).Decode(&out)
	return out.Message
}
