package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/logbuf"
	"github.com/mycollablab/ngmym/internal/mcpsvc"
	"github.com/mycollablab/ngmym/internal/store"
)

const mcpHost = "mcp.example.test"

// hostAs sends requests with the MCP address's Host header, as nginx does.
type hostAs struct {
	host string
	rt   http.RoundTripper
}

func (h hostAs) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = h.host
	rt := h.rt
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(r)
}

// mcpToken publishes the MCP service, registers a client through the MCP
// address, and runs the authorization flow as the given user's browser.
func mcpToken(t *testing.T, srv *httptest.Server, st *store.Store, user *client) string {
	t.Helper()
	cert := int64(1)
	if err := st.SetMCPSite(context.Background(), store.MCPSite{Enabled: true, FQDN: mcpHost, Port: 443, CertificateID: &cert}); err != nil {
		t.Fatal(err)
	}
	viaMCP := &http.Client{Transport: hostAs{mcpHost, nil}}
	resp, err := viaMCP.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()
	if meta["issuer"] != "https://"+mcpHost || meta["registration_endpoint"] != "https://"+mcpHost+"/oauth/register" {
		t.Fatalf("metadata through the MCP address: %v", meta)
	}
	reg := `{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none"}`
	resp, err = viaMCP.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(reg))
	if err != nil {
		t.Fatal(err)
	}
	var client map[string]any
	json.NewDecoder(resp.Body).Decode(&client)
	resp.Body.Close()
	if resp.StatusCode != 201 || client["client_id"] == nil {
		t.Fatalf("register: %d %v", resp.StatusCode, client)
	}
	cid := client["client_id"].(string)
	verifier, challenge := pkce()
	// No scope (as many MCP clients do): the client's scopes; the resource
	// is the MCP address.
	back := authorizeCode(t, user, url.Values{"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {"https://claude.ai/api/mcp/auth_callback"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"s"}, "resource": {"https://" + mcpHost + "/mcp"}})
	st2, tok := tokenRequest(t, srv.URL, nil, url.Values{"grant_type": {"authorization_code"}, "client_id": {cid}, "code": {back.Query().Get("code")},
		"redirect_uri": {"https://claude.ai/api/mcp/auth_callback"}, "code_verifier": {verifier}, "resource": {"https://" + mcpHost + "/mcp"}}, "", "")
	if st2 != 200 || tok["refresh_token"] == nil {
		t.Fatalf("token: %d %v", st2, tok)
	}
	return tok["access_token"].(string)
}

// TestMCPConfidentialRegistration follows claude.ai: it registers with a
// secret (client_secret_post), asks for a scope ngmym does not know, and
// sends the secret in the token request.
func TestMCPConfidentialRegistration(t *testing.T) {
	srv, st, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	cert := int64(1)
	st.SetMCPSite(context.Background(), store.MCPSite{Enabled: true, FQDN: mcpHost, Port: 443, CertificateID: &cert})
	viaMCP := &http.Client{Transport: hostAs{mcpHost, nil}}
	reg := `{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"client_secret_post"}`
	resp, err := viaMCP.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(reg))
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	json.NewDecoder(resp.Body).Decode(&c)
	resp.Body.Close()
	if resp.StatusCode != 201 || c["client_secret"] == nil || c["token_endpoint_auth_method"] != "client_secret_post" {
		t.Fatalf("confidential registration: %d %v", resp.StatusCode, c)
	}
	cid, secret := c["client_id"].(string), c["client_secret"].(string)
	verifier, challenge := pkce()
	back := authorizeCode(t, admin, url.Values{"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {"https://claude.ai/api/mcp/auth_callback"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"s"}, "scope": {"claudeai hosts:read"},
		"resource": {"https://" + mcpHost + "/mcp"}})
	if back.Query().Get("code") == "" {
		t.Fatalf("authorize with an unknown scope: %s", back)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {cid}, "code": {back.Query().Get("code")},
		"redirect_uri": {"https://claude.ai/api/mcp/auth_callback"}, "code_verifier": {verifier}}
	if st2, _ := tokenRequest(t, srv.URL, nil, form, "", ""); st2 != 401 {
		t.Errorf("token without the secret: %d", st2)
	}
	form.Set("client_secret", secret)
	st2, tok := tokenRequest(t, srv.URL, nil, form, "", "")
	if st2 != 200 || tok["scope"] != "hosts:read" {
		t.Fatalf("token with client_secret_post: %d %v", st2, tok)
	}
	var me struct {
		MCP bool `json:"mcp"`
	}
	if bearer(t, srv.URL, tok["access_token"].(string), nil).do("GET", "/api/v1/auth/me", nil, &me); !me.MCP {
		t.Error("the token is not bound to the MCP address")
	}
	// Methods that need keys or certificates are refused.
	resp, _ = viaMCP.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"redirect_uris":["https://x.example/cb"],"token_endpoint_auth_method":"private_key_jwt"}`))
	if resp.StatusCode != 400 {
		t.Errorf("private_key_jwt registration: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestMCPTokens(t *testing.T) {
	srv, st, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	addHost(t, admin, "app.example.com")

	// Registration is closed while the MCP service is not published.
	resp, _ := http.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"redirect_uris":["https://x.example/cb"]}`))
	if resp.StatusCode != 404 {
		t.Errorf("registration without MCP: %d", resp.StatusCode)
	}
	resp.Body.Close()

	tok := mcpToken(t, srv, st, admin)
	c := bearer(t, srv.URL, tok, nil)
	var me struct {
		MCP    bool     `json:"mcp"`
		Scopes []string `json:"scopes"`
	}
	if code := c.do("GET", "/api/v1/auth/me", nil, &me); code != 200 || !me.MCP {
		t.Fatalf("me with an MCP token: %d %+v", code, me)
	}
	var hosts []store.ProxyHost
	if code := c.do("GET", "/api/v1/proxy-hosts", nil, &hosts); code != 200 || len(hosts) != 1 {
		t.Fatalf("MCP token lists hosts: %d", code)
	}
	if code := c.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"new.example.com"}, "upstreams": []map[string]any{{"host": "10.0.0.2", "port": 80}}}, nil); code != 201 {
		t.Errorf("MCP token creates a host: %d", code)
	}
	for _, x := range []struct{ method, path string }{
		{"DELETE", "/api/v1/proxy-hosts/" + itoa(hosts[0].ID)}, {"GET", "/api/v1/users"}, {"PUT", "/api/v1/nginx/options"},
		{"POST", "/api/v1/access-lists"}, {"GET", "/api/v1/streams"}, {"POST", "/api/v1/proxy-hosts/" + itoa(hosts[0].ID) + "/purge-cache"},
	} {
		if code := c.do(x.method, x.path, map[string]any{}, nil); code != 403 {
			t.Errorf("MCP token %s %s: %d, want 403", x.method, x.path, code)
		}
	}
	// An admin's ordinary token is not an MCP token.
	var plain struct{ Token string }
	admin.do("POST", "/api/v1/tokens", map[string]any{"name": "x", "scopes": "write"}, &plain)
	bearer(t, srv.URL, plain.Token, nil).do("GET", "/api/v1/auth/me", nil, &me)
	if me.MCP {
		t.Error("an API token counts as an MCP token")
	}
	// Turning the MCP service off ends its tokens.
	st.SetMCPSite(context.Background(), store.MCPSite{})
	if code := c.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 401 {
		t.Errorf("MCP token after the service was turned off: %d", code)
	}
}

// authHeader adds a bearer token to every request.
type authHeader struct{ token string }

func (a authHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+a.token)
	return http.DefaultTransport.RoundTrip(r)
}

func TestMCPService(t *testing.T) {
	srv, st, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	addHost(t, admin, "app.example.com")
	tok := mcpToken(t, srv, st, admin)

	svc := mcpsvc.New(mcpsvc.Options{API: srv.URL, PublicURL: "https://" + mcpHost + "/mcp", Version: "test"})
	mcpSrv := httptest.NewServer(svc.Handler())
	defer mcpSrv.Close()

	// Without a token: 401 pointing at the resource metadata.
	resp, _ := http.Post(mcpSrv.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("no token: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	resp.Body.Close()
	// An expired or unknown token: 401 as well (not 500), so clients refresh.
	req, _ := http.NewRequest("POST", mcpSrv.URL+"/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJFUzI1NiJ9.e30.c2ln")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("bad token: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	resp.Body.Close()
	resp, _ = http.Get(mcpSrv.URL + "/.well-known/oauth-protected-resource")
	var prm map[string]any
	json.NewDecoder(resp.Body).Decode(&prm)
	resp.Body.Close()
	if prm["resource"] != "https://"+mcpHost+"/mcp" {
		t.Fatalf("protected resource metadata: %v", prm)
	}

	ctx := context.Background()
	cl := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpSrv.URL + "/mcp", HTTPClient: &http.Client{Transport: authHeader{tok}}}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer sess.Close()
	tools, err := sess.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatalf("tools: %v %v", err, tools)
	}
	listing, _ := json.Marshal(tools)
	if len(listing) > 3000 {
		t.Errorf("the tool listing costs %d bytes; keep it small", len(listing))
	}
	call := func(tool string, args map[string]any) (string, bool) {
		t.Helper()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatalf("%s %v: %v", tool, args, err)
		}
		return res.Content[0].(*mcp.TextContent).Text, res.IsError
	}
	out, isErr := call("config", map[string]any{"action": "list"})
	if isErr || !strings.Contains(out, "app.example.com -> http://10.0.0.1:80") {
		t.Fatalf("list: %q", out)
	}
	newHost := map[string]any{"domains": []string{"shop.example.com"}, "upstreams": []map[string]any{{"host": "10.0.0.9", "port": 8080}}}
	if out, isErr = call("config", map[string]any{"action": "create", "host": newHost}); !isErr {
		t.Fatalf("the read-only config tool created a host: %q", out)
	}
	// Where traffic goes changes only with confirm (the user asked for it).
	if out, isErr = call("config_write", map[string]any{"action": "create", "host": newHost}); !isErr || !strings.Contains(out, "confirm") {
		t.Fatalf("create without confirm: %q", out)
	}
	out, isErr = call("config_write", map[string]any{"action": "create", "host": newHost, "confirm": true})
	if isErr || !strings.HasPrefix(out, "created host") {
		t.Fatalf("create: %q", out)
	}
	var hosts []store.ProxyHost
	admin.do("GET", "/api/v1/proxy-hosts", nil, &hosts)
	var shop store.ProxyHost
	for _, h := range hosts {
		if h.Domains[0] == "shop.example.com" {
			shop = h
		}
	}
	out, isErr = call("config_write", map[string]any{"action": "update", "id": shop.ID, "host": map[string]any{"options": map[string]any{"gzip": true}, "websockets": true}})
	if isErr || !strings.Contains(out, "updated") {
		t.Fatalf("update: %q", out)
	}
	if out, isErr = call("config_write", map[string]any{"action": "disable", "id": shop.ID}); isErr {
		t.Fatalf("disable: %q", out)
	}
	admin.do("GET", "/api/v1/proxy-hosts/"+itoa(shop.ID), nil, &shop)
	if shop.Enabled || !shop.Websockets || shop.Options.Gzip == nil || !*shop.Options.Gzip {
		t.Errorf("after update and disable: enabled %v websockets %v gzip %v", shop.Enabled, shop.Websockets, shop.Options.Gzip)
	}
	if out, isErr = call("config_write", map[string]any{"action": "delete", "id": shop.ID}); !isErr {
		t.Errorf("delete was not refused: %q", out)
	}
	out, _ = call("config", map[string]any{"action": "get", "id": shop.ID})
	if strings.Contains(out, "created_at") || strings.Contains(out, `"caching":false`) || !strings.Contains(out, "shop.example.com") {
		t.Errorf("get is not trimmed: %q", out)
	}
	if out, _ = call("config", map[string]any{"action": "schema"}); !strings.Contains(out, "upstreams") {
		t.Errorf("schema: %q", out)
	}
	// Analytics data is framed as untrusted (visitors choose paths and user agents).
	if out, isErr = call("analytics", map[string]any{"action": "query", "query": "{hosts{id domains}}"}); isErr || !strings.Contains(out, "<untrusted-data>") {
		t.Errorf("query result not framed: %q", out)
	}
	if out, _ = call("analytics", map[string]any{"action": "guide"}); !strings.Contains(out, "Dimension:") || !strings.Contains(out, "BLOCKED") {
		t.Errorf("guide lacks the enums from the schema: %q", out)
	}
}

func TestServiceLogAPI(t *testing.T) {
	buf := logbuf.New(100)
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	setup, hash, _ := auth.NewToken("setup_")
	st.SetSetting(context.Background(), SetupTokenKey, hex.EncodeToString(hash))
	log := slog.New(buf.Handler(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(New(Deps{Log: log, Version: "test", UI: fstest.MapFS{"index.html": {Data: []byte("x")}}, Store: st, ServiceLog: buf,
		WriterStats: func() analytics.WriterStats { return analytics.WriterStats{} }, IngestStats: func() ingest.Stats { return ingest.Stats{} },
		Retention: func() time.Duration { return time.Hour }}))
	defer srv.Close()
	admin := adminOf(t, srv, setup)
	log.Info("MCP service started", "source", "mcp", "pid", 42)
	log.Warn("something odd", "host", 3)

	var res logbuf.Result
	if code := admin.do("GET", "/api/v1/system/log?source=mcp", nil, &res); code != 200 || len(res.Lines) != 1 || res.Lines[0].Attrs["pid"] != "42" {
		t.Fatalf("mcp lines: %d %+v", code, res)
	}
	if admin.do("GET", "/api/v1/system/log?level=warn", nil, &res); len(res.Lines) != 1 || res.Lines[0].Msg != "something odd" {
		t.Errorf("warn lines: %+v", res.Lines)
	}
	for _, bad := range []string{"level=loud", "limit=0", "limit=99999999999999999999", "limit=5001", "after=-1"} {
		if code := admin.do("GET", "/api/v1/system/log?"+bad, nil, nil); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/system/log?format=text", nil)
	resp, err := admin.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "WARN  ngmym something odd") {
		t.Errorf("text download: %q", b)
	}
	// Administrators only, separate from the nginx logs.
	reader := userOf(t, admin, srv, "reader@example.com", []string{"config_read", "analytics"}, nil)
	if code := reader.do("GET", "/api/v1/system/log", nil, nil); code != 403 {
		t.Errorf("non-admin read the service log: %d", code)
	}
}

// TestMCPPermission: using the MCP service needs the mcp role (and so the
// mcp scope), granted per user.
func TestMCPPermission(t *testing.T) {
	srv, st, setup := newOAuthServer(t, false, nil)
	admin := adminOf(t, srv, setup)
	addHost(t, admin, "app.example.com")
	cert := int64(1)
	st.SetMCPSite(context.Background(), store.MCPSite{Enabled: true, FQDN: mcpHost, Port: 443, CertificateID: &cert})
	viaMCP := &http.Client{Transport: hostAs{mcpHost, nil}}
	resp, _ := viaMCP.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none"}`))
	var reg map[string]any
	json.NewDecoder(resp.Body).Decode(&reg)
	resp.Body.Close()
	cid := reg["client_id"].(string)
	if !strings.Contains(reg["scope"].(string), "mcp") {
		t.Fatalf("registered clients may not ask for mcp: %v", reg["scope"])
	}

	// A user without the mcp role cannot allow an assistant.
	dana := userOf(t, admin, srv, "dana@example.com", []string{"config_read", "analytics"}, nil)
	_, challenge := pkce()
	params := url.Values{"response_type": {"code"}, "client_id": {cid}, "redirect_uri": {"https://claude.ai/api/mcp/auth_callback"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {"https://" + mcpHost + "/mcp"}}
	noFollow := &http.Client{Jar: dana.http.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ = noFollow.Get(srv.URL + "/oauth/authorize?" + params.Encode())
	resp.Body.Close()
	req, _ := url.QueryUnescape(strings.TrimPrefix(resp.Header.Get("Location"), "/#/authorize?req="))
	var info struct {
		MCPDenied bool `json:"mcp_denied"`
	}
	dana.do("GET", "/api/v1/oauth/authorize?req="+url.QueryEscape(req), nil, &info)
	if !info.MCPDenied {
		t.Error("consent screen does not say the user may not use MCP")
	}
	if code := dana.do("POST", "/api/v1/oauth/authorize", map[string]any{"req": req, "approve": true}, nil); code != 403 {
		t.Errorf("user without the mcp role approved an assistant: %d", code)
	}

	// With the role it works (mcpToken signs in as the given user).
	var users []store.User
	admin.do("GET", "/api/v1/users", nil, &users)
	var danaID int64
	for _, u := range users {
		if u.Email == "dana@example.com" {
			danaID = u.ID
		}
	}
	if code := admin.do("PUT", "/api/v1/users/"+itoa(danaID), map[string]any{"roles": []string{"config_read", "analytics", "mcp"}, "scope": []string{"*"}}, nil); code != 200 {
		t.Fatalf("grant mcp: %d", code)
	}
	tok := mcpToken(t, srv, st, dana)
	c := bearer(t, srv.URL, tok, nil)
	if code := c.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 200 {
		t.Fatalf("MCP token of a user with the role: %d", code)
	}
	svc := mcpsvc.New(mcpsvc.Options{API: srv.URL, PublicURL: "https://" + mcpHost + "/mcp", Version: "test"})
	mcpSrv := httptest.NewServer(svc.Handler())
	defer mcpSrv.Close()
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	post := func() *http.Response {
		r, _ := http.NewRequest("POST", mcpSrv.URL+"/mcp", strings.NewReader(initReq))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := post(); resp.StatusCode != 200 {
		t.Fatalf("MCP service with the role: %d", resp.StatusCode)
	}

	// Taking the role away ends the token's use of MCP at once.
	admin.do("PUT", "/api/v1/users/"+itoa(danaID), map[string]any{"roles": []string{"config_read", "analytics"}, "scope": []string{"*"}}, nil)
	if code := c.do("GET", "/api/v1/proxy-hosts", nil, nil); code != 403 {
		t.Errorf("MCP token after the role was removed: %d", code)
	}
	svc2 := mcpsvc.New(mcpsvc.Options{API: srv.URL, PublicURL: "https://" + mcpHost + "/mcp", Version: "test"}) // no cached check
	mcpSrv.Config.Handler = svc2.Handler()
	if resp := post(); resp.StatusCode != 403 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "insufficient_scope") {
		t.Errorf("MCP service without the role: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}
