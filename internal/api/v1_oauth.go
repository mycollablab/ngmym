package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/oauth"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

// ngmym as an OAuth 2.0 authorization server and OpenID Connect provider:
// discovery, the authorization endpoint (with a consent screen in the web
// interface), the token endpoint (authorization code with PKCE, refresh
// token, client credentials), userinfo, revocation and the key set; plus the
// administration of clients and a user's own consents.

const (
	authzPurpose = "oauth-authz-request"
	codePurpose  = "oauth-code"
	codeTTL      = time.Minute
	authzTTL     = 10 * time.Minute
	refreshTTL   = 30 * 24 * time.Hour
)

// issuer is the address ngmym is reached at: the admin interface's name
// when it is published through nginx, otherwise the address of the request.
func (s *server) issuer(r *http.Request) string {
	if m := s.Store.MCPSite(r.Context()); m.Published() {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if strings.EqualFold(host, m.FQDN) {
			return m.Origin()
		}
	}
	if a, ok := s.Store.AdminSite(r.Context()); ok && a.FQDN != "" {
		host := a.FQDN
		if net.ParseIP(host) != nil && strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if a.Port != 0 && a.Port != 443 {
			host += ":" + strconv.Itoa(a.Port)
		}
		return "https://" + host
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// mcpResource is the MCP address while the MCP service is published, "".
func (s *server) mcpResource(ctx context.Context) string {
	if m := s.Store.MCPSite(ctx); m.Published() {
		return m.URL()
	}
	return ""
}

// identifyAccessToken resolves an OAuth access token. A token whose client
// was disabled or deleted, or whose user was disabled, is refused at once,
// though it has not expired.
func (s *server) identifyAccessToken(ctx context.Context, tok string) (*identity, error) {
	if s.keys == nil {
		return nil, nil
	}
	var extra []string
	mcp := s.mcpResource(ctx)
	if mcp != "" {
		extra = append(extra, mcp)
	}
	std, ac, err := s.keys.ParseAccessToken(ctx, tok, s.Now(), extra...)
	if err != nil {
		return nil, nil
	}
	viaMCP := mcp != "" && slices.Contains([]string(std.Audience), mcp)
	c, err := s.Store.OAuthClient(ctx, ac.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !c.Enabled {
		return nil, nil
	}
	granted := strings.Fields(ac.Scope)
	if sub, ok := strings.CutPrefix(std.Subject, "client:"); ok {
		if sub != c.ClientID {
			return nil, nil
		}
		// The client acts for itself: what an administrator granted it.
		stand := store.User{ID: 0, Name: c.Name, Email: "client:" + c.ClientID, IsAdmin: true, Scope: []string{"*"}}
		id := newIdentity(stand, "client", c.ClientID, granted, ac.Domains)
		id.mcp = viaMCP
		return id, nil
	}
	sub, ok := strings.CutPrefix(std.Subject, "user:")
	uid, err := strconv.ParseInt(sub, 10, 64)
	if !ok || err != nil {
		return nil, nil
	}
	u, err := s.Store.UserByID(ctx, uid)
	if errors.Is(err, store.ErrNotFound) || err == nil && u.Disabled {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	id := newIdentity(u, "oauth", c.ClientID, granted, ac.Domains)
	id.mcp = viaMCP
	return id, nil
}

// cors lets browser applications on other sites call the OAuth endpoints.
// They take no cookies, so allowing any origin (without credentials) gives
// a page nothing it could not do with a token it already has.
func cors(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h(w, r)
	}
}

func (s *server) registerOAuth() {
	// Discovery (RFC 8414 and OpenID Connect Discovery), the same document.
	discovery := cors(func(w http.ResponseWriter, r *http.Request) {
		if s.keys == nil {
			writeError(w, http.StatusNotFound, "OAuth is not available on this server")
			return
		}
		iss := s.issuer(r)
		perm := []string{}
		for _, x := range PermissionScopes {
			perm = append(perm, x.Name)
		}
		for _, x := range IdentityScopes {
			perm = append(perm, x.Name)
		}
		doc := map[string]any{
			"issuer":                                         iss,
			"authorization_endpoint":                         iss + "/oauth/authorize",
			"token_endpoint":                                 iss + "/oauth/token",
			"userinfo_endpoint":                              iss + "/oauth/userinfo",
			"revocation_endpoint":                            iss + "/oauth/revoke",
			"jwks_uri":                                       iss + "/oauth/jwks",
			"scopes_supported":                               perm,
			"response_types_supported":                       []string{"code"},
			"response_modes_supported":                       []string{"query"},
			"grant_types_supported":                          []string{"authorization_code", "refresh_token", "client_credentials"},
			"code_challenge_methods_supported":               []string{"S256"},
			"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post", "none"},
			"revocation_endpoint_auth_methods_supported":     []string{"client_secret_basic", "client_secret_post", "none"},
			"subject_types_supported":                        []string{"public"},
			"id_token_signing_alg_values_supported":          []string{"ES256"},
			"claims_supported":                               []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name", "email"},
			"authorization_response_iss_parameter_supported": true,
		}
		if s.mcpResource(r.Context()) != "" {
			doc["registration_endpoint"] = iss + "/oauth/register"
		}
		writeJSON(w, http.StatusOK, doc)
	})
	s.mux.HandleFunc("GET /.well-known/oauth-authorization-server", discovery)
	s.mux.HandleFunc("GET /.well-known/openid-configuration", discovery)
	s.mux.HandleFunc("OPTIONS /.well-known/", discovery)

	s.mux.HandleFunc("GET /oauth/jwks", cors(func(w http.ResponseWriter, r *http.Request) {
		if s.keys == nil {
			writeError(w, http.StatusNotFound, "OAuth is not available on this server")
			return
		}
		set, err := s.keys.JWKS(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		writeJSON(w, http.StatusOK, set)
	}))

	s.mux.HandleFunc("GET /oauth/authorize", s.authorize)
	s.mux.HandleFunc("POST /oauth/token", cors(s.token))
	s.mux.HandleFunc("POST /oauth/revoke", cors(s.revoke))
	s.mux.HandleFunc("POST /oauth/register", cors(s.register))
	s.mux.HandleFunc("GET /oauth/userinfo", cors(s.userinfo))
	s.mux.HandleFunc("POST /oauth/userinfo", cors(s.userinfo))
	s.mux.HandleFunc("OPTIONS /oauth/", cors(func(http.ResponseWriter, *http.Request) {}))

	// The consent screen asks these (as the signed-in user).
	s.mux.Handle("GET /api/v1/oauth/authorize", s.guard(levelAuth, s.consentInfo))
	s.mux.Handle("POST /api/v1/oauth/authorize", s.guard(levelAuth, s.consentAnswer))

	// A user's own consents.
	s.mux.Handle("GET /api/v1/oauth/consents", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		cs, err := s.Store.ListConsents(r.Context(), id.User.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, cs)
	}))
	s.mux.Handle("DELETE /api/v1/oauth/consents/{client}", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if id.Kind != "session" {
			writeError(w, http.StatusForbidden, "only from a signed-in session")
			return
		}
		if err := s.Store.RevokeConsent(r.Context(), id.User.ID, r.PathValue("client")); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "revoke", "oauth_consent", 0, map[string]string{"client_id": r.PathValue("client")})
		w.WriteHeader(http.StatusNoContent)
	}))

	// What the scopes are, for the interface.
	s.mux.Handle("GET /api/v1/oauth/scopes", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		writeJSON(w, http.StatusOK, map[string]any{"permission": PermissionScopes, "identity": IdentityScopes, "mine": sortedScopes(roleScopes(id.User))})
	}))

	// Clients, for administrators.
	s.mux.Handle("GET /api/v1/oauth/clients", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		cs, err := s.Store.ListOAuthClients(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, cs)
	}))
	s.mux.Handle("POST /api/v1/oauth/clients", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) { s.saveClient(w, r, id, 0) }))
	s.mux.Handle("PUT /api/v1/oauth/clients/{id}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) { s.saveClient(w, r, id, pathID(r)) }))
	s.mux.Handle("POST /api/v1/oauth/clients/{id}/secret", s.guard(levelAdmin, s.rotateSecret))
	s.mux.Handle("DELETE /api/v1/oauth/clients/{id}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if err := s.Store.DeleteOAuthClient(r.Context(), pathID(r)); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "delete", "oauth_client", pathID(r), nil)
		w.WriteHeader(http.StatusNoContent)
	}))
}

// ---- authorization endpoint and consent ----

type authzRequest struct {
	ClientID    string `json:"c"`
	RedirectURI string `json:"r"`
	Scope       string `json:"s"`
	State       string `json:"st,omitempty"`
	Challenge   string `json:"pc"`
	Nonce       string `json:"n,omitempty"`
	Resource    string `json:"rs,omitempty"` // RFC 8707: the MCP address, or "" for ngmym's API
	Expires     int64  `json:"e"`
}

type authzCode struct {
	ID          string `json:"j"`
	ClientID    string `json:"c"`
	UserID      int64  `json:"u"`
	Scope       string `json:"s"`
	RedirectURI string `json:"r"`
	Challenge   string `json:"pc"`
	Nonce       string `json:"n,omitempty"`
	AuthTime    int64  `json:"at"`
	Resource    string `json:"rs,omitempty"`
	Expires     int64  `json:"e"`
	// Instance is the process that issued the code. Spent codes are only
	// remembered in memory, so a code is only redeemed there: not on
	// another node of a cluster, and not after a restart.
	Instance string `json:"i"`
}

// authorizeError sends the browser back to the client with an error, as
// RFC 6749 4.1.2.1 describes, once the redirect URI is known to be the
// client's own.
func (s *server) authorizeError(w http.ResponseWriter, r *http.Request, redirect, state, code, desc string) {
	s.Log.Warn("OAuth authorization refused", "client", r.URL.Query().Get("client_id"), "error", code, "reason", desc)
	u, _ := url.Parse(redirect)
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", s.issuer(r))
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// authorize checks the request and hands it, sealed, to the web interface,
// which signs the user in if needed and shows the consent screen.
func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	if s.keys == nil {
		http.Error(w, "OAuth is not available on this server", http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	c, err := s.Store.OAuthClient(r.Context(), q.Get("client_id"))
	if err != nil || !c.Enabled || !c.HasGrant("authorization_code") {
		s.Log.Warn("OAuth authorization refused", "client", q.Get("client_id"), "reason", "unknown or disabled client")
		http.Error(w, "unknown or disabled client, or it may not use the authorization code flow", http.StatusBadRequest)
		return
	}
	redirect := q.Get("redirect_uri")
	if redirect == "" && len(c.RedirectURIs) == 1 {
		redirect = c.RedirectURIs[0]
	}
	if !slices.Contains(c.RedirectURIs, redirect) {
		s.Log.Warn("OAuth authorization refused", "client", c.ClientID, "reason", "redirect_uri not registered", "redirect_uri", redirect)
		// Never redirect to an address the client did not register.
		http.Error(w, "redirect_uri is not registered for this client", http.StatusBadRequest)
		return
	}
	state := q.Get("state")
	// Before the user has seen anything, a bad request goes back to the
	// client only if an administrator created it. Anyone can register a
	// client through the MCP address, and an automatic redirect to its
	// address would make the admin domain an open redirect (RFC 9700 4.11.2).
	fail := func(code, desc string) {
		if c.Dynamic {
			s.Log.Warn("OAuth authorization refused", "client", c.ClientID, "error", code, "reason", desc)
			http.Error(w, "the authorization request is not valid: "+desc, http.StatusBadRequest)
			return
		}
		s.authorizeError(w, r, redirect, state, code, desc)
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	challenge := q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || len(challenge) != 43 {
		fail("invalid_request", "PKCE with code_challenge_method=S256 is required")
		return
	}
	var scopes []string
	if c.Dynamic {
		// Clients that registered themselves ask for whatever they were
		// built to ask for: keep what this client may have, drop the rest.
		for _, sc := range strings.Fields(q.Get("scope")) {
			if slices.Contains(c.Scopes, sc) && !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
		slices.Sort(scopes)
	} else {
		var err error
		if scopes, err = parseScopes(q.Get("scope"), false); err != nil {
			fail("invalid_scope", err.Error())
			return
		}
	}
	if len(scopes) == 0 {
		// No scope asked for (common with MCP clients): what the client may get.
		scopes = slices.Clone(c.Scopes)
	}
	// RFC 8707: tokens for the MCP address are only for MCP. Clients that
	// registered through it always get those.
	resource := q.Get("resource")
	mcp := s.mcpResource(r.Context())
	if c.Dynamic && resource == "" {
		resource = mcp
	}
	switch {
	case resource == "":
	case mcp != "" && strings.TrimSuffix(resource, "/") == mcp:
		resource = mcp
	default:
		fail("invalid_target", "unknown resource")
		return
	}
	if c.Dynamic && resource == "" {
		fail("invalid_target", "the MCP service is not published")
		return
	}
	for _, sc := range scopes {
		// openid alone only names the user; everything else, refresh
		// tokens (offline_access) included, must have been allowed.
		if sc != ScopeOpenID && !slices.Contains(c.Scopes, sc) {
			fail("invalid_scope", "the client may not ask for "+sc)
			return
		}
	}
	if resource != "" {
		// Tokens for the MCP address carry at most the MCP scopes: never
		// admin, whatever the client was allowed.
		scopes = slices.DeleteFunc(scopes, func(sc string) bool { return !slices.Contains(MCPScopes, sc) && sc != ScopeOpenID })
	}
	if len(scopes) == 0 {
		fail("invalid_scope", "ask for at least one scope")
		return
	}
	if len(state) > 512 || len(q.Get("nonce")) > 512 {
		fail("invalid_request", "state or nonce too long")
		return
	}
	req, err := oauth.Seal(s.Box, authzPurpose, authzRequest{ClientID: c.ClientID, RedirectURI: redirect, Scope: strings.Join(scopes, " "),
		State: state, Challenge: challenge, Nonce: q.Get("nonce"), Resource: resource, Expires: s.Now().Add(authzTTL).Unix()})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/#/authorize?req="+url.QueryEscape(req), http.StatusFound)
}

// openAuthz reads a sealed authorization request and its client.
func (s *server) openAuthz(ctx context.Context, sealed string) (authzRequest, store.OAuthClient, error) {
	var a authzRequest
	if s.keys == nil || oauth.Open(s.Box, authzPurpose, sealed, &a) != nil || a.Expires < s.Now().Unix() {
		return a, store.OAuthClient{}, errors.New("this authorization request has expired; start again from the application")
	}
	c, err := s.Store.OAuthClient(ctx, a.ClientID)
	if err != nil || !c.Enabled {
		return a, c, errors.New("the application is no longer registered")
	}
	return a, c, nil
}

// grantable is what of the request the user can give: identity scopes, and
// permission scopes their roles allow.
func grantable(u store.User, requested []string) []string {
	allowed := roleScopes(u)
	out := []string{}
	for _, sc := range requested {
		if !isPermissionScope(sc) || allowed[sc] {
			out = append(out, sc)
		}
	}
	return out
}

func (s *server) consentInfo(w http.ResponseWriter, r *http.Request, id *identity) {
	if id.Kind != "session" {
		writeError(w, http.StatusForbidden, "only from a signed-in session")
		return
	}
	a, c, err := s.openAuthz(r.Context(), r.URL.Query().Get("req"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	requested := strings.Fields(a.Scope)
	can := grantable(id.User, requested)
	prev := s.Store.Consent(r.Context(), id.User.ID, c.ClientID)
	remembered := len(prev) > 0
	for _, sc := range can {
		if !slices.Contains(prev, sc) {
			remembered = false
		}
	}
	type item struct {
		Name    string `json:"name"`
		Label   string `json:"label"`
		Granted bool   `json:"granted"` // false: the user's roles do not allow it
	}
	items := []item{}
	for _, sc := range requested {
		label := sc
		for _, set := range [][]ScopeInfo{IdentityScopes, PermissionScopes} {
			for _, x := range set {
				if x.Name == sc {
					label = x.Label
				}
			}
		}
		items = append(items, item{sc, label, slices.Contains(can, sc)})
	}
	host := a.RedirectURI
	if u, err := url.Parse(a.RedirectURI); err == nil && u.Host != "" {
		host = u.Host
	}
	// An assistant asking for the MCP service needs the user's mcp role.
	mcpDenied := a.Resource != "" && !roleScopes(id.User)[ScopeMCP]
	// "unverified": the client registered itself through the MCP address;
	// its name is whatever it chose, so the screen says so and shows the
	// full address the answer goes to.
	writeJSON(w, http.StatusOK, map[string]any{"client": map[string]any{"client_id": c.ClientID, "name": c.Name, "unverified": c.Dynamic},
		"scopes": items, "redirect_host": host, "redirect_uri": a.RedirectURI, "remembered": remembered && !mcpDenied, "mcp_denied": mcpDenied})
}

func (s *server) consentAnswer(w http.ResponseWriter, r *http.Request, id *identity) {
	if id.Kind != "session" {
		writeError(w, http.StatusForbidden, "only from a signed-in session")
		return
	}
	var in struct {
		Req     string `json:"req"`
		Approve bool   `json:"approve"`
	}
	if !decode(w, r, &in) {
		return
	}
	a, c, err := s.openAuthz(r.Context(), in.Req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, _ := url.Parse(a.RedirectURI)
	q := u.Query()
	if a.State != "" {
		q.Set("state", a.State)
	}
	q.Set("iss", s.issuer(r))
	if !in.Approve {
		q.Set("error", "access_denied")
		q.Set("error_description", "the user declined")
		u.RawQuery = q.Encode()
		writeJSON(w, http.StatusOK, map[string]string{"redirect": u.String()})
		return
	}
	granted := grantable(id.User, strings.Fields(a.Scope))
	if a.Resource != "" && !roleScopes(id.User)[ScopeMCP] {
		writeError(w, http.StatusForbidden, "your account may not use the MCP service; an administrator can allow it under Settings, Users")
		return
	}
	now := s.Now()
	code, err := oauth.Seal(s.Box, codePurpose, authzCode{ID: randomID(), Instance: s.instance, ClientID: c.ClientID, UserID: id.User.ID, Scope: strings.Join(granted, " "),
		RedirectURI: a.RedirectURI, Challenge: a.Challenge, Nonce: a.Nonce, AuthTime: now.Unix(), Resource: a.Resource, Expires: now.Add(codeTTL).Unix()})
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.SetConsent(r.Context(), id.User.ID, c.ClientID, granted); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(r.Context(), id.User.ID, "authorize", "oauth_client", c.ID, map[string]string{"client_id": c.ClientID, "scope": strings.Join(granted, " ")})
	q.Set("code", code)
	u.RawQuery = q.Encode()
	writeJSON(w, http.StatusOK, map[string]string{"redirect": u.String()})
}

func randomID() string {
	t, _, _ := auth.NewToken("")
	return t
}

// ---- token endpoint ----

type tokenError struct {
	status int
	code   string
	desc   string
}

func writeTokenError(w http.ResponseWriter, e tokenError) {
	w.Header().Set("Cache-Control", "no-store")
	if e.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="ngmym"`)
	}
	writeJSON(w, e.status, map[string]string{"error": e.code, "error_description": e.desc})
}

// clientAuth identifies the client of a token or revocation request: HTTP
// Basic or form fields for a confidential client, client_id alone for a
// public one.
func (s *server) clientAuth(r *http.Request) (store.OAuthClient, *tokenError) {
	bad := &tokenError{http.StatusUnauthorized, "invalid_client", "client authentication failed"}
	ip := "oauth:" + limitKey(clientIP(r))
	if !s.ipLimit.Allowed(ip, s.Now()) {
		return store.OAuthClient{}, &tokenError{http.StatusTooManyRequests, "invalid_client", auth.ErrRateLimited.Error()}
	}
	id, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 2.3.1: both are form-encoded inside Basic.
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	c, err := s.Store.OAuthClient(r.Context(), id)
	if err != nil || !c.Enabled {
		s.ipLimit.Fail(ip, s.Now())
		return c, bad
	}
	if c.Confidential {
		if secret == "" || subtle.ConstantTimeCompare(auth.HashToken(secret), c.SecretHash) != 1 {
			s.ipLimit.Fail(ip, s.Now())
			return c, bad
		}
	} else if secret != "" {
		return c, bad
	}
	return c, nil
}

func (s *server) token(w http.ResponseWriter, r *http.Request) {
	if s.keys == nil {
		writeTokenError(w, tokenError{http.StatusNotFound, "invalid_request", "OAuth is not available on this server"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_request", "the body must be application/x-www-form-urlencoded"})
		return
	}
	c, terr := s.clientAuth(r)
	if terr != nil {
		writeTokenError(w, *terr)
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.tokenFromCode(w, r, c)
	case "refresh_token":
		s.tokenFromRefresh(w, r, c)
	case "client_credentials":
		s.tokenForClient(w, r, c)
	default:
		writeTokenError(w, tokenError{http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code, refresh_token or client_credentials"})
	}
}

// limitOf is a client's domain limit, nil for none.
func limitOf(c store.OAuthClient) []string {
	if len(c.Domains) == 0 || slices.Contains(c.Domains, "*") {
		return nil
	}
	return c.Domains
}

// issue writes a token response for a user (or a client when u is nil).
func (s *server) issue(w http.ResponseWriter, r *http.Request, c store.OAuthClient, u *store.User, scopes []string, family, nonce string, authTime int64, resource string, issuedAt int64) {
	ctx, now, iss := r.Context(), s.Now(), s.issuer(r)
	if issuedAt == 0 {
		issuedAt = now.Unix() // a new refresh family starts now
	}
	subject := "client:" + c.ClientID
	if u != nil {
		subject = "user:" + strconv.FormatInt(u.ID, 10)
	}
	scope := strings.Join(scopes, " ")
	at, err := s.keys.NewAccessToken(ctx, iss, subject, c.ClientID, scope, limitOf(c), resource, now)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": int(oauth.AccessTTL.Seconds()), "scope": scope}
	if u != nil && slices.Contains(scopes, ScopeOfflineAccess) {
		rt, hash, err := auth.NewToken("ngmym_rt_")
		if err != nil {
			s.fail(w, err)
			return
		}
		if family == "" {
			family = randomID()
		}
		if err := s.Store.CreateRefreshToken(ctx, hash, family, c.ClientID, u.ID, scopes, c.Domains, now.Add(refreshTTL).Unix(), resource, issuedAt); err != nil {
			s.fail(w, err)
			return
		}
		out["refresh_token"] = rt
	}
	if u != nil && slices.Contains(scopes, ScopeOpenID) && authTime != 0 {
		extra := oauth.IDClaims{Nonce: nonce, AuthTime: authTime}
		if slices.Contains(scopes, ScopeProfile) {
			extra.Name = u.Name
		}
		if slices.Contains(scopes, ScopeEmail) {
			extra.Email = u.Email
		}
		idt, err := s.keys.NewIDToken(ctx, iss, strconv.FormatInt(u.ID, 10), c.ClientID, extra, now)
		if err != nil {
			s.fail(w, err)
			return
		}
		out["id_token"] = idt
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, out)
}

func (s *server) tokenFromCode(w http.ResponseWriter, r *http.Request, c store.OAuthClient) {
	invalid := func(desc string) { writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_grant", desc}) }
	if !c.HasGrant("authorization_code") {
		writeTokenError(w, tokenError{http.StatusBadRequest, "unauthorized_client", "this client may not use the authorization code flow"})
		return
	}
	var code authzCode
	now := s.Now()
	if oauth.Open(s.Box, codePurpose, r.PostForm.Get("code"), &code) != nil || code.Expires < now.Unix() || code.ClientID != c.ClientID || code.Instance != s.instance {
		invalid("the code is not valid, has expired, or belongs to another client")
		return
	}
	if r.PostForm.Get("redirect_uri") != code.RedirectURI {
		invalid("redirect_uri does not match the authorization request")
		return
	}
	verifier := r.PostForm.Get("code_verifier")
	if len(verifier) < 43 || len(verifier) > 128 || subtle.ConstantTimeCompare([]byte(oauth.PKCEChallenge(verifier)), []byte(code.Challenge)) != 1 {
		invalid("code_verifier does not match the code challenge")
		return
	}
	if !s.spent.Use(code.ID, time.Unix(code.Expires, 0).Add(time.Minute), now) {
		invalid("the code was already used")
		return
	}
	u, err := s.Store.UserByID(r.Context(), code.UserID)
	if err != nil || u.Disabled {
		invalid("the user can no longer sign in")
		return
	}
	if res := r.PostForm.Get("resource"); res != "" && strings.TrimSuffix(res, "/") != code.Resource {
		writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_target", "resource does not match the authorization request"})
		return
	}
	s.issue(w, r, c, &u, strings.Fields(code.Scope), "", code.Nonce, code.AuthTime, code.Resource, 0)
}

func (s *server) tokenFromRefresh(w http.ResponseWriter, r *http.Request, c store.OAuthClient) {
	invalid := func(desc string) { writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_grant", desc}) }
	t, err := s.Store.UseRefreshToken(r.Context(), auth.HashToken(r.PostForm.Get("refresh_token")), c.ClientID)
	switch {
	case errors.Is(err, store.ErrTokenReused):
		s.Log.Warn("an OAuth refresh token was used twice; its family is revoked", "client", c.ClientID, "user", t.UserID)
		invalid("the refresh token was already used; sign in again")
		return
	case errors.Is(err, store.ErrNotFound):
		invalid("the refresh token is not valid or has expired")
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	u, err := s.Store.UserByID(r.Context(), t.UserID)
	if err != nil || u.Disabled {
		invalid("the user can no longer sign in")
		return
	}
	// Refresh tokens stay on the node that issued them, so what revokes
	// them elsewhere in a cluster is checked here, from shared data: the
	// user's consent, a password change, and the MCP permission.
	if s.Store.Consent(r.Context(), u.ID, c.ClientID) == nil {
		invalid("the user withdrew the consent for this application")
		return
	}
	if t.IssuedAt < u.TokensRevokedAt {
		invalid("the user's sign-ins were revoked (password changed); sign in again")
		return
	}
	if t.Resource != "" && !roleScopes(u)[ScopeMCP] {
		invalid("the user may no longer use the MCP service")
		return
	}
	scopes := t.Scopes
	if want := r.PostForm.Get("scope"); want != "" {
		narrow, err := parseScopes(want, false)
		if err != nil {
			writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_scope", err.Error()})
			return
		}
		for _, sc := range narrow {
			if !slices.Contains(t.Scopes, sc) {
				writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_scope", "a refresh can only narrow the scope"})
				return
			}
		}
		scopes = narrow
		if !slices.Contains(scopes, ScopeOfflineAccess) {
			scopes = append(scopes, ScopeOfflineAccess) // keep the refresh chain going
		}
	}
	if t.Resource != "" && t.Resource != s.mcpResource(r.Context()) {
		invalid("the MCP service this token was for is no longer published")
		return
	}
	s.issue(w, r, c, &u, scopes, t.Family, "", 0, t.Resource, t.IssuedAt)
}

func (s *server) tokenForClient(w http.ResponseWriter, r *http.Request, c store.OAuthClient) {
	if !c.HasGrant("client_credentials") || !c.Confidential {
		writeTokenError(w, tokenError{http.StatusBadRequest, "unauthorized_client", "this client may not use the client credentials flow"})
		return
	}
	scopes := []string{}
	for _, sc := range c.Scopes {
		if isPermissionScope(sc) {
			scopes = append(scopes, sc)
		}
	}
	if want := r.PostForm.Get("scope"); want != "" {
		asked, err := parseScopes(want, false)
		if err != nil {
			writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_scope", err.Error()})
			return
		}
		for _, sc := range asked {
			if !slices.Contains(scopes, sc) {
				writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_scope", "the client was not granted " + sc})
				return
			}
		}
		scopes = asked
	}
	resource := ""
	if res := r.PostForm.Get("resource"); res != "" {
		if mcp := s.mcpResource(r.Context()); mcp == "" || strings.TrimSuffix(res, "/") != mcp {
			writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_target", "unknown resource"})
			return
		}
		resource = s.mcpResource(r.Context())
	}
	s.issue(w, r, c, nil, scopes, "", "", 0, resource, 0)
}

// maxDynamicClients caps the clients that registered themselves.
const maxDynamicClients = 1000

// MCPScopes are what clients that register through the MCP address may get.
var MCPScopes = []string{ScopeAnalyticsRead, ScopeCertsRead, ScopeHostsRead, ScopeHostsWrite, ScopeMCP, ScopeOfflineAccess}

// register is RFC 7591 dynamic client registration, open only while the
// MCP service is published: MCP clients register themselves with just the
// MCP address. They become public clients (PKCE, no secret) limited to the
// MCP scopes; users still sign in and consent, and their tokens only work
// for MCP (see identity.mcp).
func (s *server) register(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code, desc string) {
		// Logged so a client that cannot connect can be diagnosed (service log).
		s.Log.Warn("MCP client registration refused", "error", code, "reason", desc, "ip", clientIP(r), "user_agent", r.UserAgent())
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
	}
	if s.keys == nil || s.mcpResource(r.Context()) == "" {
		fail(http.StatusNotFound, "invalid_request", "client registration is only open while the MCP service is published")
		return
	}
	ip := "register:" + limitKey(clientIP(r))
	if !s.ipLimit.Allowed(ip, s.Now()) {
		fail(http.StatusTooManyRequests, "invalid_request", auth.ErrRateLimited.Error())
		return
	}
	// Every registration counts against the address, so a flood of
	// registrations is cut off like a flood of wrong passwords.
	s.ipLimit.Fail(ip, s.Now())
	if n, err := s.Store.CountDynamicClients(r.Context()); err != nil || n >= maxDynamicClients {
		fail(http.StatusServiceUnavailable, "temporarily_unavailable", "too many clients registered themselves; unused ones are removed after a day")
		return
	}
	var in struct {
		RedirectURIs            []string `json:"redirect_uris"`
		ClientName              string   `json:"client_name"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
		Scope                   string   `json:"scope"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(http.StatusBadRequest, "invalid_client_metadata", "the body must be a JSON object")
		return
	}
	// Public clients (none) and confidential ones (a secret, sent in the
	// form or with HTTP Basic) may register; claude.ai registers as a
	// confidential client. PKCE is required either way.
	method := in.TokenEndpointAuthMethod
	switch method {
	case "":
		method = "none" // a client that names no method gets the public kind, which needs no secret to be kept
	case "none", "client_secret_post", "client_secret_basic":
	default:
		fail(http.StatusBadRequest, "invalid_client_metadata", "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic")
		return
	}
	for _, g := range in.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			fail(http.StatusBadRequest, "invalid_client_metadata", "grant types are authorization_code and refresh_token")
			return
		}
	}
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 10 {
		fail(http.StatusBadRequest, "invalid_redirect_uri", "give one to ten redirect_uris")
		return
	}
	for _, u := range in.RedirectURIs {
		if !redirectAllowed(u) {
			fail(http.StatusBadRequest, "invalid_redirect_uri", "redirect URIs must be https://, http://localhost or a private-use scheme, without a #fragment")
			return
		}
	}
	name := strings.TrimSpace(in.ClientName)
	if name == "" {
		name = "MCP client"
	}
	if len(name) > 80 {
		name = name[:80]
	}
	c, err := s.Store.CreateDynamicClient(r.Context(), store.OAuthClient{ClientID: "ngmym_c_" + randomID()[:22], Name: name + " (MCP)",
		RedirectURIs: in.RedirectURIs, Grants: []string{"authorization_code"}, Scopes: MCPScopes, Domains: []string{"*"}, Enabled: true})
	if err != nil {
		s.fail(w, err)
		return
	}
	secret := ""
	if method != "none" {
		var hash []byte
		if secret, hash, err = auth.NewToken("ngmym_cs_"); err == nil {
			c, err = s.Store.SaveOAuthClient(r.Context(), c, hash, false)
		}
		if err != nil {
			s.fail(w, err)
			return
		}
	}
	s.Store.Audit(r.Context(), 0, "register", "oauth_client", c.ID, map[string]any{"name": c.Name, "redirect_uris": c.RedirectURIs, "ip": clientIP(r)})
	w.Header().Set("Cache-Control", "no-store")
	out := map[string]any{
		"client_id": c.ClientID, "client_id_issued_at": c.CreatedAt, "client_name": c.Name, "redirect_uris": c.RedirectURIs,
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": method, "scope": strings.Join(MCPScopes, " "),
	}
	if secret != "" {
		out["client_secret"], out["client_secret_expires_at"] = secret, 0
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *server) revoke(w http.ResponseWriter, r *http.Request) {
	if s.keys == nil {
		writeTokenError(w, tokenError{http.StatusNotFound, "invalid_request", "OAuth is not available on this server"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, tokenError{http.StatusBadRequest, "invalid_request", "bad form"})
		return
	}
	c, terr := s.clientAuth(r)
	if terr != nil {
		writeTokenError(w, *terr)
		return
	}
	// Access tokens cannot be revoked (they are short-lived); refresh
	// tokens take their family with them. Unknown tokens are fine (RFC 7009).
	if err := s.Store.RevokeRefreshToken(r.Context(), auth.HashToken(r.PostForm.Get("token")), c.ClientID); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *server) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var id *identity
	if ok {
		id, _ = s.identifyAccessToken(r.Context(), tok)
	}
	if id == nil || id.Kind != "oauth" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ngmym", error="invalid_token"`)
		writeError(w, http.StatusUnauthorized, "a valid access token of a user is required")
		return
	}
	// The identity scopes are on the token, not in id.scopes (which holds
	// permissions only): read them again.
	_, ac, _ := s.keys.ParseAccessToken(r.Context(), tok, s.Now())
	scopes := strings.Fields(ac.Scope)
	if !slices.Contains(scopes, ScopeOpenID) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ngmym", error="insufficient_scope", scope="openid"`)
		writeError(w, http.StatusForbidden, "the token lacks the openid scope")
		return
	}
	out := map[string]any{"sub": strconv.FormatInt(id.User.ID, 10)}
	if slices.Contains(scopes, ScopeProfile) {
		out["name"] = id.User.Name
	}
	if slices.Contains(scopes, ScopeEmail) {
		out["email"] = id.User.Email
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- client administration ----

type clientInput struct {
	Name         string   `json:"name"`
	Confidential bool     `json:"confidential"`
	RedirectURIs []string `json:"redirect_uris"`
	Grants       []string `json:"grants"`
	Scopes       []string `json:"scopes"`
	Domains      []string `json:"domains"`
	Enabled      *bool    `json:"enabled"`
}

// redirectAllowed: https, http to the local machine (RFC 8252 for native
// apps), or a private-use scheme such as com.example.app:/callback.
func redirectAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || len(raw) > 1000 {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Host != ""
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	case "", "javascript", "data", "file", "vbscript":
		return false
	default:
		return strings.Contains(u.Scheme, ".")
	}
}

func (s *server) saveClient(w http.ResponseWriter, r *http.Request, id *identity, clientID int64) {
	var in clientInput
	if !decode(w, r, &in) {
		return
	}
	bad := func(msg string) { s.fail(w, &validate.Error{Msg: msg}) }
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		bad("a name of up to 100 characters is required")
		return
	}
	var old store.OAuthClient
	if clientID != 0 {
		var err error
		if old, err = s.Store.OAuthClientByID(r.Context(), clientID); err != nil {
			s.fail(w, err)
			return
		}
		in.Confidential = old.Confidential // changed only by rotating the secret
	}
	grants := []string{}
	for _, g := range in.Grants {
		if g != "authorization_code" && g != "client_credentials" {
			bad("grants are authorization_code and client_credentials")
			return
		}
		if !slices.Contains(grants, g) {
			grants = append(grants, g)
		}
	}
	if len(grants) == 0 {
		bad("choose at least one grant")
		return
	}
	if slices.Contains(grants, "client_credentials") && !in.Confidential {
		bad("the client credentials grant needs a confidential client (one with a secret)")
		return
	}
	uris := []string{}
	for _, u := range in.RedirectURIs {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		if !redirectAllowed(u) {
			bad("redirect URI " + u + " must be https://, http://localhost or a private-use scheme such as com.example.app:/cb, without a #fragment")
			return
		}
		uris = append(uris, u)
	}
	if slices.Contains(grants, "authorization_code") && len(uris) == 0 {
		bad("the authorization code grant needs at least one redirect URI")
		return
	}
	scopes, err := parseScopes(strings.Join(in.Scopes, " "), false)
	if err != nil {
		bad(err.Error())
		return
	}
	hasPerm := false
	for _, sc := range scopes {
		hasPerm = hasPerm || isPermissionScope(sc)
	}
	if len(scopes) == 0 || slices.Contains(grants, "client_credentials") && !hasPerm {
		bad("choose the scopes the client may be given")
		return
	}
	domains := []string{}
	for _, d := range in.Domains {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if d == "*" {
			domains = []string{"*"}
			break
		}
		name, err := validate.Domain(d)
		if err != nil {
			bad("domains are such as app.example.com or *.example.com: " + err.Error())
			return
		}
		domains = append(domains, name)
	}
	if len(domains) == 0 {
		domains = []string{"*"}
	}
	c := store.OAuthClient{ID: clientID, ClientID: old.ClientID, Name: in.Name, RedirectURIs: uris, Grants: grants, Scopes: scopes, Domains: domains, Enabled: in.Enabled == nil || *in.Enabled}
	var secret string
	var secretHash []byte
	if clientID == 0 {
		c.ClientID = "ngmym_c_" + randomID()[:22]
		uid := id.User.ID
		c.CreatedBy = &uid
		if in.Confidential {
			secret, secretHash, err = auth.NewToken("ngmym_cs_")
			if err != nil {
				s.fail(w, err)
				return
			}
		}
	}
	saved, err := s.Store.SaveOAuthClient(r.Context(), c, secretHash, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	action, status := "update", http.StatusOK
	if clientID == 0 {
		action, status = "create", http.StatusCreated
	}
	s.Store.Audit(r.Context(), id.User.ID, action, "oauth_client", saved.ID, map[string]any{"name": saved.Name, "grants": saved.Grants, "scopes": saved.Scopes})
	out := map[string]any{"client": saved}
	if secret != "" {
		out["client_secret"] = secret // shown once
	}
	writeJSON(w, status, out)
}

func (s *server) rotateSecret(w http.ResponseWriter, r *http.Request, id *identity) {
	c, err := s.Store.OAuthClientByID(r.Context(), pathID(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	secret, hash, err := auth.NewToken("ngmym_cs_")
	if err != nil {
		s.fail(w, err)
		return
	}
	if _, err := s.Store.SaveOAuthClient(r.Context(), c, hash, false); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(r.Context(), id.User.ID, "rotate_secret", "oauth_client", c.ID, nil)
	writeJSON(w, http.StatusOK, map[string]string{"client_secret": secret})
}
