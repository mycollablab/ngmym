// Package api serves the HTTP API and the embedded UI.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/acme"
	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/bots"
	"github.com/mycollablab/ngmym/internal/cluster"
	"github.com/mycollablab/ngmym/internal/enrich"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/logbuf"
	"github.com/mycollablab/ngmym/internal/mcpsvc"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/oauth"
	"github.com/mycollablab/ngmym/internal/store"
)

type Deps struct {
	Log            *slog.Logger
	Version        string
	DataDir        string // where the upgrade helper leaves its status
	UI             fs.FS  // built frontend (index.html at the root)
	Store          *store.Store
	Applier        *nginx.Applier // nil when nginx management is disabled
	Cluster        *cluster.Node  // nil when clustering is not available
	ACME           *acme.Manager  // nil when nginx management is disabled
	Service        *nginx.Service // nil when nginx management is disabled
	Logs           nginx.Logs
	ConfDir        string             // nginx conf dir, for the live generation
	AdminCertDir   string             // where the admin interface's self-signed certificate lives
	HTTPSPort      int                // nginx's HTTPS port, which the admin interface may share
	StreamsEnabled bool               // ngmym is hooked into an nginx stream block
	ReservedPorts  []int              // ports a stream may not listen on
	Querier        *analytics.Querier // nil when analytics are off
	// AnalyticsOff says why this server records no analytics; "" when it does.
	AnalyticsOff string
	Visitors     *enrich.Service // visitor analytics settings; nil when analytics are off
	Bots         *bots.Manager   // bot protection lists and bans; nil when nginx management is disabled
	// Box seals secrets the cluster shares (OAuth signing key, identity
	// provider secrets, authorization codes). nil turns OAuth off.
	Box oauth.Sealer
	// ServiceLog holds ngmym's recent log lines; nil in tests.
	ServiceLog *logbuf.Buffer
	// MCP supervises the MCP service; nil when nginx management is disabled.
	MCP *mcpsvc.Supervisor
	// OIDCClient talks to identity providers (tests); nil is the default.
	OIDCClient  *http.Client
	WriterStats func() analytics.WriterStats
	IngestStats func() ingest.Stats
	Retention   func() time.Duration
	Now         func() time.Time
}

type server struct {
	Deps
	mux          *http.ServeMux
	analyticsMux http.Handler // the analytics REST handlers, behind no login
	gqlExec      handler      // the GraphQL executor, behind no login
	keys         *oauth.Keys  // OAuth signing key; nil without a Box
	idp          *oauth.IdP   // external identity providers; nil without a Box
	spent        oauth.Spent  // authorization codes already exchanged
	instance     string       // random per process: codes are redeemed where they were issued
	ipLimit      *auth.Limiter
	accLimit     *auth.Limiter
	accTotal     *auth.Limiter // per account, from all addresses together
}

// New builds the handler.
func New(d Deps) http.Handler {
	s := build(d)
	return recoverer(d.Log, accessLog(d.Log, securityHeaders(s.notifyCluster(s.mux))))
}

// build makes the server with every route registered (tests look at its mux).
func build(d Deps) *server {
	if d.Now == nil {
		d.Now = time.Now
	}
	s := &server{Deps: d, mux: http.NewServeMux(), instance: randomID(),
		ipLimit:  auth.NewLimiter(20, 15*time.Minute),
		accLimit: auth.NewLimiter(5, 15*time.Minute),
		accTotal: auth.NewLimiter(100, 15*time.Minute)}
	if d.Box != nil {
		s.keys, s.idp = oauth.NewKeys(d.Store, d.Box), oauth.NewIdP(d.Store, d.Box)
		s.idp.Client = d.OIDCClient
	}

	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": d.Version, "rows_appended": d.WriterStats().RowsAppended})
	})

	amux := http.NewServeMux()
	(&analyticsAPI{d: d, s: s, cache: newCache(5*time.Second, 256)}).register(amux)
	s.analyticsMux = amux
	s.mux.Handle("/api/analytics/", s.guard(levelAnalytics, s.federated(func(w http.ResponseWriter, r *http.Request, id *identity) {
		amux.ServeHTTP(w, withIdentity(r, id))
	})))

	s.registerAuth()
	s.registerOAuth()
	s.registerIdP()
	s.registerMCP()
	s.registerServiceLog()
	s.registerHosts()
	s.registerBots()
	s.registerNginx()
	s.registerCerts()
	s.registerService()
	s.registerMore()
	s.registerMetrics()
	s.registerGraphQL()
	s.registerAdminSite()
	s.registerUpdate()
	s.registerVisitorSettings()
	s.registerCluster()

	s.mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	}))
	s.mux.Handle("/", spa(d.UI))
	return s
}

// ---- authentication middleware ----

type level int

const (
	levelPublic    level = iota // no identity, but still CSRF-checked when mutating
	levelAuth                   // any signed-in user or token: their own account
	levelRead                   // the config_read role (config_write includes it)
	levelAnalytics              // the analytics role
	levelWrite                  // the config_write role; a token needs the write scope
	levelAdmin                  // an administrator (or their write token)
)

type identity struct {
	// User is who acts. For a token, IsAdmin is only set when the token
	// also carries the admin scope, so every administrator check respects
	// it. An OAuth client acting for itself has a stand-in user (ID 0).
	User     store.User
	ViaToken bool   // a bearer credential (no cookie, so no CSRF check)
	Kind     string // session, token, oauth or client
	ClientID string // the OAuth client, for oauth and client
	// scopes is what this credential may do (see effectiveScopes); limit
	// is the token's own domain limit on top of the user's (nil: none).
	scopes map[string]bool
	limit  []string
	// mcp: an access token for the MCP address. It reaches only proxy hosts
	// and analytics, and never deletes anything, whatever its scopes.
	mcp       bool
	SessionID []byte // hash of the session cookie, nil for tokens
}

// has reports whether the identity holds a scope.
func (id *identity) has(scope string) bool { return id != nil && id.scopes[scope] }

type handler func(w http.ResponseWriter, r *http.Request, id *identity)

// csrfHeader must be present on every mutating request made with a cookie.
// Browsers do not let another origin set a custom header without a CORS
// preflight, which this server never approves.
const csrfHeader = "X-Requested-With"

func (s *server) guard(lv level, h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mutating := r.Method != http.MethodGet && r.Method != http.MethodHead
		id, err := s.identify(r)
		if err != nil {
			s.Log.Error("authentication lookup failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if mutating && (id == nil || !id.ViaToken) && r.Header.Get(csrfHeader) == "" {
			writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
			return
		}
		need := requiredScope(lv, r)
		if msg := mcpRefusal(id, r); msg != "" {
			writeError(w, http.StatusForbidden, msg)
			return
		}
		switch {
		case id != nil && id.ViaToken && lv == levelAuth && !bearerAccountRoute(id, r):
			// Managing tokens, linked sign-in accounts, consents and the
			// password needs the person at a browser: a token or an OAuth
			// application must not be able to change its own credentials.
			writeError(w, http.StatusForbidden, "this request works only from a signed-in browser session, not with a token")
			return
		case lv == levelPublic:
		case id == nil:
			w.Header().Set("WWW-Authenticate", `Bearer realm="ngmym"`)
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		case need != "" && !id.has(need) && id.Kind != "session":
			w.Header().Set("WWW-Authenticate", `Bearer realm="ngmym", error="insufficient_scope", scope="`+need+`"`)
			writeError(w, http.StatusForbidden, "this credential does not have the "+need+" scope (or its user lacks the role for it)")
			return
		case lv == levelAdmin && !id.User.IsAdmin:
			writeError(w, http.StatusForbidden, "administrator access required")
			return
		case need != "" && !id.has(need):
			msg := "your account cannot change the configuration"
			switch {
			case need == ScopeAnalyticsRead:
				msg = "your account cannot view analytics"
			case strings.HasSuffix(need, ":read"):
				msg = "your account cannot view the configuration"
			}
			writeError(w, http.StatusForbidden, msg)
			return
		}
		h(w, r, id)
	})
}

// identify resolves the bearer token or session cookie. A missing or invalid
// credential is (nil, nil).
func (s *server) identify(r *http.Request) (*identity, error) {
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); h != "" {
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			return nil, nil
		}
		if !strings.HasPrefix(tok, auth.TokenPrefix) {
			// An OAuth access token (a signed JWT).
			return s.identifyAccessToken(ctx, tok)
		}
		u, scopes, domains, err := s.Store.TokenAccess(ctx, auth.HashToken(tok))
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		granted, err := parseScopes(scopes, true)
		if err != nil {
			return nil, nil // a scope this version does not know: refuse rather than guess
		}
		return newIdentity(u, "token", "", granted, domains), nil
	}
	c, err := r.Cookie(auth.SessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	hash := auth.HashToken(c.Value)
	u, err := s.Store.SessionUser(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &identity{User: u, Kind: "session", scopes: roleScopes(u), SessionID: hash}, nil
}

// mcpRefusal says why an MCP token may not make this request, or "".
func mcpRefusal(id *identity, r *http.Request) string {
	switch {
	case id == nil || !id.mcp:
		return ""
	case !id.has(ScopeMCP) && r.URL.Path != "/api/v1/auth/me":
		// The MCP service is a permission of its own (role and scope mcp).
		return "this account or token may not use the MCP service (it needs the mcp role and scope)"
	case !mcpAllowed(r):
		return "tokens for the MCP service can read and change proxy hosts and read analytics, nothing else, and cannot delete"
	}
	return ""
}

// bearerAccountRoute lists the account routes a bearer credential may use:
// reading who it is and what the server offers. An OAuth client acting for
// itself only gets /auth/me.
func bearerAccountRoute(id *identity, r *http.Request) bool {
	p, read := r.URL.Path, r.Method == http.MethodGet || r.Method == http.MethodHead
	if !read {
		return false
	}
	if id.Kind == "client" {
		return p == "/api/v1/auth/me"
	}
	switch p {
	case "/api/v1/auth/me", "/api/v1/settings", "/api/v1/cluster", "/api/v1/oauth/scopes":
		return true
	}
	return false
}

// mcpAllowed lists what an MCP token may reach: proxy hosts (no delete,
// no cache purge), the certificates and access lists a host can refer to
// (read), analytics, and its own account.
var mcpHostPath = regexp.MustCompile(`^/api/v1/proxy-hosts/[0-9]+$`)

func mcpAllowed(r *http.Request) bool {
	p, read := r.URL.Path, r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.Method == http.MethodDelete:
		return false
	case p == "/api/v1/proxy-hosts" || mcpHostPath.MatchString(p):
		return true
	case read && (p == "/api/v1/certificates" || p == "/api/v1/access-lists" || p == "/api/v1/auth/me" || p == "/api/v1/nginx/options"):
		return true
	case p == "/api/graphql" || p == "/api/graphql/schema" || strings.HasPrefix(p, "/api/analytics/"):
		return true
	}
	return false
}

// newIdentity builds the identity of a bearer credential: its scopes cut
// down to what the user may do, administrator rights only with the admin
// scope, and its domain limit.
func newIdentity(u store.User, kind, clientID string, granted, domains []string) *identity {
	id := &identity{User: u, ViaToken: true, Kind: kind, ClientID: clientID, scopes: effectiveScopes(u, granted)}
	id.User.IsAdmin = u.IsAdmin && id.scopes[ScopeAdmin]
	if len(domains) > 0 && !slices.Contains(domains, "*") {
		id.limit = domains
		// Administrator rights cannot be confined to some domains (users,
		// raw configuration and the cluster reach everything), so a
		// domain-limited credential never has them.
		id.User.IsAdmin = false
		delete(id.scopes, ScopeAdmin)
	}
	return id
}

type throughNginxKey struct{}

// ThroughNginx marks the requests of a listener only nginx can reach (the
// admin socket). Only those may name the visitor's address in X-Real-IP.
func ThroughNginx(ctx context.Context) context.Context {
	return context.WithValue(ctx, throughNginxKey{}, true)
}

// clientIP is the peer address, or the address nginx reports when the
// request came through the admin socket. On the TCP listener the header is
// ignored: any local program could set it to dodge the login limits.
func clientIP(r *http.Request) string {
	if via, _ := r.Context().Value(throughNginxKey{}).(bool); via {
		if fwd := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); fwd != nil {
			return fwd.String()
		}
		return "nginx"
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host
}

// ---- helpers ----

// decode reads a JSON body of at most 1 MiB into v, refusing unknown fields.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeLimit(w, r, v, 1<<20)
}

func decodeLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid JSON body: trailing data")
		return false
	}
	return true
}

// spa serves static files and falls back to index.html for client-side routes.
func spa(ui fs.FS) http.Handler {
	files := http.FileServerFS(ui)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if p := r.URL.Path; p != "/" {
			if _, err := fs.Stat(ui, p[1:]); err != nil {
				r = r.Clone(r.Context())
				r.URL.Path = "/"
			}
		}
		files.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"encoding failed"}`, http.StatusInternalServerError)
		return
	}
	writeRawJSON(w, status, b)
}

func writeRawJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(b)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// fail maps a store or validation error to a response.
func (s *server) fail(w http.ResponseWriter, err error) {
	var v interface{ Error() string }
	var se *statusError
	switch {
	case errors.As(err, &se):
		writeError(w, se.status, se.msg)
	case isValidation(err, &v):
		writeError(w, http.StatusBadRequest, v.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrDomainTaken):
		writeError(w, http.StatusConflict, strings.ReplaceAll(err.Error(), "\n", ": "))
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "already exists")
	case strings.Contains(err.Error(), "FOREIGN KEY constraint failed"):
		writeError(w, http.StatusBadRequest, "this refers to something that does not exist, or is still in use")
	case errors.Is(err, context.Canceled):
	default:
		s.Log.Error("request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// securityHeaders forbids framing (clickjacking from a sibling site), keeps
// the interface to its own scripts, and stops content sniffing. Styles may
// be inline (the UI and the error-page preview use them); scripts may not.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
		"connect-src 'self'; frame-src 'self' about:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Flush lets streaming handlers (server-sent events) push data through.
func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func accessLog(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		log.Debug("http", "method", r.Method, "path", r.URL.Path, "status", sw.status,
			"ms", float64(time.Since(start).Microseconds())/1000)
	})
}

func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Error("panic in handler", "path", r.URL.Path, "panic", v, "stack", string(debug.Stack()))
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// notifyCluster tells the cluster node after every request that may have
// changed the configuration, so the other nodes hear of it at once rather
// than at the next regular comparison.
func (s *server) notifyCluster(next http.Handler) http.Handler {
	if s.Cluster == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		// Any change, also to accounts, consents and self-registered
		// clients, and a sign-in through a provider (which may create the
		// user). A change the other nodes have not heard of yet could
		// otherwise win over one made elsewhere in the meantime.
		if r.Method != http.MethodGet && r.Method != http.MethodHead || strings.HasPrefix(r.URL.Path, "/auth/oidc/") {
			s.Cluster.Poke()
		}
	})
}
