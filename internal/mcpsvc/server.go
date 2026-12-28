// Package mcpsvc is ngmym's MCP service: a separate process ("ngmym mcp
// serve") that ngmym starts and supervises while the MCP service is enabled.
// nginx publishes it at its own name; it answers the MCP endpoint, the
// protected resource metadata (RFC 9728) and analytics downloads, and leaves
// OAuth to ngmym (nginx sends those paths there).
//
// Its tools are kept small for the model's context: "config" reads proxy
// hosts, "config_write" changes them (marked destructive, so clients ask
// the user), and "analytics" queries the GraphQL analytics API. Each call runs as the
// signed-in user: the service passes the user's access token on to ngmym's
// API, which checks it and limits MCP tokens to proxy hosts and analytics,
// without deletes.
package mcpsvc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Options struct {
	Socket    string // unix socket nginx connects to
	Group     string // group given access to the socket (nginx's workers)
	API       string // ngmym's API: "unix:/run/ngmym/admin.sock" or "http://127.0.0.1:8181"
	PublicURL string // where clients connect, such as https://mcp.example.com/mcp
	Version   string
	Log       *slog.Logger
	// Key is nginx's key (from the environment, KeyEnv): nginx sends it with
	// every request, and the service shows it to ngmym's admin socket.
	Key string
}

// KeyEnv is the environment variable that hands the child nginx's key.
const KeyEnv = "NGMYM_NGINX_KEY"

// Scopes the service asks for and its tokens carry.
var Scopes = []string{"analytics:read", "certs:read", "hosts:read", "hosts:write", "mcp", "offline_access"}

// Service is the MCP service.
type Service struct {
	opt   Options
	api   *http.Client
	base  string // URL prefix for API requests
	dl    *downloads
	mu    sync.Mutex
	known map[[32]byte]knownToken // tokens checked recently
	// queries limits analytics queries running at once: each may hold a
	// large answer in memory.
	queries chan struct{}
}

type knownToken struct {
	info  *auth.TokenInfo
	until time.Time
}

func New(opt Options) *Service {
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	s := &Service{opt: opt, dl: newDownloads(), known: map[[32]byte]knownToken{}, queries: make(chan struct{}, 2)}
	if sock, ok := strings.CutPrefix(opt.API, "unix:"); ok {
		s.base = "http://ngmym"
		s.api = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			}}}
	} else {
		s.base = strings.TrimRight(opt.API, "/")
		s.api = &http.Client{Timeout: 60 * time.Second}
	}
	return s
}

func (s *Service) origin() string { return strings.TrimSuffix(s.opt.PublicURL, "/mcp") }

// Handler serves everything nginx passes to the service.
func (s *Service) Handler() http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "ngmym", Title: "ngmym", Version: s.opt.Version}, &mcp.ServerOptions{
		Instructions: "ngmym manages nginx proxy hosts and records traffic analytics. Use the config tool to read proxy hosts and " +
			"config_write to change them (they are disabled, never deleted) and the analytics tool for traffic data; call each tool's guide or schema action " +
			"when you need the details. Large results come back as download links.",
	})
	s.addConfigTool(server)
	s.addAnalyticsTool(server)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	protected := auth.RequireBearerToken(s.verify, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: s.origin() + "/.well-known/oauth-protected-resource",
		// Using the MCP service needs the mcp scope (and so the user's mcp
		// role); without it the client gets 403 insufficient_scope. What the
		// tools may do is checked by ngmym on every call.
		Scopes: []string{"mcp"},
	})(handler)

	mux := http.NewServeMux()
	mux.Handle("/mcp", protected)
	meta := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(map[string]any{
			"resource":                 s.opt.PublicURL,
			"authorization_servers":    []string{s.origin()},
			"scopes_supported":         Scopes,
			"bearer_methods_supported": []string{"header"},
			"resource_name":            "ngmym",
		})
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", meta)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", meta)
	mux.HandleFunc("GET /dl/{token}/{name}", s.dl.serve)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	if s.opt.Key == "" {
		return mux
	}
	// The socket is open to nginx's worker group: believe only nginx.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Ngmym-Key")), []byte(s.opt.Key)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Header.Del("X-Ngmym-Key")
		mux.ServeHTTP(w, r)
	})
}

// verify checks a bearer token by asking ngmym who it belongs to. Only
// tokens issued for the MCP address are accepted (RFC 8707): a token for
// ngmym's own API is not for this service.
func (s *Service) verify(ctx context.Context, token string, r *http.Request) (*auth.TokenInfo, error) {
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	s.mu.Lock()
	if k, ok := s.known[key]; ok && k.until.After(now) {
		s.mu.Unlock()
		return k.info, nil
	}
	for k, v := range s.known {
		if v.until.Before(now) {
			delete(s.known, k)
		}
	}
	s.mu.Unlock()
	var me struct {
		ID     int64    `json:"id"`
		Email  string   `json:"email"`
		MCP    bool     `json:"mcp"`
		Scopes []string `json:"scopes"`
	}
	status, err := s.call(ctx, token, r.Header.Get("X-Real-IP"), http.MethodGet, "/api/v1/auth/me", nil, &me)
	var ae apiError
	if errors.As(err, &ae) && (ae.status == http.StatusUnauthorized || ae.status == http.StatusForbidden) {
		// Expired, revoked or not for us: 401 with WWW-Authenticate, so the
		// client knows to refresh or sign in again (not a server error).
		return nil, fmt.Errorf("%w: %s", auth.ErrInvalidToken, ae.msg)
	}
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || !me.MCP {
		return nil, fmt.Errorf("%w: not a token for this MCP service", auth.ErrInvalidToken)
	}
	// Only who the token belongs to is cached; the client's address is read
	// from each request (see as), so a stolen token used from elsewhere is
	// logged and limited under its own address.
	info := &auth.TokenInfo{Scopes: me.Scopes, Expiration: now.Add(time.Minute), UserID: strconv.FormatInt(me.ID, 10) + ":" + me.Email,
		Extra: map[string]any{"token": token}}
	s.mu.Lock()
	s.known[key] = knownToken{info, now.Add(time.Minute)}
	s.mu.Unlock()
	return info, nil
}

// call sends one request to ngmym's API as the user. out may be nil; the
// body comes back in raw (when out is a *[]byte) or decoded into out.
func (s *Service) call(ctx context.Context, token, ip, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if s.opt.Key != "" {
		req.Header.Set("X-Ngmym-Key", s.opt.Key)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if ip != "" {
		req.Header.Set("X-Real-IP", ip) // the client's address, for ngmym's limits and audit log
	}
	resp, err := s.api.Do(req)
	if err != nil {
		return 0, fmt.Errorf("ngmym could not be reached: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return resp.StatusCode, err
	}
	if len(raw) > maxAnswer {
		return resp.StatusCode, fmt.Errorf("the answer is larger than %d MB; narrow the query (fewer fields, a shorter range, a lower limit)", maxAnswer>>20)
	}
	switch o := out.(type) {
	case nil:
	case *[]byte:
		*o = raw
	default:
		if len(raw) > 0 && resp.StatusCode < 300 {
			if err := json.Unmarshal(raw, out); err != nil {
				return resp.StatusCode, fmt.Errorf("unexpected answer from ngmym: %w", err)
			}
		}
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return resp.StatusCode, apiError{resp.StatusCode, e.Error}
	}
	return resp.StatusCode, nil
}

type apiError struct {
	status int
	msg    string
}

func (e apiError) Error() string { return fmt.Sprintf("ngmym answered %d: %s", e.status, e.msg) }

// as returns the user's token and address for a tool call.
func as(req *mcp.CallToolRequest) (token, ip string, err error) {
	if req == nil || req.Extra == nil || req.Extra.TokenInfo == nil {
		return "", "", errors.New("not signed in")
	}
	token, _ = req.Extra.TokenInfo.Extra["token"].(string)
	if req.Extra.Header != nil {
		ip = req.Extra.Header.Get("X-Real-IP") // set by nginx for this request
	}
	if token == "" {
		return "", "", errors.New("not signed in")
	}
	return token, ip, nil
}

// maxAnswer is the largest answer read from ngmym: a little more than a
// download may hold.
const maxAnswer = downloadMax + 4<<20

// text is a tool result of plain text.
func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

// failed is a tool error the model can read and act on.
func failed(format string, a ...any) *mcp.CallToolResult {
	r := text(fmt.Sprintf(format, a...))
	r.IsError = true
	return r
}

// Serve listens on the socket until ctx ends.
func Serve(ctx context.Context, opt Options) error {
	if opt.PublicURL == "" || opt.Socket == "" || opt.API == "" {
		return errors.New("--socket, --api and --url are required")
	}
	s := New(opt)
	os.Remove(opt.Socket)
	ln, err := net.Listen("unix", opt.Socket)
	if err != nil {
		return err
	}
	defer os.Remove(opt.Socket)
	if err := os.Chmod(opt.Socket, 0o660); err != nil {
		return err
	}
	if opt.Group != "" {
		gid, err := strconv.Atoi(opt.Group)
		if err != nil {
			if g, lerr := user.LookupGroup(opt.Group); lerr == nil {
				gid, _ = strconv.Atoi(g.Gid)
			}
		}
		if gid > 0 {
			os.Chown(opt.Socket, -1, gid)
		}
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	opt.Log.Info("MCP service started", "url", opt.PublicURL, "socket", opt.Socket)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
