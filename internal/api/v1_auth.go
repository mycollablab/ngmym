package api

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/enrich"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

func isValidation(err error, out *interface{ Error() string }) bool {
	if validate.Is(err) {
		var v *validate.Error
		errors.As(err, &v)
		*out = v
		return true
	}
	return false
}

// SetupTokenKey holds the hex SHA-256 of the one-time setup token while no
// user exists.
const SetupTokenKey = "auth.setup_token_hash"

func (s *server) registerAuth() {
	s.mux.Handle("GET /api/v1/setup", s.guard(levelPublic, s.setupStatus))
	s.mux.Handle("POST /api/v1/setup", s.guard(levelPublic, s.setup))
	s.mux.Handle("POST /api/v1/auth/login", s.guard(levelPublic, s.login))
	s.mux.Handle("POST /api/v1/auth/logout", s.guard(levelAuth, s.logout))
	s.mux.Handle("GET /api/v1/auth/me", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		// The user, plus how they are signed in and what that allows.
		writeJSON(w, http.StatusOK, struct {
			store.User
			HasPassword bool     `json:"has_password"`
			Via         string   `json:"via"`
			Scopes      []string `json:"scopes"`
			MCP         bool     `json:"mcp"` // a token issued for the MCP address
		}{id.User, id.User.PasswordHash != "", id.Kind, sortedScopes(id.scopes), id.mcp})
	}))
	s.mux.Handle("POST /api/v1/auth/password", s.guard(levelAuth, s.changePassword))

	s.mux.Handle("GET /api/v1/users", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		users, err := s.Store.ListUsers(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, users)
	}))
	s.mux.Handle("POST /api/v1/users", s.guard(levelAdmin, s.createUser))
	s.mux.Handle("DELETE /api/v1/users/{id}", s.guard(levelAdmin, s.deleteUser))
	s.mux.Handle("PUT /api/v1/users/{id}", s.guard(levelAdmin, s.updateUser))

	s.mux.Handle("GET /api/v1/tokens", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		toks, err := s.Store.ListAPITokens(r.Context(), id.User.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, toks)
	}))
	s.mux.Handle("POST /api/v1/tokens", s.guard(levelAuth, s.createToken))
	s.mux.Handle("DELETE /api/v1/tokens/{id}", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		if err := s.Store.DeleteAPIToken(r.Context(), id.User.ID, n); err != nil {
			s.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	// Who changed what, newest first. ?before=<id> pages back.
	s.mux.Handle("GET /api/v1/audit", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		entries, err := s.Store.ListAudit(r.Context(), 100, before)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, entries)
	}))

	s.mux.Handle("GET /api/v1/settings", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		out := map[string]any{
			"analytics_retention_hours": int(s.Retention() / time.Hour),
			// Whether this server records analytics at all, and if not, why.
			"analytics_enabled":    s.AnalyticsOff == "",
			"analytics_off_reason": s.AnalyticsOff,
			// Where visitor locations come from: "" when they are not looked up.
			"geo_source": "",
		}
		if s.Visitors != nil {
			if v, err := s.Visitors.Settings(r.Context()); err == nil && s.Visitors.Status().State == "ready" {
				out["geo_source"] = v.GeoSource
			}
		}
		writeJSON(w, http.StatusOK, out)
	}))
	s.mux.Handle("PUT /api/v1/settings", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			RetentionHours int `json:"analytics_retention_hours"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.RetentionHours < 1 || in.RetentionHours > 24*365 {
			writeError(w, http.StatusBadRequest, "analytics_retention_hours must be between 1 and 8760")
			return
		}
		if err := s.Store.SetSetting(r.Context(), "analytics.retention_hours", in.RetentionHours); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "update", "settings", 0, in)
		writeJSON(w, http.StatusOK, map[string]any{"analytics_retention_hours": in.RetentionHours})
	}))
}

// visitorSettings serves the visitor analytics settings: the IP database
// and shortening of stored addresses. They belong to this server.
func (s *server) registerVisitorSettings() {
	unavailable := func(w http.ResponseWriter) bool {
		if s.Visitors == nil {
			writeError(w, http.StatusNotFound, "analytics are off on this server")
			return true
		}
		return false
	}
	s.mux.Handle("GET /api/v1/settings/visitors", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		if unavailable(w) {
			return
		}
		set, err := s.Visitors.Settings(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"settings": set, "geo": s.Visitors.Status()})
	}))
	s.mux.Handle("PUT /api/v1/settings/visitors", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if unavailable(w) {
			return
		}
		var in enrich.Settings
		if !decode(w, r, &in) {
			return
		}
		set, err := s.Visitors.Update(r.Context(), in)
		if errors.Is(err, enrich.ErrInvalid) {
			writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), enrich.ErrInvalid.Error()+": "))
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		logged := in
		logged.LicenseKey = "" // never into the audit log
		s.Store.Audit(r.Context(), id.User.ID, "update", "visitor_settings", 0, logged)
		writeJSON(w, http.StatusOK, map[string]any{"settings": set, "geo": s.Visitors.Status()})
	}))
	s.mux.Handle("POST /api/v1/settings/visitors/update", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		if unavailable(w) {
			return
		}
		s.Visitors.UpdateNow()
		w.WriteHeader(http.StatusAccepted)
	}))
}

func (s *server) setupStatus(w http.ResponseWriter, r *http.Request, _ *identity) {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"needs_setup": n == 0})
}

type credentials struct {
	Token    string `json:"token,omitempty"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

// setup creates the first administrator. It needs the one-time token that
// was printed by "ngmym install" or logged at first start.
func (s *server) setup(w http.ResponseWriter, r *http.Request, _ *identity) {
	var in credentials
	if !decode(w, r, &in) {
		return
	}
	ctx, ip := r.Context(), "setup:"+limitKey(clientIP(r))
	if !s.ipLimit.Allowed(ip, s.Now()) {
		writeError(w, http.StatusTooManyRequests, auth.ErrRateLimited.Error())
		return
	}
	var want string
	if err := s.Store.Setting(ctx, SetupTokenKey, &want); err != nil {
		writeError(w, http.StatusConflict, "setup has already been completed")
		return
	}
	got := hex.EncodeToString(auth.HashToken(in.Token))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		s.ipLimit.Fail(ip, s.Now())
		writeError(w, http.StatusForbidden, "invalid setup token")
		return
	}
	hash, ok := s.newPasswordHash(w, &in)
	if !ok {
		return
	}
	u, err := s.Store.CreateFirstUser(ctx, in.Email, in.Name, hash)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "setup has already been completed")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(ctx, u.ID, "setup", "user", u.ID, nil)
	s.startSession(w, r, u)
}

// newPasswordHash validates the email, name and password of in and hashes
// the password. It writes the error response itself.
func (s *server) newPasswordHash(w http.ResponseWriter, in *credentials) (string, bool) {
	email, err := validate.Email(in.Email)
	if err == nil {
		err = validate.Password(in.Password)
	}
	if err != nil {
		s.fail(w, err)
		return "", false
	}
	in.Email = email
	if in.Name == "" {
		in.Name = email
	}
	if len(in.Name) > 200 {
		writeError(w, http.StatusBadRequest, "name too long")
		return "", false
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		s.fail(w, err)
		return "", false
	}
	return hash, true
}

func (s *server) login(w http.ResponseWriter, r *http.Request, _ *identity) {
	var in credentials
	if !decode(w, r, &in) {
		return
	}
	// The per-account limit is tied to the caller's address as well, so
	// someone guessing from elsewhere cannot lock the real owner out.
	// IPv6 addresses count per /64 (one network hands out the whole range).
	// Across all addresses an account gets a generous overall limit, so a
	// guesser with many addresses is slowed down too.
	src := limitKey(clientIP(r))
	email := strings.ToLower(in.Email)
	now, ip, acc, all := s.Now(), "ip:"+src, "acc:"+email+"|"+src, "all:"+email
	if !s.ipLimit.Allowed(ip, now) || !s.accLimit.Allowed(acc, now) || !s.accTotal.Allowed(all, now) {
		writeError(w, http.StatusTooManyRequests, auth.ErrRateLimited.Error())
		return
	}
	// The attempt is counted before the password is checked: a burst of
	// parallel requests must not all get past the limit while the first
	// ones are still being hashed.
	s.ipLimit.Fail(ip, now)
	s.accLimit.Fail(acc, now)
	s.accTotal.Fail(all, now)
	u, err := s.Store.UserByEmail(r.Context(), in.Email)
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.VerifyDummy(in.Password) // same cost as a real check
	case err != nil:
		s.fail(w, err)
		return
	}
	if err != nil || u.Disabled || !auth.VerifyPassword(u.PasswordHash, in.Password) {
		writeError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	s.accLimit.Reset(acc)
	s.startSession(w, r, u)
}

// limitKey is the address rate limits count by: an IPv4 address, or the
// /64 network of an IPv6 address.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() || a.Is4In6() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

func (s *server) startSession(w http.ResponseWriter, r *http.Request, u store.User) {
	if err := s.createSession(w, r, u); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

// createSession stores a new session for u and sets its cookie.
func (s *server) createSession(w http.ResponseWriter, r *http.Request, u store.User) error {
	token, hash, err := auth.NewToken("")
	if err != nil {
		return err
	}
	expires := s.Now().Add(auth.SessionTTL)
	ua := r.UserAgent()
	if len(ua) > 512 {
		ua = ua[:512]
	}
	if err := s.Store.CreateSession(r.Context(), hash, u.ID, expires.Unix(), ua, clientIP(r)); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: auth.SessionCookie, Value: token, Path: "/", Expires: expires,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
	return nil
}

func (s *server) logout(w http.ResponseWriter, r *http.Request, id *identity) {
	if id.SessionID != nil {
		if err := s.Store.DeleteSession(r.Context(), id.SessionID); err != nil {
			s.fail(w, err)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: auth.SessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) changePassword(w http.ResponseWriter, r *http.Request, id *identity) {
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decode(w, r, &in) {
		return
	}
	if id.ViaToken {
		writeError(w, http.StatusForbidden, "passwords can only be changed from a signed-in session")
		return
	}
	// An account made by a first sign-in at an identity provider has no
	// password yet: it may set one without a current one.
	if id.User.PasswordHash != "" && !auth.VerifyPassword(id.User.PasswordHash, in.Current) {
		writeError(w, http.StatusForbidden, "current password is wrong")
		return
	}
	if err := validate.Password(in.New); err != nil {
		s.fail(w, err)
		return
	}
	hash, err := auth.HashPassword(in.New)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Changing the password ends every session and OAuth sign-in of the
	// user, this one too. Their API tokens stay: they are not sign-ins.
	if err := s.Store.SetPassword(r.Context(), id.User.ID, hash, false); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(r.Context(), id.User.ID, "password", "user", id.User.ID, nil)
	s.startSession(w, r, id.User)
}

func (s *server) createUser(w http.ResponseWriter, r *http.Request, id *identity) {
	var in struct {
		credentials
		access
	}
	if !decode(w, r, &in) {
		return
	}
	if err := in.access.normalize(); err != nil {
		s.fail(w, err)
		return
	}
	hash, ok := s.newPasswordHash(w, &in.credentials)
	if !ok {
		return
	}
	u, err := s.Store.CreateUser(r.Context(), in.Email, in.Name, hash, in.IsAdmin)
	if err == nil {
		if err = s.Store.SetUserAccess(r.Context(), u.ID, in.IsAdmin, in.Roles, in.Scope); err == nil {
			u, err = s.Store.UserByID(r.Context(), u.ID)
		}
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(r.Context(), id.User.ID, "create", "user", u.ID, map[string]any{"email": u.Email, "is_admin": u.IsAdmin})
	writeJSON(w, http.StatusCreated, u)
}

// access is what an administrator grants a user.
type access struct {
	IsAdmin bool     `json:"is_admin"`
	Roles   []string `json:"roles"` // config_read, config_write, analytics, mcp
	Scope   []string `json:"scope"` // ["*"] or domains; empty means everything
}

func (a *access) normalize() error {
	// Roles left out entirely: a regular user who can do everything except
	// administer. An explicit empty list is a mistake and is refused below.
	if a.Roles == nil && !a.IsAdmin {
		a.Roles = []string{RoleConfigRead, RoleConfigWrite, RoleAnalytics}
	}
	seen := map[string]bool{}
	roles := []string{}
	for _, r := range a.Roles {
		if !ValidRoles[r] {
			return &validate.Error{Msg: "roles must be config_read, config_write, analytics or mcp"}
		}
		if !seen[r] {
			seen[r] = true
			roles = append(roles, r)
		}
	}
	a.Roles = roles
	if !a.IsAdmin && len(roles) == 0 {
		return &validate.Error{Msg: "give the user at least one role, or make them an administrator"}
	}
	scope := []string{}
	for _, d := range a.Scope {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if d == "*" || strings.EqualFold(d, "all") {
			scope = []string{"*"}
			break
		}
		name, err := validate.Domain(d)
		if err != nil {
			return &validate.Error{Msg: "scope entries are domains such as app.example.com or *.example.com: " + err.Error()}
		}
		scope = append(scope, name)
	}
	if len(scope) == 0 || a.IsAdmin {
		scope = []string{"*"}
	}
	a.Scope = scope
	return nil
}

// updateUser changes a user's roles and scope.
func (s *server) updateUser(w http.ResponseWriter, r *http.Request, id *identity) {
	var in struct {
		access
		Disabled *bool  `json:"disabled"` // true ends the account's sessions and tokens
		Password string `json:"password"` // a new password, set by the administrator
	}
	if !decode(w, r, &in) {
		return
	}
	if err := in.normalize(); err != nil {
		s.fail(w, err)
		return
	}
	userID := pathID(r)
	if in.Password != "" {
		if err := validate.Password(in.Password); err != nil {
			s.fail(w, err)
			return
		}
	}
	if in.Disabled != nil && *in.Disabled && userID == id.User.ID {
		writeError(w, http.StatusConflict, "you cannot disable your own account")
		return
	}
	err := s.Store.SetUserAccess(r.Context(), userID, in.IsAdmin, in.Roles, in.Scope)
	if err == nil && in.Disabled != nil {
		err = s.Store.SetUserDisabled(r.Context(), userID, *in.Disabled)
	}
	if errors.Is(err, store.ErrLastAdmin) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err == nil && in.Password != "" {
		var hash string
		if hash, err = auth.HashPassword(in.Password); err == nil {
			// Ends the user's sessions and OAuth sign-ins; resetting someone
			// else's password also revokes their API tokens.
			err = s.Store.SetPassword(r.Context(), userID, hash, userID != id.User.ID)
		}
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(r.Context(), id.User.ID, "update", "user", userID, map[string]any{"access": in.access, "disabled": in.Disabled, "password_changed": in.Password != ""})
	u, err := s.Store.UserByID(r.Context(), userID)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *server) deleteUser(w http.ResponseWriter, r *http.Request, id *identity) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if err := s.Store.DeleteUser(r.Context(), n); err != nil {
		if err.Error() == "cannot delete the last admin" {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		s.fail(w, err)
		return
	}
	s.Store.Audit(r.Context(), id.User.ID, "delete", "user", n, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) createToken(w http.ResponseWriter, r *http.Request, id *identity) {
	var in struct {
		Name          string   `json:"name"`
		Scopes        string   `json:"scopes"`  // space separated; "read" and "write" still work
		Domains       []string `json:"domains"` // limit to these domains (inside the account's own)
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Scopes == "" {
		in.Scopes = "read"
	}
	if in.Name == "" || len(in.Name) > 100 || in.ExpiresInDays < 0 || in.ExpiresInDays > 3650 {
		writeError(w, http.StatusBadRequest, "name is required (up to 100 characters), expires_in_days between 0 and 3650")
		return
	}
	if id.ViaToken {
		writeError(w, http.StatusForbidden, "tokens can only be created from a signed-in session")
		return
	}
	scopes := in.Scopes
	if scopes != "read" && scopes != "write" {
		list, err := parseScopes(scopes, false)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		mine := roleScopes(id.User)
		for _, sc := range list {
			if !isPermissionScope(sc) {
				writeError(w, http.StatusBadRequest, sc+" is for OAuth applications, not for API tokens")
				return
			}
			if !mine[sc] {
				writeError(w, http.StatusForbidden, "your account cannot grant "+sc)
				return
			}
		}
		if len(list) == 0 {
			writeError(w, http.StatusBadRequest, "choose at least one scope")
			return
		}
		scopes = strings.Join(list, " ")
	}
	domains := []string{}
	for _, d := range in.Domains {
		if d = strings.TrimSpace(d); d == "" || d == "*" {
			continue
		}
		name, err := validate.Domain(d)
		if err != nil {
			writeError(w, http.StatusBadRequest, "domains are such as app.example.com or *.example.com: "+err.Error())
			return
		}
		domains = append(domains, name)
	}
	token, hash, err := auth.NewToken(auth.TokenPrefix)
	if err != nil {
		s.fail(w, err)
		return
	}
	var expires *int64
	if in.ExpiresInDays > 0 {
		e := s.Now().Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour).Unix()
		expires = &e
	}
	t, err := s.Store.CreateScopedAPIToken(r.Context(), id.User.ID, in.Name, hash, scopes, domains, expires)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(r.Context(), id.User.ID, "create", "api_token", t.ID, map[string]any{"name": t.Name, "scopes": t.Scopes, "domains": t.Domains})
	// The secret is shown once; only its hash is stored.
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "info": t})
}
