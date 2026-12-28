package api

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/oauth"
	"github.com/mycollablab/ngmym/internal/store"
)

// Signing in through external identity providers (OpenID Connect). A first
// sign-in creates an account without roles; an administrator grants them.
// Signed-in users link a provider account from their settings.

const oidcCookie = "ngmym_oidc"

func (s *server) registerIdP() {
	// The sign-in page reads a message signInError sealed for it.
	s.mux.Handle("GET /api/v1/auth/signin-error", s.guard(levelPublic, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		var m signInMessage
		if s.Box == nil || oauth.Open(s.Box, signInErrorPurpose, r.URL.Query().Get("e"), &m) != nil || m.Expires < s.Now().Unix() {
			writeJSON(w, http.StatusOK, map[string]string{"message": "Signing in through the identity provider failed."})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": m.Message})
	}))
	// The sign-in page lists the enabled providers.
	s.mux.Handle("GET /api/v1/auth/providers/public", s.guard(levelPublic, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		out := []map[string]string{}
		if s.idp != nil {
			for _, p := range s.idp.Providers(r.Context()) {
				if p.Enabled {
					out = append(out, map[string]string{"id": p.ID, "label": p.Label})
				}
			}
		}
		writeJSON(w, http.StatusOK, out)
	}))
	s.mux.Handle("GET /api/v1/auth/providers", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		if s.idp == nil {
			writeJSON(w, http.StatusOK, map[string]any{"providers": []oauth.Provider{}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"providers": withoutSecrets(s.idp.Providers(r.Context())), "callback": s.issuer(r) + "/auth/oidc/{id}/callback"})
	}))
	s.mux.Handle("PUT /api/v1/auth/providers", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.idp == nil {
			writeError(w, http.StatusServiceUnavailable, "identity providers are not available on this server")
			return
		}
		var in []oauth.Provider
		if !decode(w, r, &in) {
			return
		}
		saved, err := s.idp.SaveProviders(r.Context(), in)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		names := []string{}
		for _, p := range saved {
			names = append(names, p.ID)
		}
		s.Store.Audit(r.Context(), id.User.ID, "update", "identity_providers", 0, map[string]any{"providers": names})
		writeJSON(w, http.StatusOK, map[string]any{"providers": withoutSecrets(saved), "callback": s.issuer(r) + "/auth/oidc/{id}/callback"})
	}))

	// Linked provider accounts: one's own, or everyone's for administrators.
	s.mux.Handle("GET /api/v1/auth/identities", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if id.User.ID == 0 {
			// ListIdentities(0) means everyone's; a stand-in user has none.
			writeJSON(w, http.StatusOK, map[string]any{"identities": []any{}, "has_password": false})
			return
		}
		ids, err := s.Store.ListIdentities(r.Context(), id.User.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"identities": ids, "has_password": id.User.PasswordHash != ""})
	}))
	s.mux.Handle("DELETE /api/v1/auth/identities/{id}", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if id.Kind != "session" {
			writeError(w, http.StatusForbidden, "only from a signed-in session")
			return
		}
		err := s.Store.UnlinkIdentity(r.Context(), id.User.ID, pathID(r))
		if errors.Is(err, store.ErrLastLogin) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "unlink", "identity", pathID(r), nil)
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.Handle("GET /api/v1/identities", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		ids, err := s.Store.ListIdentities(r.Context(), 0)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ids)
	}))

	// The browser's round trip to the provider.
	s.mux.HandleFunc("GET /auth/oidc/{id}/start", s.oidcStart)
	s.mux.HandleFunc("GET /auth/oidc/{id}/callback", s.oidcCallback)
}

func (s *server) oidcRedirect(r *http.Request, providerID string) string {
	return s.issuer(r) + "/auth/oidc/" + providerID + "/callback"
}

// safeReturn keeps a return address inside the web interface.
func safeReturn(v string) string {
	if !strings.HasPrefix(v, "#/") || strings.ContainsAny(v, "\r\n\\") || len(v) > 4000 {
		return "#/"
	}
	return v
}

// signInError sends the browser to the sign-in page with a message.
// withoutSecrets drops the sealed client secrets before providers leave
// the server: has_secret says enough.
func withoutSecrets(ps []oauth.Provider) []oauth.Provider {
	out := slices.Clone(ps)
	for k := range out {
		out[k].SealedSecret = nil
	}
	return out
}

const signInErrorPurpose = "signin-error"

type signInMessage struct {
	Message string `json:"m"`
	Expires int64  `json:"e"`
}

// signInError sends the browser to the sign-in page with a message. The
// message is sealed, so the page only shows what this server wrote: a link
// cannot put text of its own choosing on the real sign-in page.
func (s *server) signInError(w http.ResponseWriter, r *http.Request, msg string) {
	v := "failed"
	if s.Box != nil {
		if sealed, err := oauth.Seal(s.Box, signInErrorPurpose, signInMessage{msg, s.Now().Add(10 * time.Minute).Unix()}); err == nil {
			v = sealed
		}
	}
	http.Redirect(w, r, "/#/login?error="+url.QueryEscape(v), http.StatusFound)
}

func (s *server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.idp == nil {
		s.signInError(w, r, "Identity providers are not available on this server.")
		return
	}
	p, ok := s.idp.Provider(r.Context(), r.PathValue("id"))
	if !ok {
		s.signInError(w, r, "This sign-in option is not enabled.")
		return
	}
	var link int64
	ret := safeReturn(r.URL.Query().Get("return"))
	if r.URL.Query().Get("link") == "1" {
		// Linking needs the signed-in user (this request is a same-site
		// navigation from the settings page, so the session cookie comes).
		id, err := s.identify(r)
		if err != nil || id == nil || id.Kind != "session" {
			s.signInError(w, r, "Sign in first, then link the account from your settings.")
			return
		}
		link, ret = id.User.ID, "#/settings"
	}
	dest, cookie, err := s.idp.Begin(r.Context(), p, s.oidcRedirect(r, p.ID), link, ret, s.Now())
	if err != nil {
		s.Log.Warn("starting a sign-in at an identity provider failed", "provider", p.ID, "err", err)
		s.signInError(w, r, "The identity provider could not be reached: "+err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: cookie, Path: "/auth/oidc/", MaxAge: 600, HttpOnly: true,
		// Lax: the provider sends the browser back with a cross-site navigation.
		SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"})
	http.Redirect(w, r, dest, http.StatusFound)
}

var oauthErrorCode = regexp.MustCompile(`^[a-z_]{1,40}$`)

func (s *server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("id")
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/auth/oidc/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if s.idp == nil {
		s.signInError(w, r, "Identity providers are not available on this server.")
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// Anyone can open this address with any query, so only a plain
		// error code is repeated, and the provider's description is not.
		if !oauthErrorCode.MatchString(e) {
			e = "unknown error"
		}
		s.signInError(w, r, "The identity provider did not sign you in ("+e+").")
		return
	}
	c, err := r.Cookie(oidcCookie)
	if err != nil {
		s.signInError(w, r, oauth.ErrFlow.Error())
		return
	}
	res, err := s.idp.Finish(r.Context(), providerID, s.oidcRedirect(r, providerID), q.Get("code"), q.Get("state"), c.Value, s.Now())
	if err != nil {
		s.Log.Warn("a sign-in at an identity provider failed", "provider", providerID, "err", err)
		s.signInError(w, r, err.Error())
		return
	}
	ctx, cl := r.Context(), res.Claims
	if res.LinkUser != 0 {
		err := s.Store.LinkIdentity(ctx, res.LinkUser, res.Provider, cl.Subject, cl.Email)
		switch {
		case errors.Is(err, store.ErrConflict):
			http.Redirect(w, r, "/#/settings?link_error=conflict", http.StatusFound)
		case err != nil:
			s.fail(w, err)
		default:
			s.Store.Audit(ctx, res.LinkUser, "link", "identity", 0, map[string]string{"provider": res.Provider})
			http.Redirect(w, r, "/#/settings?linked=1", http.StatusFound)
		}
		return
	}
	u, err := s.Store.UserByIdentity(ctx, res.Provider, cl.Subject)
	switch {
	case err == nil:
		if cl.Email != "" {
			s.Store.UpdateIdentityEmail(ctx, res.Provider, cl.Subject, cl.Email)
		}
	case errors.Is(err, store.ErrNotFound):
		email := strings.TrimSpace(cl.Email)
		if email == "" || cl.EmailVerified != nil && !*cl.EmailVerified {
			s.signInError(w, r, "The identity provider did not confirm an email address for this account, which ngmym needs to create one.")
			return
		}
		name := strings.TrimSpace(cl.Name)
		if name == "" {
			name = email
		}
		u, err = s.Store.CreateExternalUser(ctx, email, name, res.Provider, cl.Subject)
		if errors.Is(err, store.ErrConflict) {
			// Never take over an existing account by its email: the user
			// proves they own it by signing in, then links the provider.
			s.signInError(w, r, "An account with the email "+email+" already exists. Sign in with its password, then link this provider under Settings.")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(ctx, u.ID, "create", "user", u.ID, map[string]string{"email": u.Email, "via": res.Provider})
		s.Log.Info("account created by a first sign-in; it has no roles until an administrator grants them", "email", u.Email, "provider", res.Provider)
	default:
		s.fail(w, err)
		return
	}
	if u.Disabled {
		s.signInError(w, r, "This account is disabled.")
		return
	}
	if err := s.createSession(w, r, u); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Audit(ctx, u.ID, "login", "user", u.ID, map[string]string{"via": res.Provider})
	http.Redirect(w, r, "/"+safeReturn(res.Return), http.StatusFound)
}
