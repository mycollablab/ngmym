package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

func (s *server) registerHosts() {
	s.mux.Handle("GET /api/v1/proxy-hosts", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		hosts, err := s.Store.ListProxyHosts(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, visibleHosts(id, hosts))
	}))
	s.mux.Handle("GET /api/v1/proxy-hosts/{id}", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		h, err := s.Store.ProxyHost(r.Context(), pathID(r))
		if err == nil && !id.coversAll(h.Domains) {
			err = store.ErrNotFound // outside the scope: as if it did not exist
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, h)
	}))
	s.mux.Handle("POST /api/v1/proxy-hosts", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		s.saveHost(w, r, id, 0)
	}))
	s.mux.Handle("PUT /api/v1/proxy-hosts/{id}", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		s.saveHost(w, r, id, pathID(r))
	}))
	s.mux.Handle("DELETE /api/v1/proxy-hosts/{id}", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		hostID := pathID(r)
		if old, err := s.Store.ProxyHost(r.Context(), hostID); err != nil || !id.coversAll(old.Domains) {
			s.fail(w, store.ErrNotFound)
			return
		}
		if err := s.Store.DeleteProxyHost(r.Context(), hostID); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "delete", "proxy_host", hostID, nil)
		writeJSON(w, http.StatusOK, map[string]any{"apply": s.redact(id, s.apply(r, id))})
	}))
	// Purging raises the host's cache epoch, which is part of its cache key:
	// everything cached before becomes unreachable and expires on its own.
	s.mux.Handle("POST /api/v1/proxy-hosts/{id}/purge-cache", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		h, err := s.Store.ProxyHost(r.Context(), pathID(r))
		if err != nil || !id.coversAll(h.Domains) {
			s.fail(w, store.ErrNotFound)
			return
		}
		if !h.Caching {
			writeError(w, http.StatusBadRequest, "caching is not enabled on this host")
			return
		}
		h.Options.CacheEpoch++
		if _, err := s.Store.UpdateProxyHost(r.Context(), h); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "purge_cache", "proxy_host", h.ID, nil)
		writeJSON(w, http.StatusOK, map[string]any{"apply": s.redact(id, s.apply(r, id))})
	}))

	// Server-wide option defaults. Hosts inherit what they do not override.
	s.mux.Handle("GET /api/v1/nginx/options", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		writeJSON(w, http.StatusOK, s.Store.NginxDefaults(r.Context()))
	}))
	s.mux.Handle("PUT /api/v1/nginx/options", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if !id.all() {
			writeError(w, http.StatusForbidden, "the defaults affect every host; this account is limited to some domains")
			return
		}
		var o store.NginxOptions
		if !decode(w, r, &o) {
			return
		}
		if err := validate.NginxOptions(&o, false); err != nil {
			s.fail(w, err)
			return
		}
		if err := s.Store.SetNginxDefaults(r.Context(), o); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "update", "nginx_options", 0, o)
		writeJSON(w, http.StatusOK, map[string]any{"options": o, "apply": s.redact(id, s.apply(r, id))})
	}))
}

// pathID returns the {id} path value, or -1 (which matches no row).
func pathID(r *http.Request) int64 {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n < 1 {
		return -1
	}
	return n
}

// hostResponse is a saved host plus what happened when nginx was asked to
// load it. The host is stored even when the apply fails: nginx then keeps
// serving the previous configuration and "apply" says why.
type hostResponse struct {
	store.ProxyHost
	Apply *nginx.Result `json:"apply"`
}

func (s *server) saveHost(w http.ResponseWriter, r *http.Request, id *identity, hostID int64) {
	// Defaults for fields the client leaves out.
	h := store.ProxyHost{Enabled: true, HTTP2: true, Analytics: true, ErrorPages: true, ForwardScheme: "http", Mode: "proxy", StaticFallback: true}
	// A static host carries its files: up to 2 MB of text, more once it is
	// escaped as JSON.
	if !decodeLimit(w, r, &h, 6<<20) {
		return
	}
	h.ID = hostID
	if err := validate.ProxyHost(&h); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.checkTargets(r.Context(), id, hostTargets(h)...); err != nil {
		s.fail(w, err)
		return
	}
	// Scope: the domains asked for must be inside it, and so must the host
	// being changed.
	if !id.coversAll(h.Domains) {
		writeError(w, http.StatusForbidden, errOutOfScope)
		return
	}
	if hostID != 0 && !id.all() {
		if old, err := s.Store.ProxyHost(r.Context(), hostID); err != nil || !id.coversAll(old.Domains) {
			s.fail(w, store.ErrNotFound)
			return
		}
	}
	if err := s.adminDomainTaken(r, h.Domains); err != nil {
		s.fail(w, err)
		return
	}
	// Raw nginx configuration is loaded by nginx's root process, so only
	// administrators may set or change it. Others can still edit the rest
	// of a host that carries some.
	if !id.User.IsAdmin {
		var before store.ProxyHost
		if hostID != 0 {
			var err error
			if before, err = s.Store.ProxyHost(r.Context(), hostID); err != nil {
				s.fail(w, err)
				return
			}
		}
		if rawConfig(h) != rawConfig(before) {
			writeError(w, http.StatusForbidden, errAdminConfig)
			return
		}
	}
	// If nginx rejects this change it is undone, so that one bad host
	// cannot block everybody's later changes. That only makes sense while
	// the database and nginx agree: when an earlier change is already
	// pending, this save may be the repair.
	inSync := false
	if s.Applier != nil {
		pending, err := s.Applier.Pending(r.Context())
		inSync = err == nil && !pending
	}
	wasSkipped := s.isSkipped("proxy", hostID)
	var before *store.ProxyHost
	if hostID != 0 {
		if old, err := s.Store.ProxyHost(r.Context(), hostID); err == nil {
			before = &old
		}
	}
	var hadCert *int64
	if before != nil {
		hadCert = before.CertificateID
	}
	if !s.certAllowed(r, id, h.CertificateID, hadCert) {
		writeError(w, http.StatusForbidden, errCertScope)
		return
	}
	// The cache epoch only moves through a purge.
	h.Options.CacheEpoch = 0
	if hostID != 0 {
		old, err := s.Store.ProxyHost(r.Context(), hostID)
		if err != nil {
			s.fail(w, err)
			return
		}
		h.Options.CacheEpoch = old.Options.CacheEpoch
	}
	// The challenge cookie is signed with a key every node shares; make it
	// before the first host that needs it is rendered.
	if b := h.Options.Bots; b != nil && b.ChallengeOn() {
		if _, err := s.Store.EnsureBotSecret(r.Context()); err != nil {
			s.fail(w, err)
			return
		}
	}
	var saved store.ProxyHost
	var err error
	action, status := "update", http.StatusOK
	if hostID == 0 {
		action, status = "create", http.StatusCreated
		saved, err = s.Store.CreateProxyHost(r.Context(), h)
	} else {
		saved, err = s.Store.UpdateProxyHost(r.Context(), h)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	res := s.apply(r, id)
	if res != nil && (inSync && (res.Status == nginx.StatusFailedTest || res.Status == "error") || s.newlySkipped(res, "proxy", saved.ID, wasSkipped)) {
		reason := res.Error
		for _, k := range res.Skipped {
			if k.Kind == "proxy" && k.ID == saved.ID {
				reason = k.Error
			}
		}
		res.Error = reason
		if before != nil {
			_, err = s.Store.UpdateProxyHost(r.Context(), *before)
		} else {
			err = s.Store.DeleteProxyHost(r.Context(), saved.ID)
		}
		if err != nil {
			s.Log.Error("could not undo a rejected host change", "host", saved.ID, "err", err)
		} else {
			s.Store.Audit(r.Context(), id.User.ID, "rejected", "proxy_host", saved.ID, nil)
			s.apply(r, id) // back to the configuration without this change
			writeError(w, http.StatusUnprocessableEntity, "nginx rejected this change, so it was not saved.\n"+res.Error)
			return
		}
	}
	s.Store.Audit(r.Context(), id.User.ID, action, "proxy_host", saved.ID, saved)
	writeJSON(w, status, hostResponse{saved, s.redact(id, res)})
}

const errAdminConfig = "only administrators can set or change custom nginx configuration"

// rawConfig is everything in a proxy host that reaches nginx unvalidated.
func rawConfig(h store.ProxyHost) string {
	var b strings.Builder
	b.WriteString(h.AdvancedConfig)
	for _, l := range h.Locations {
		if l.AdvancedConfig != "" {
			b.WriteString("\x00" + l.Match + "\x00" + l.AdvancedConfig)
		}
	}
	return b.String()
}

// isSkipped reports whether a host is currently left out of the live
// configuration because nginx refuses it.
func (s *server) isSkipped(kind string, id int64) bool {
	if s.Applier == nil || id == 0 {
		return false
	}
	for _, k := range nginx.SkippedHosts(s.ConfDir) {
		if k.Kind == kind && k.ID == id {
			return true
		}
	}
	return false
}

// newlySkipped reports whether this apply left the given host out although
// it was live before: the change just saved is what nginx refuses.
func (s *server) newlySkipped(res *nginx.Result, kind string, id int64, was bool) bool {
	if res == nil || was {
		return false
	}
	for _, k := range res.Skipped {
		if k.Kind == kind && k.ID == id {
			return true
		}
	}
	return false
}

// redact hides nginx's message from non-administrators. It can quote lines
// of other people's hosts or of files only root can read. (A rejection of
// the caller's own change is reported in full by the handler that undid it.)
func (s *server) redact(id *identity, res *nginx.Result) *nginx.Result {
	if res == nil || id.User.IsAdmin || res.Status == nginx.StatusHeld {
		return res
	}
	if res.Error == "" {
		if len(res.Skipped) == 0 {
			return res
		}
		out := *res
		out.Skipped = hideSkipErrors(out.Skipped)
		return &out
	}
	out := *res
	out.Error = "nginx did not accept the configuration; details are visible to administrators"
	out.Skipped = hideSkipErrors(out.Skipped)
	return &out
}

// apply asks the Applier to make the database state live and waits for the
// outcome so errors surface inline. nil when nginx management is disabled.
func (s *server) apply(r *http.Request, id *identity) *nginx.Result {
	if s.Applier == nil {
		return nil
	}
	res, err := s.Applier.Apply(r.Context(), id.User.ID)
	if err != nil {
		s.Log.Error("apply failed", "err", err)
		return &nginx.Result{Status: "error", Error: err.Error()}
	}
	return &res
}

func (s *server) registerNginx() {
	unavailable := func(w http.ResponseWriter) bool {
		if s.Applier == nil {
			writeError(w, http.StatusServiceUnavailable, "nginx management is disabled")
			return true
		}
		return false
	}
	s.mux.Handle("POST /api/v1/nginx/apply", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if unavailable(w) {
			return
		}
		// Asked for as such: this also ends the hold a rollback leaves.
		// Like the rollback itself, ending it needs an account without a domain limit.
		do := s.Applier.ApplyNow
		if !id.all() {
			do = s.Applier.Apply
		}
		res, err := do(r.Context(), id.User.ID)
		if err != nil {
			s.Log.Error("apply failed", "err", err)
			res = nginx.Result{Status: "error", Error: err.Error()}
		}
		writeJSON(w, http.StatusOK, s.redact(id, &res))
	}))
	s.mux.Handle("GET /api/v1/nginx/revisions", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		revs, err := s.Store.ListRevisions(r.Context(), 100)
		if err != nil {
			s.fail(w, err)
			return
		}
		// nginx's messages can quote lines of files only root can read.
		if !id.User.IsAdmin {
			for i := range revs {
				if revs[i].Error != nil {
					hidden := "details are visible to administrators"
					revs[i].Error = &hidden
				}
			}
		}
		writeJSON(w, http.StatusOK, revs)
	}))
	s.mux.Handle("POST /api/v1/nginx/revisions/{id}/rollback", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if unavailable(w) {
			return
		}
		if !id.all() {
			writeError(w, http.StatusForbidden, "a rollback affects every host; this account is limited to some domains")
			return
		}
		res, err := s.Applier.Rollback(r.Context(), pathID(r), id.User.ID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "that generation is no longer on disk")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "rollback", "nginx", pathID(r), res)
		writeJSON(w, http.StatusOK, res)
	}))
}

func hideSkipErrors(in []nginx.Skipped) []nginx.Skipped {
	out := make([]nginx.Skipped, len(in))
	for i, k := range in {
		out[i] = nginx.Skipped{Kind: k.Kind, ID: k.ID, Error: "nginx refuses this host; details are visible to administrators"}
	}
	return out
}
