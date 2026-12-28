package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

// applied wraps a saved object with what nginx said about it, like
// hostResponse does for proxy hosts.
type applied[T any] struct {
	Item  T             `json:"item"`
	Apply *nginx.Result `json:"apply"`
}

// crud registers list/create/update/delete for one kind of object. save
// validates and stores (id 0 creates); every change is applied to nginx and
// the outcome returned with the object.
// scoped describes how a kind of object relates to domains. With domains
// nil the object belongs to no domain (a stream, an access list): anyone
// with the read role sees it, and changing it needs an unlimited scope.
type scoped[T any] struct {
	domains func(T) []string
	id      func(T) int64
}

func crud[T any](s *server, path, kind string, sc scoped[T], list func(*http.Request) ([]T, error),
	save func(r *http.Request, who *identity, id int64, in *T) (T, int64, error), remove func(*http.Request, int64) error, blank func() T) {

	// allowed reports whether the identity may change the stored object objID.
	allowed := func(r *http.Request, who *identity, objID int64) bool {
		if who.all() {
			return true
		}
		if sc.domains == nil {
			return false
		}
		items, err := list(r)
		if err != nil {
			return false
		}
		for _, it := range items {
			if sc.id(it) == objID {
				return who.coversAll(sc.domains(it))
			}
		}
		return false
	}

	s.mux.Handle("GET "+path, s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, who *identity) {
		items, err := list(r)
		if err != nil {
			s.fail(w, err)
			return
		}
		if sc.domains != nil && !who.all() {
			visible := []T{}
			for _, it := range items {
				if who.coversAll(sc.domains(it)) {
					visible = append(visible, it)
				}
			}
			items = visible
		}
		writeJSON(w, http.StatusOK, items)
	}))
	write := func(w http.ResponseWriter, r *http.Request, id *identity, objID int64) {
		in := blank()
		if !decode(w, r, &in) {
			return
		}
		switch {
		case sc.domains == nil && !id.all():
			writeError(w, http.StatusForbidden, "this applies to every host; your account is limited to some domains")
			return
		case sc.domains != nil && !id.coversAll(sc.domains(in)):
			writeError(w, http.StatusForbidden, errOutOfScope)
			return
		case objID != 0 && !allowed(r, id, objID):
			s.fail(w, store.ErrNotFound)
			return
		}
		// As for proxy hosts: a change nginx rejects is undone rather than
		// left in the database for everyone's later applies to trip over.
		skipKind := map[string]string{"redirection_host": "redirect", "dead_host": "dead"}[kind]
		wasSkipped := s.isSkipped(skipKind, objID)
		inSync := false
		var before *T
		if s.Applier != nil && sc.id != nil {
			pending, err := s.Applier.Pending(r.Context())
			inSync = err == nil && !pending
			if items, err := list(r); err == nil && objID != 0 {
				for _, it := range items {
					if sc.id(it) == objID {
						before = &it
					}
				}
			}
		}
		saved, savedID, err := save(r, id, objID, &in)
		if err != nil {
			s.moreFail(w, err)
			return
		}
		action, status := "update", http.StatusOK
		if objID == 0 {
			action, status = "create", http.StatusCreated
		}
		res := s.apply(r, id)
		if res != nil && sc.id != nil && (objID == 0 || before != nil) &&
			(inSync && (res.Status == nginx.StatusFailedTest || res.Status == "error") || s.newlySkipped(res, skipKind, savedID, wasSkipped)) {
			reason := res.Error
			for _, k := range res.Skipped {
				if k.Kind == skipKind && k.ID == savedID {
					reason = k.Error
				}
			}
			var uerr error
			if before != nil {
				_, _, uerr = save(r, id, objID, before)
			} else {
				uerr = remove(r, savedID)
			}
			if uerr != nil {
				s.Log.Error("could not undo a rejected change", "kind", kind, "id", savedID, "err", uerr)
			} else {
				s.Store.Audit(r.Context(), id.User.ID, "rejected", kind, savedID, nil)
				s.apply(r, id)
				if !id.User.IsAdmin && reason == res.Error && !inSync {
					reason = "details are visible to administrators"
				}
				writeError(w, http.StatusUnprocessableEntity, "nginx rejected this change, so it was not saved.\n"+reason)
				return
			}
		}
		s.Store.Audit(r.Context(), id.User.ID, action, kind, savedID, saved)
		writeJSON(w, status, applied[T]{saved, s.redact(id, res)})
	}
	s.mux.Handle("POST "+path, s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) { write(w, r, id, 0) }))
	s.mux.Handle("PUT "+path+"/{id}", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) { write(w, r, id, pathID(r)) }))
	s.mux.Handle("DELETE "+path+"/{id}", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if !allowed(r, id, pathID(r)) {
			if sc.domains == nil {
				writeError(w, http.StatusForbidden, "this applies to every host; your account is limited to some domains")
			} else {
				s.fail(w, store.ErrNotFound)
			}
			return
		}
		if err := remove(r, pathID(r)); err != nil {
			s.moreFail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "delete", kind, pathID(r), nil)
		writeJSON(w, http.StatusOK, map[string]any{"apply": s.redact(id, s.apply(r, id))})
	}))
}

func (s *server) moreFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrInUse):
		writeError(w, http.StatusConflict, "still in use by a proxy host")
	case errors.Is(err, store.ErrNoPassword):
		writeError(w, http.StatusBadRequest, "a new user needs a password")
	case errors.Is(err, errCertOutOfScope):
		writeError(w, http.StatusForbidden, errCertScope)
	case errors.As(err, new(errAdminList)):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errAdminOnly):
		writeError(w, http.StatusForbidden, errAdminConfig)
	case errors.Is(err, errStreamsOff):
		writeError(w, http.StatusConflict, err.Error())
	default:
		s.fail(w, err)
	}
}

var errCertOutOfScope = errors.New(errCertScope)

// errAdminList refuses a change to the access list that guards the admin interface.
type errAdminList string

func (e errAdminList) Error() string { return string(e) }

var errAdminOnly = errors.New("administrator access required")

var errStreamsOff = errors.New("TCP/UDP streams are not available: the nginx stream module is not loaded, or ngmym is not hooked into a stream block. Install the module and run ngmym install again")

func (s *server) registerMore() {
	crud(s, "/api/v1/redirection-hosts", "redirection_host",
		scoped[store.RedirectionHost]{func(h store.RedirectionHost) []string { return h.Domains }, func(h store.RedirectionHost) int64 { return h.ID }},
		func(r *http.Request) ([]store.RedirectionHost, error) {
			return s.Store.ListRedirectionHosts(r.Context())
		},
		func(r *http.Request, who *identity, id int64, in *store.RedirectionHost) (store.RedirectionHost, int64, error) {
			in.ID = id
			if !who.User.IsAdmin {
				before := ""
				if hosts, err := s.Store.ListRedirectionHosts(r.Context()); err == nil {
					for _, h := range hosts {
						if h.ID == id && id != 0 {
							before = h.AdvancedConfig
						}
					}
				}
				if in.AdvancedConfig != before {
					return *in, 0, errAdminOnly
				}
			}
			if err := validate.RedirectionHost(in); err != nil {
				return *in, 0, err
			}
			var had *int64
			if hosts, err := s.Store.ListRedirectionHosts(r.Context()); err == nil {
				for _, h := range hosts {
					if h.ID == id && id != 0 {
						had = h.CertificateID
					}
				}
			}
			if !s.certAllowed(r, who, in.CertificateID, had) {
				return *in, 0, errCertOutOfScope
			}
			if err := s.adminDomainTaken(r, in.Domains); err != nil {
				return *in, 0, err
			}
			out, err := s.Store.SaveRedirectionHost(r.Context(), *in)
			return out, out.ID, err
		},
		func(r *http.Request, id int64) error { return s.Store.DeleteRedirectionHost(r.Context(), id) },
		func() store.RedirectionHost {
			return store.RedirectionHost{Enabled: true, ForwardScheme: "auto", HTTPCode: 301, PreservePath: true}
		})

	crud(s, "/api/v1/dead-hosts", "dead_host",
		scoped[store.DeadHost]{func(h store.DeadHost) []string { return h.Domains }, func(h store.DeadHost) int64 { return h.ID }},
		func(r *http.Request) ([]store.DeadHost, error) { return s.Store.ListDeadHosts(r.Context()) },
		func(r *http.Request, who *identity, id int64, in *store.DeadHost) (store.DeadHost, int64, error) {
			in.ID = id
			if err := validate.DeadHost(in); err != nil {
				return *in, 0, err
			}
			var had *int64
			if hosts, err := s.Store.ListDeadHosts(r.Context()); err == nil {
				for _, h := range hosts {
					if h.ID == id && id != 0 {
						had = h.CertificateID
					}
				}
			}
			if !s.certAllowed(r, who, in.CertificateID, had) {
				return *in, 0, errCertOutOfScope
			}
			if err := s.adminDomainTaken(r, in.Domains); err != nil {
				return *in, 0, err
			}
			out, err := s.Store.SaveDeadHost(r.Context(), *in)
			return out, out.ID, err
		},
		func(r *http.Request, id int64) error { return s.Store.DeleteDeadHost(r.Context(), id) },
		func() store.DeadHost { return store.DeadHost{Enabled: true} })

	crud(s, "/api/v1/streams", "stream",
		scoped[store.Stream]{id: func(st store.Stream) int64 { return st.ID }},
		func(r *http.Request) ([]store.Stream, error) { return s.Store.ListStreams(r.Context()) },
		func(r *http.Request, who *identity, id int64, in *store.Stream) (store.Stream, int64, error) {
			if !s.StreamsEnabled {
				return *in, 0, errStreamsOff
			}
			if err := s.checkTargets(r.Context(), who, in.ForwardHost); err != nil {
				return *in, 0, err
			}
			in.ID = id
			reserved := s.ReservedPorts
			if a, ok := s.Store.AdminSite(r.Context()); ok {
				reserved = append(reserved[:len(reserved):len(reserved)], a.Port)
			}
			if err := validate.Stream(in, reserved...); err != nil {
				return *in, 0, err
			}
			out, err := s.Store.SaveStream(r.Context(), *in)
			return out, out.ID, err
		},
		func(r *http.Request, id int64) error { return s.Store.DeleteStream(r.Context(), id) },
		func() store.Stream { return store.Stream{Enabled: true, TCP: true} })
	s.mux.Handle("GET /api/v1/streams/status", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": s.StreamsEnabled})
	}))

	crud(s, "/api/v1/access-lists", "access_list",
		scoped[store.AccessList]{},
		func(r *http.Request) ([]store.AccessList, error) { return s.Store.ListAccessLists(r.Context()) },
		func(r *http.Request, _ *identity, id int64, in *store.AccessList) (store.AccessList, int64, error) {
			in.ID = id
			if err := validate.AccessList(in); err != nil {
				return *in, 0, err
			}
			// The list that guards the admin interface cannot be changed
			// into one that shuts out whoever is changing it, or emptied.
			if id != 0 && s.adminUses(r.Context(), id) {
				if len(in.Rules) == 0 {
					return *in, 0, errAdminList("the admin interface is restricted by this list's address rules; it needs at least one")
				}
				a, _ := s.Store.AdminSite(r.Context())
				as := *in
				as.ID = id
				if msg := lockedOut(r, store.AdminRules(a, []store.AccessList{as})); msg != "" {
					return *in, 0, errAdminList(msg)
				}
			}
			for i := range in.Users {
				u := &in.Users[i]
				if u.Password == "" {
					continue // an existing user keeps the stored hash
				}
				hash, err := auth.CryptSHA512(u.Password)
				if err != nil {
					return *in, 0, err
				}
				u.PasswordCrypt, u.Password = hash, ""
			}
			out, err := s.Store.SaveAccessList(r.Context(), *in)
			if err == nil {
				s.Store.EnsureAdminAccess(r.Context()) // a renamed list keeps guarding the admin interface
			}
			// Never echo passwords or hashes.
			for i := range out.Users {
				out.Users[i].Password = ""
			}
			return out, out.ID, err
		},
		func(r *http.Request, id int64) error {
			if s.adminUses(r.Context(), id) {
				return errAdminList("the admin interface is restricted by this list; choose another one for it under Settings first")
			}
			return s.Store.DeleteAccessList(r.Context(), id)
		},
		func() store.AccessList { return store.AccessList{} })

	// ---- custom error pages, keyed by status code ----

	s.mux.Handle("GET /api/v1/error-pages", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		pages, err := s.Store.ListErrorPages(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, pages)
	}))
	code := func(r *http.Request) int { n, _ := strconv.Atoi(r.PathValue("code")); return n }
	// Admin only: a page is HTML served from every proxied site's own address.
	s.mux.Handle("PUT /api/v1/error-pages/{code}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Body string `json:"body"`
		}
		if !decode(w, r, &in) {
			return
		}
		if err := validate.ErrorPage(code(r), in.Body); err != nil {
			s.fail(w, err)
			return
		}
		if err := s.Store.SetErrorPage(r.Context(), code(r), in.Body); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "update", "error_page", int64(code(r)), nil)
		writeJSON(w, http.StatusOK, map[string]any{"code": code(r), "apply": s.redact(id, s.apply(r, id))})
	}))
	s.mux.Handle("DELETE /api/v1/error-pages/{code}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if err := s.Store.DeleteErrorPage(r.Context(), code(r)); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "delete", "error_page", int64(code(r)), nil)
		writeJSON(w, http.StatusOK, map[string]any{"apply": s.redact(id, s.apply(r, id))})
	}))
}
