package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/mycollablab/ngmym/internal/acme"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

// acmeFail maps errors of the certificate manager to responses.
func (s *server) acmeFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, acme.ErrBadRequest):
		writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), acme.ErrBadRequest.Error()+": "))
	case errors.Is(err, store.ErrInUse):
		writeError(w, http.StatusConflict, "still in use")
	default:
		s.fail(w, err)
	}
}

func (s *server) registerCerts() {
	// guard that also answers 503 when certificate management is off.
	on := func(lv level, h handler) http.Handler {
		return s.guard(lv, func(w http.ResponseWriter, r *http.Request, id *identity) {
			if s.ACME == nil {
				writeError(w, http.StatusServiceUnavailable, "certificate management is disabled (nginx management is off)")
				return
			}
			h(w, r, id)
		})
	}

	// ---- certificates ----

	s.mux.Handle("GET /api/v1/certificates", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		certs, err := s.Store.ListCertificates(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		if !id.all() {
			visible := []store.Certificate{}
			for _, c := range certs {
				if id.coversAll(c.Domains) {
					visible = append(visible, c)
				}
			}
			certs = visible
		}
		writeJSON(w, http.StatusOK, certs)
	}))
	s.mux.Handle("GET /api/v1/certificates/{id}", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		c, err := s.Store.Certificate(r.Context(), pathID(r))
		if err == nil && !id.coversAll(c.Domains) {
			err = store.ErrNotFound
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, c)
	}))
	s.mux.Handle("POST /api/v1/certificates", on(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Name            string   `json:"name"`
			Domains         []string `json:"domains"`
			Email           string   `json:"email"`
			CA              string   `json:"ca"` // name of a certificate authority; default letsencrypt
			Challenge       string   `json:"challenge"`
			DNSCredentialID *int64   `json:"dns_credential_id"`
			KeyType         string   `json:"key_type"`
		}
		if !decode(w, r, &in) {
			return
		}
		domains, err := validate.Domains(in.Domains)
		if err == nil && len(domains) > 100 {
			err = &validate.Error{Msg: "a certificate can cover at most 100 domains"}
		}
		var email string
		if err == nil {
			if in.Email == "" {
				in.Email = id.User.Email
			}
			email, err = validate.Email(in.Email)
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		if !id.coversAll(domains) {
			writeError(w, http.StatusForbidden, errOutOfScope)
			return
		}
		req := acme.Request{Name: in.Name, Domains: domains, Email: email, Directory: in.CA,
			Challenge: in.Challenge, DNSCredentialID: in.DNSCredentialID, KeyType: in.KeyType}
		if req.Directory == "" {
			req.Directory = "letsencrypt"
		}
		if req.Challenge == "" {
			req.Challenge = "http-01"
		}
		if req.KeyType == "" {
			req.KeyType = "ec256"
		}
		if req.Name == "" {
			req.Name = domains[0]
		}
		if len(req.Name) > 200 {
			writeError(w, http.StatusBadRequest, "name too long")
			return
		}
		c, err := s.ACME.Create(r.Context(), req)
		if err != nil {
			s.acmeFail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "create", "certificate", c.ID, c)
		// Issuance runs in the background; poll the certificate's status.
		writeJSON(w, http.StatusAccepted, c)
	}))
	// An existing certificate, pasted as PEM. ngmym serves it but cannot renew it.
	s.mux.Handle("POST /api/v1/certificates/custom", on(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Name        string `json:"name"`
			Certificate string `json:"certificate"` // the certificate followed by its intermediates
			Key         string `json:"key"`
		}
		if !decode(w, r, &in) {
			return
		}
		// The names are inside the certificate, unknown until it is parsed.
		if !id.all() {
			writeError(w, http.StatusForbidden, "uploading a certificate needs an account that is not limited to some domains")
			return
		}
		c, err := s.ACME.ImportCustom(r.Context(), in.Name, []byte(in.Certificate), []byte(in.Key))
		if err != nil {
			s.acmeFail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "upload", "certificate", c.ID, map[string]any{"name": c.Name, "domains": c.Domains})
		writeJSON(w, http.StatusCreated, c)
	}))
	s.mux.Handle("POST /api/v1/certificates/{id}/renew", on(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if c, err := s.Store.Certificate(r.Context(), pathID(r)); err != nil || !id.coversAll(c.Domains) {
			s.fail(w, store.ErrNotFound)
			return
		}
		if err := s.ACME.Renew(r.Context(), pathID(r)); err != nil {
			s.acmeFail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "renew", "certificate", pathID(r), nil)
		c, err := s.Store.Certificate(r.Context(), pathID(r))
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, c)
	}))
	s.mux.Handle("DELETE /api/v1/certificates/{id}", on(levelWrite, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if c, err := s.Store.Certificate(r.Context(), pathID(r)); err != nil || !id.coversAll(c.Domains) {
			s.fail(w, store.ErrNotFound)
			return
		}
		if site, ok := s.Store.AdminSite(r.Context()); ok && site.CertificateID != nil && *site.CertificateID == pathID(r) {
			writeError(w, http.StatusConflict, "the admin interface uses this certificate; choose another one for it under Settings first")
			return
		}
		err := s.ACME.Delete(r.Context(), pathID(r))
		if errors.Is(err, store.ErrInUse) {
			writeError(w, http.StatusConflict, "the certificate is still used by a host")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "delete", "certificate", pathID(r), nil)
		w.WriteHeader(http.StatusNoContent)
	}))

	// ---- certificate authorities (user-extensible) ----

	s.mux.Handle("GET /api/v1/acme-cas", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		cas, err := s.Store.ListACMECAs(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, cas)
	}))
	s.mux.Handle("POST /api/v1/acme-cas", on(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Name         string `json:"name"`
			Label        string `json:"label"`
			DirectoryURL string `json:"directory_url"`
			EABKid       string `json:"eab_kid"`
			EABHMAC      string `json:"eab_hmac"`
			CACert       string `json:"ca_cert"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Label == "" {
			in.Label = in.Name
		}
		ca, err := s.ACME.CreateCA(r.Context(), acme.CAInput{Name: in.Name, Label: in.Label, DirectoryURL: in.DirectoryURL,
			EABKid: in.EABKid, EABHMAC: in.EABHMAC, CACert: in.CACert})
		if err != nil {
			s.acmeFail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "create", "acme_ca", ca.ID, map[string]string{"name": ca.Name, "directory_url": ca.DirectoryURL})
		writeJSON(w, http.StatusCreated, ca)
	}))
	s.mux.Handle("DELETE /api/v1/acme-cas/{id}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		err := s.Store.DeleteACMECA(r.Context(), pathID(r))
		if errors.Is(err, store.ErrInUse) {
			writeError(w, http.StatusConflict, "built-in certificate authorities cannot be deleted, nor one that still has certificates")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "delete", "acme_ca", pathID(r), nil)
		w.WriteHeader(http.StatusNoContent)
	}))

	// ---- DNS provider plugins and their credentials ----

	// The provider types with their fields; the UI builds its forms from this.
	s.mux.Handle("GET /api/v1/dns-providers", on(levelRead, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		writeJSON(w, http.StatusOK, map[string]any{"providers": s.ACME.Plugins.List(), "problems": s.ACME.Plugins.Problems()})
	}))
	// Rescan the plugins directory after installing a plugin.
	s.mux.Handle("POST /api/v1/dns-providers/reload", on(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		problems := s.ACME.Plugins.Reload()
		if problems == nil {
			problems = []string{}
		}
		s.Store.Audit(r.Context(), id.User.ID, "reload", "dns_plugins", 0, nil)
		writeJSON(w, http.StatusOK, map[string]any{"providers": s.ACME.Plugins.List(), "problems": problems})
	}))

	s.mux.Handle("GET /api/v1/dns-credentials", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		creds, err := s.Store.ListDNSCredentials(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, creds)
	}))
	// Values are write-only: they are stored encrypted and never returned.
	s.mux.Handle("POST /api/v1/dns-credentials", on(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Name     string            `json:"name"`
			Provider string            `json:"provider"`
			Config   map[string]string `json:"config"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Name == "" || len(in.Name) > 100 {
			writeError(w, http.StatusBadRequest, "name is required (at most 100 characters)")
			return
		}
		if in.Config == nil {
			in.Config = map[string]string{}
		}
		c, err := s.ACME.CreateDNSCredential(r.Context(), in.Name, in.Provider, in.Config)
		if err != nil {
			s.acmeFail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "create", "dns_credential", c.ID, map[string]string{"name": c.Name, "provider": c.Provider})
		writeJSON(w, http.StatusCreated, c)
	}))
	s.mux.Handle("DELETE /api/v1/dns-credentials/{id}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		err := s.Store.DeleteDNSCredential(r.Context(), pathID(r))
		if errors.Is(err, store.ErrInUse) {
			writeError(w, http.StatusConflict, "the credential is still used by a certificate")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "delete", "dns_credential", pathID(r), nil)
		w.WriteHeader(http.StatusNoContent)
	}))
}
