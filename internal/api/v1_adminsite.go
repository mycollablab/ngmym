package api

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/selfsigned"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

// adminSiteView is the admin interface as published through nginx.
type adminSiteView struct {
	Published     bool   `json:"published"`
	FQDN          string `json:"fqdn"`
	Port          int    `json:"port"`
	CertificateID *int64 `json:"certificate_id"` // null: the self-signed certificate
	URL           string `json:"url,omitempty"`
	// The self-signed certificate, so its fingerprint can be compared with
	// what the browser shows.
	SelfSignedFingerprint string        `json:"self_signed_fingerprint,omitempty"`
	SelfSignedExpires     int64         `json:"self_signed_expires,omitempty"`
	Apply                 *nginx.Result `json:"apply,omitempty"`
}

func adminURL(a store.AdminSite) string {
	host := a.FQDN
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	if a.Port == 443 {
		return "https://" + host + "/"
	}
	return "https://" + net.JoinHostPort(a.FQDN, strconv.Itoa(a.Port)) + "/"
}

func (s *server) adminSiteView(a store.AdminSite, ok bool) adminSiteView {
	v := adminSiteView{Published: ok, FQDN: a.FQDN, Port: a.Port, CertificateID: a.CertificateID}
	if ok {
		v.URL = adminURL(a)
	}
	if info, err := selfsigned.Read(s.AdminCertDir); err == nil {
		v.SelfSignedFingerprint, v.SelfSignedExpires = info.Fingerprint, info.NotAfter.Unix()
	}
	return v
}

// adminDomainTaken refuses a host that would claim the admin interface's name.
func (s *server) adminDomainTaken(r *http.Request, domains []string) error {
	a, ok := s.Store.AdminSite(r.Context())
	if !ok {
		return nil
	}
	for _, d := range domains {
		if d == a.FQDN {
			return errors.Join(store.ErrDomainTaken, errors.New(d+" (the ngmym admin interface)"))
		}
	}
	return nil
}

func (s *server) registerAdminSite() {
	s.mux.Handle("GET /api/v1/admin-site", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		a, ok := s.Store.AdminSite(r.Context())
		writeJSON(w, http.StatusOK, s.adminSiteView(a, ok))
	}))

	// Change the name, port or certificate of the admin interface. After a
	// change of name or port the interface answers at the new address.
	s.mux.Handle("PUT /api/v1/admin-site", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.Applier == nil {
			writeError(w, http.StatusServiceUnavailable, "nginx management is disabled")
			return
		}
		var in store.AdminSite
		if !decode(w, r, &in) {
			return
		}
		ctx := r.Context()
		name, err := validate.ServerName(in.FQDN)
		if err != nil {
			s.fail(w, err)
			return
		}
		in.FQDN = name
		if err := validate.Port(in.Port); err != nil {
			s.fail(w, err)
			return
		}
		for _, reserved := range s.ReservedPorts {
			// 443 is shared with the proxied sites on purpose; the others
			// (plain HTTP, ngmym's own listener, the probe) cannot be taken.
			if in.Port == reserved && in.Port != s.HTTPSPort {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("port %d is already used by nginx or ngmym", in.Port))
				return
			}
		}
		if streams, err := s.Store.ListStreams(ctx); err == nil {
			for _, st := range streams {
				if st.ListenPort == in.Port && st.TCP {
					writeError(w, http.StatusConflict, fmt.Sprintf("port %d is used by a stream", in.Port))
					return
				}
			}
		}
		// The name must not belong to a host.
		var taken int
		if err := s.Store.DomainInUse(ctx, in.FQDN, &taken); err != nil {
			s.fail(w, err)
			return
		}
		if taken > 0 {
			writeError(w, http.StatusConflict, in.FQDN+" is already used by a host")
			return
		}
		if in.CertificateID != nil {
			c, err := s.Store.Certificate(ctx, *in.CertificateID)
			if err != nil || (c.Status != "valid" && c.Status != "renewing") {
				writeError(w, http.StatusBadRequest, "choose a valid certificate, or none to use the self-signed one")
				return
			}
		}
		// The self-signed certificate follows the name, and is the fallback
		// even when another certificate is assigned.
		if _, err := selfsigned.Ensure(s.AdminCertDir, in.FQDN, time.Now()); err != nil {
			s.Log.Error("self-signed certificate", "err", err)
			writeError(w, http.StatusInternalServerError, "could not create the self-signed certificate")
			return
		}
		if err := s.Store.SetAdminSite(ctx, in); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(ctx, id.User.ID, "update", "admin_site", 0, in)
		v := s.adminSiteView(in, true)
		v.Apply = s.apply(r, id)
		writeJSON(w, http.StatusOK, v)
	}))
}
