package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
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
	// Who may reach it: the address rules of this access list, or anyone
	// when open. Allowed spells the rules out.
	AccessListID *int64   `json:"access_list_id"`
	Open         bool     `json:"open"`
	Allowed      []string `json:"allowed"`
	URL          string   `json:"url,omitempty"`
	// The self-signed certificate, so its fingerprint can be compared with
	// what the browser shows.
	SelfSignedFingerprint string        `json:"self_signed_fingerprint,omitempty"`
	SelfSignedExpires     int64         `json:"self_signed_expires,omitempty"`
	Apply                 *nginx.Result `json:"apply,omitempty"`
	// Protection is everything that guards the interface in nginx and in
	// ngmym, for the read-only entry on the Proxy hosts page.
	Protection []nginx.ProtectionItem `json:"protection"`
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
	v := adminSiteView{Published: ok, FQDN: a.FQDN, Port: a.Port, CertificateID: a.CertificateID, AccessListID: a.AccessListID, Open: a.Open, Allowed: []string{}}
	if ok {
		v.URL = adminURL(a)
		lists, _ := s.Store.ListAccessLists(context.Background())
		for _, r := range store.AdminRules(a, lists) {
			if r.Action == "allow" {
				v.Allowed = append(v.Allowed, r.CIDR)
			}
		}
	}
	if info, err := selfsigned.Read(s.AdminCertDir); err == nil {
		v.SelfSignedFingerprint, v.SelfSignedExpires = info.Fingerprint, info.NotAfter.Unix()
	}
	if ok {
		ctx := context.Background()
		reach := "Any address. Consider limiting it under Settings, Admin interface."
		if !a.Open && len(v.Allowed) > 0 {
			reach = "This server and " + strings.Join(v.Allowed, ", ") + "; everyone else gets 403. Change it under Settings, Admin interface."
		}
		tlsVersions := "TLS 1.2 and 1.3"
		if d := s.Store.NginxDefaults(ctx); d.TLSProfile != nil && *d.TLSProfile == "modern" {
			tlsVersions = "TLS 1.3 only"
		}
		cert := "Self-signed (renews itself). Request a trusted one on the Certificates page and choose it under Settings, Admin interface."
		if a.CertificateID != nil {
			if c, err := s.Store.Certificate(ctx, *a.CertificateID); err == nil {
				cert = c.Name + " (" + strings.Join(c.Domains, ", ") + ")"
			}
		}
		v.Protection = append([]nginx.ProtectionItem{
			{Group: "Access", Name: "Who can reach it", Detail: reach},
			{Group: "Access", Name: "Sign-in", Detail: "Password (wrong passwords lock the account or address out for a while), identity providers if set up, API tokens and OAuth tokens with scopes."},
			{Group: "Connection", Name: "Certificate", Detail: cert},
			{Group: "Connection", Name: "TLS versions", Detail: tlsVersions + " (the server-wide nginx option)."},
		}, nginx.AdminProtection()...)
	}
	return v
}

// adminDomainTaken refuses a host that would claim the admin interface's name.
func (s *server) adminDomainTaken(r *http.Request, domains []string) error {
	a, ok := s.Store.AdminSite(r.Context())
	m := s.Store.MCPSite(r.Context())
	for _, d := range domains {
		if ok && strings.EqualFold(d, a.FQDN) {
			return errors.Join(store.ErrDomainTaken, errors.New(d+" (the ngmym admin interface)"))
		}
		if m.Enabled && strings.EqualFold(d, m.FQDN) {
			return errors.Join(store.ErrDomainTaken, errors.New(d+" (the ngmym MCP service)"))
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
		// Who may reach the interface. Nothing chosen means the default: the
		// "Private networks" list. Only address rules count here; an access
		// list's logins would get in the way of the interface's own sign-in
		// and of API tokens.
		switch {
		case in.Open:
			in.AccessListID, in.AccessListName = nil, ""
		case in.AccessListID == nil:
			listID, err := s.Store.EnsurePrivateList(ctx)
			if err != nil {
				s.fail(w, err)
				return
			}
			in.AccessListID = &listID
		}
		lists, err := s.Store.ListAccessLists(ctx)
		if err != nil {
			s.fail(w, err)
			return
		}
		if in.AccessListID != nil {
			found := false
			for _, l := range lists {
				if l.ID == *in.AccessListID {
					found = len(l.Rules) > 0
					in.AccessListName = l.Name
				}
			}
			if !found {
				writeError(w, http.StatusBadRequest, "choose an access list that has address rules, or open the interface to any address")
				return
			}
		}
		if msg := lockedOut(r, store.AdminRules(in, lists)); msg != "" {
			writeError(w, http.StatusConflict, msg)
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

// lockedOut says why a set of rules must not be applied to the admin
// interface: they would shut out the very address the request comes from.
// Whoever wants that anyway can do it from the server ("ngmym admin-access").
func lockedOut(r *http.Request, rules []store.AccessRule) string {
	ip := net.ParseIP(clientIP(r))
	if ip == nil || store.Allowed(rules, ip) {
		return "" // an address nginx did not report cannot be judged
	}
	return fmt.Sprintf("this would lock you out: your address %s would no longer be allowed to reach the admin interface. Add its network to the access list first.", ip)
}

// adminUses reports whether the admin interface is guarded by this access list.
func (s *server) adminUses(ctx context.Context, listID int64) bool {
	a, ok := s.Store.AdminSite(ctx)
	return ok && !a.Open && a.AccessListID != nil && *a.AccessListID == listID
}
