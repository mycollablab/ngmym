package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/mycollablab/ngmym/internal/mcpsvc"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

// The MCP service: its settings, its state, and a restart. For
// administrators: it publishes ngmym to MCP clients.

type mcpView struct {
	Available bool           `json:"available"` // nginx is managed here (the service needs it)
	Site      store.MCPSite  `json:"site"`
	URL       string         `json:"url,omitempty"` // what to give MCP clients
	Published bool           `json:"published"`
	Status    *mcpsvc.Status `json:"status,omitempty"`
	Analytics bool           `json:"analytics"` // the analytics tool has data to read
	Callback  string         `json:"callback,omitempty"`
	Tools     []string       `json:"tools"`
	Scopes    []string       `json:"scopes"`
	Clients   int            `json:"clients"` // clients that registered through the MCP address
}

func (s *server) mcpView(r *http.Request) mcpView {
	m := s.Store.MCPSite(r.Context())
	v := mcpView{Available: s.MCP != nil && s.Applier != nil, Site: m, Published: m.Published(), Analytics: s.AnalyticsOff == "",
		Tools: []string{"config", "config_write", "analytics"}, Scopes: MCPScopes}
	if m.Published() {
		v.URL = m.URL()
		v.Callback = m.Origin() + "/auth/oidc/{id}/callback"
	}
	if s.MCP != nil {
		st := s.MCP.Status()
		v.Status = &st
	}
	if cs, err := s.Store.ListOAuthClients(r.Context()); err == nil {
		for _, c := range cs {
			if c.Dynamic {
				v.Clients++
			}
		}
	}
	return v
}

func (s *server) registerMCP() {
	s.mux.Handle("GET /api/v1/mcp", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		writeJSON(w, http.StatusOK, s.mcpView(r))
	}))
	s.mux.Handle("PUT /api/v1/mcp", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.MCP == nil || s.Applier == nil {
			writeError(w, http.StatusServiceUnavailable, "the MCP service needs ngmym to manage nginx on this server")
			return
		}
		var in store.MCPSite
		if !decode(w, r, &in) {
			return
		}
		ctx := r.Context()
		if in.FQDN != "" || in.Enabled {
			name, err := validate.ServerName(in.FQDN)
			if err != nil {
				s.fail(w, err)
				return
			}
			in.FQDN = name
		}
		if in.Port == 0 {
			in.Port = 443
		}
		if err := validate.Port(in.Port); err != nil {
			s.fail(w, err)
			return
		}
		for _, reserved := range s.ReservedPorts {
			if in.Port == reserved && in.Port != s.HTTPSPort {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("port %d is already used by nginx or ngmym", in.Port))
				return
			}
		}
		if in.Enabled {
			if a, ok := s.Store.AdminSite(ctx); ok && strings.EqualFold(a.FQDN, in.FQDN) {
				writeError(w, http.StatusConflict, "the MCP service needs a name of its own, not the admin interface's")
				return
			}
			if hosts, err := s.Store.ListProxyHosts(ctx); err == nil {
				for _, h := range hosts {
					for _, d := range h.Domains {
						if strings.EqualFold(d, in.FQDN) {
							writeError(w, http.StatusConflict, in.FQDN+" belongs to a proxy host")
							return
						}
					}
				}
			}
			if in.CertificateID == nil {
				writeError(w, http.StatusBadRequest, "choose a certificate for "+in.FQDN+" (request one on the Certificates page)")
				return
			}
		}
		if in.CertificateID != nil {
			if _, err := s.Store.Certificate(ctx, *in.CertificateID); err != nil {
				writeError(w, http.StatusBadRequest, "that certificate does not exist")
				return
			}
		}
		if in.AccessListID != nil {
			lists, _ := s.Store.ListAccessLists(ctx)
			var list *store.AccessList
			for i := range lists {
				if lists[i].ID == *in.AccessListID {
					list = &lists[i]
				}
			}
			if list == nil {
				writeError(w, http.StatusBadRequest, "that access list does not exist")
				return
			}
			// Only the list's address rules apply here (MCP clients cannot
			// answer a login prompt): a list of logins alone would leave the
			// service open to everyone.
			if len(list.Rules) == 0 {
				writeError(w, http.StatusBadRequest, "the access list "+list.Name+" has no address rules; the MCP service only uses address rules, so it would be open to everyone")
				return
			}
		}
		if err := s.Store.SetMCPSite(ctx, in); err != nil {
			s.fail(w, err)
			return
		}
		s.Store.Audit(ctx, id.User.ID, "update", "mcp_service", 0, in)
		res := s.apply(r, id)
		s.MCP.Kick()
		v := s.mcpView(r)
		writeJSON(w, http.StatusOK, map[string]any{"mcp": v, "apply": s.redact(id, res)})
	}))
	s.mux.Handle("POST /api/v1/mcp/restart", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.MCP == nil {
			writeError(w, http.StatusServiceUnavailable, "the MCP service is not available here")
			return
		}
		s.MCP.Restart()
		s.Store.Audit(r.Context(), id.User.ID, "restart", "mcp_service", 0, nil)
		w.WriteHeader(http.StatusAccepted)
	}))
}
