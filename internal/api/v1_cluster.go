package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/mycollablab/ngmym/internal/cluster"
	"github.com/mycollablab/ngmym/internal/store"
)

// nodeInfo is what this node tells the others about itself for the cluster
// status page.
type nodeInfo struct {
	Nginx         *nginxStatus `json:"nginx,omitempty"` // nil when nginx is not managed here
	Analytics     bool         `json:"analytics"`       // false: this node records no analytics
	RowsAppended  uint64       `json:"rows_appended"`
	RowsPerSecond float64      `json:"rows_per_second"`
	RowsLost      uint64       `json:"rows_lost"`
}

func (s *server) nodeInfo(ctx context.Context) any {
	info := nodeInfo{Analytics: s.AnalyticsOff == ""}
	if s.WriterStats != nil {
		w := s.WriterStats()
		info.RowsAppended, info.RowsLost = w.RowsAppended, w.RowsLost
	}
	if s.Applier != nil {
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil); err == nil {
			st := s.nginxStatus(req)
			// nginx's own words about refused hosts stay on the node.
			st.Skipped = hideSkipErrors(st.Skipped)
			st.Connections = nil
			info.Nginx = &st
		}
	}
	return info
}

func (s *server) registerCluster() {
	if s.Cluster == nil {
		return
	}
	c := s.Cluster
	c.Bind(s.nodeInfo, s.AnalyticsAs)
	// Node-to-node messages: no login, sealed with the cluster secret.
	s.mux.Handle("POST "+cluster.RPCPath, c.Handler())

	fail := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, cluster.ErrInput):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "no such node")
		default:
			s.Log.Warn("cluster request failed", "err", err)
			writeError(w, http.StatusBadGateway, err.Error())
		}
	}
	type view struct {
		cluster.Status
		// Where the other nodes would reach this one, as a suggestion for
		// the forms.
		SuggestedURL string `json:"suggested_url"`
	}
	status := func(r *http.Request) view {
		v := view{Status: c.Status(r.Context())}
		if site, ok := s.Store.AdminSite(r.Context()); ok {
			v.SuggestedURL = adminURL(site)
		}
		return v
	}
	s.mux.Handle("GET /api/v1/cluster", s.guard(levelAuth, func(w http.ResponseWriter, r *http.Request, id *identity) {
		// Everyone signed in may see which nodes exist (the analytics node
		// selector needs it); the details are for those who see configuration.
		v := status(r)
		if !id.can(RoleConfigRead) {
			for i := range v.Nodes {
				n := v.Nodes[i]
				v.Nodes[i] = cluster.NodeStatus{Member: cluster.Member{ID: n.ID, Name: n.Name}, Self: n.Self, Reachable: n.Reachable,
					Node: map[string]bool{"analytics": nodeHasAnalytics(n.Node)}}
			}
			v.SuggestedURL = ""
		}
		writeJSON(w, http.StatusOK, v)
	}))
	s.mux.Handle("POST /api/v1/cluster", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		if !decode(w, r, &in) {
			return
		}
		if err := c.Create(r.Context(), in.Name, in.URL); err != nil {
			fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "create", "cluster", 0, in)
		writeJSON(w, http.StatusCreated, status(r))
	}))
	s.mux.Handle("GET /api/v1/cluster/token", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		tok, err := c.JoinToken()
		if err != nil {
			fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "show_join_token", "cluster", 0, nil)
		writeJSON(w, http.StatusOK, map[string]string{"token": tok})
	}))
	s.mux.Handle("POST /api/v1/cluster/join", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			Token string `json:"token"`
			Name  string `json:"name"`
			URL   string `json:"url"`
			// Joining replaces this server's configuration; the caller says
			// it knows.
			Replace bool `json:"replace_configuration"`
		}
		if !decode(w, r, &in) {
			return
		}
		if !in.Replace {
			writeError(w, http.StatusBadRequest, "joining replaces this server's hosts, certificates, users and settings with the cluster's; confirm with replace_configuration")
			return
		}
		if err := c.Join(r.Context(), in.Token, in.Name, in.URL); err != nil {
			fail(w, err)
			return
		}
		// The account that did this may not exist in the cluster's user
		// list; the audit entry is written without a check.
		s.Store.Audit(r.Context(), id.User.ID, "join", "cluster", 0, map[string]string{"name": in.Name, "url": in.URL})
		writeJSON(w, http.StatusOK, status(r))
	}))
	s.mux.Handle("POST /api/v1/cluster/leave", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if err := c.Leave(r.Context()); err != nil {
			fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "leave", "cluster", 0, nil)
		writeJSON(w, http.StatusOK, status(r))
	}))
	s.mux.Handle("DELETE /api/v1/cluster/nodes/{id}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if err := c.Remove(r.Context(), r.PathValue("id")); err != nil {
			fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "remove_node", "cluster", 0, map[string]string{"node": r.PathValue("id")})
		writeJSON(w, http.StatusOK, status(r))
	}))
	s.mux.Handle("PUT /api/v1/cluster/certificate-node", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		var in struct {
			ID string `json:"id"`
		}
		if !decode(w, r, &in) {
			return
		}
		if err := c.SetCertificateNode(r.Context(), in.ID); err != nil {
			fail(w, err)
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "set_certificate_node", "cluster", 0, in)
		writeJSON(w, http.StatusOK, status(r))
	}))
	// "Sync now": one round with every node, then the fresh picture.
	s.mux.Handle("POST /api/v1/cluster/sync", s.guard(levelWrite, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		c.SyncNow(r.Context())
		writeJSON(w, http.StatusOK, status(r))
	}))
}

// nodeHasAnalytics reads "analytics" from what a node reported about itself
// (this node's own struct, or another node's decoded answer).
func nodeHasAnalytics(info any) bool {
	switch v := info.(type) {
	case nodeInfo:
		return v.Analytics
	case map[string]any:
		b, _ := v["analytics"].(bool)
		return b
	}
	return false
}
