package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/mycollablab/ngmym/internal/bots"
)

// Bot protection: the state of this node's lists, and its bans. The settings
// themselves are part of each proxy host.
func (s *server) registerBots() {
	s.mux.Handle("GET /api/v1/bots/status", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.Bots == nil {
			writeJSON(w, http.StatusOK, map[string]any{"available": false})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"available": true, "analytics": s.AnalyticsOff == "", "status": s.Bots.Status()})
	}))
	s.mux.Handle("GET /api/v1/bots/bans", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.Bots == nil {
			writeJSON(w, http.StatusOK, []bots.Ban{})
			return
		}
		writeJSON(w, http.StatusOK, s.Bots.Bans())
	}))
	// Bans apply to every host that uses automatic bans, so changing them
	// is for administrators.
	s.mux.Handle("POST /api/v1/bots/bans", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.Bots == nil {
			writeError(w, http.StatusNotFound, "bot protection is not available: ngmym does not manage nginx here")
			return
		}
		var req struct {
			Addr    string `json:"addr"`
			Minutes int    `json:"minutes"`
		}
		if !decode(w, r, &req) {
			return
		}
		if req.Minutes <= 0 {
			req.Minutes = 60
		}
		if req.Minutes > 525600 {
			writeError(w, http.StatusBadRequest, "a ban lasts at most a year (525600 minutes)")
			return
		}
		b, err := s.Bots.BanAddr(req.Addr, time.Duration(req.Minutes)*time.Minute)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, bots.ErrExempt) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "ban", "address", 0, b)
		writeJSON(w, http.StatusCreated, b)
	}))
	s.mux.Handle("DELETE /api/v1/bots/bans/{addr}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if s.Bots == nil || !s.Bots.Unban(r.PathValue("addr")) {
			writeError(w, http.StatusNotFound, "this address is not banned")
			return
		}
		s.Store.Audit(r.Context(), id.User.ID, "unban", "address", 0, map[string]string{"addr": r.PathValue("addr")})
		w.WriteHeader(http.StatusNoContent)
	}))
	s.mux.Handle("DELETE /api/v1/bots/bans", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		n := 0
		if s.Bots != nil {
			n = s.Bots.ClearBans()
		}
		s.Store.Audit(r.Context(), id.User.ID, "unban", "address", 0, map[string]int{"all": n})
		writeJSON(w, http.StatusOK, map[string]int{"lifted": n})
	}))
}
