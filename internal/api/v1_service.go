package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx"
)

// nginxStatus is what the status endpoint and its live stream report.
type nginxStatus struct {
	Running        bool            `json:"running"`
	Generation     int64           `json:"generation,omitempty"`      // what nginx serves
	LiveGeneration int64           `json:"live_generation,omitempty"` // what is live on disk
	InSync         bool            `json:"in_sync"`
	Skipped        []nginx.Skipped `json:"skipped,omitempty"`         // hosts nginx refuses, left out of the live configuration
	HeldGeneration int64           `json:"held_generation,omitempty"` // held here after a rollback
	Connections    *nginx.Status   `json:"connections,omitempty"`
	Error          string          `json:"error,omitempty"`
	Time           int64           `json:"time"`
}

func (s *server) nginxStatus(r *http.Request) nginxStatus {
	st := nginxStatus{Time: s.Now().Unix()}
	if live, err := nginx.LiveMeta(s.ConfDir); err == nil {
		st.LiveGeneration = live.ID
	}
	st.HeldGeneration = nginx.Held(s.ConfDir)
	st.Skipped = nginx.SkippedHosts(s.ConfDir)
	probe := s.Applier.Probe()
	gen, err := probe.Generation(r.Context())
	if err != nil {
		st.Error = "nginx does not answer: " + err.Error()
		return st
	}
	st.Running, st.Generation, st.InSync = true, gen, gen == st.LiveGeneration
	if c, err := probe.Status(r.Context()); err == nil {
		st.Connections = &c
	}
	return st
}

func (s *server) registerService() {
	unavailable := func(w http.ResponseWriter) bool {
		if s.Applier == nil || s.Service == nil {
			writeError(w, http.StatusServiceUnavailable, "nginx management is disabled")
			return true
		}
		return false
	}

	// nginx's own words about a refused host can quote other people's
	// configuration, so only administrators read them.
	statusFor := func(r *http.Request, id *identity) nginxStatus {
		st := s.nginxStatus(r)
		if !id.User.IsAdmin {
			st.Skipped = hideSkipErrors(st.Skipped)
		}
		return st
	}
	s.mux.Handle("GET /api/v1/nginx/status", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if unavailable(w) {
			return
		}
		writeJSON(w, http.StatusOK, statusFor(r, id))
	}))

	// Live status as server-sent events: one JSON object every two seconds
	// until the client goes away. An EventSource in the UI reads it.
	s.mux.Handle("GET /api/v1/nginx/status/stream", s.guard(levelRead, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if unavailable(w) {
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeError(w, http.StatusInternalServerError, "streaming is not supported on this connection")
			return
		}
		interval := 2 * time.Second
		if ms, err := strconv.Atoi(r.URL.Query().Get("interval_ms")); err == nil && ms >= 250 && ms <= 60000 {
			interval = time.Duration(ms) * time.Millisecond
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no") // do not buffer when served through nginx
		w.WriteHeader(http.StatusOK)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			b, _ := json.Marshal(statusFor(r, id))
			if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
				return
			}
			flusher.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-t.C:
			}
		}
	}))

	action := func(name string, do func(r *http.Request) error) {
		s.mux.Handle("POST /api/v1/nginx/"+name, s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
			if unavailable(w) {
				return
			}
			err := do(r)
			s.Store.Audit(r.Context(), id.User.ID, name, "nginx", 0, map[string]any{"ok": err == nil})
			if err != nil {
				s.Log.Error("nginx "+name+" failed", "err", err)
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "status": s.nginxStatus(r)})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": s.nginxStatus(r)})
		}))
	}
	// Changes saved while nginx was down could not be loaded then. Once it
	// is up again, bring it to what the database says.
	catchUp := func(r *http.Request, err error) error {
		if err == nil && s.Applier != nil {
			if res, aerr := s.Applier.Apply(r.Context(), 0); aerr != nil || !res.OK() {
				s.Log.Warn("apply after starting nginx did not succeed", "err", aerr, "status", res.Status)
			}
		}
		return err
	}
	action("start", func(r *http.Request) error { return catchUp(r, s.Service.Start(r.Context())) })
	action("stop", func(r *http.Request) error { return s.Service.Stop(r.Context()) })
	action("restart", func(r *http.Request) error { return catchUp(r, s.Service.Restart(r.Context())) })
	// Reload is the graceful one: workers finish their requests.
	action("reload", func(r *http.Request) error {
		res, err := s.Applier.Reload(r.Context())
		if err == nil && !res.OK() {
			err = errors.New(res.Error)
		}
		return err
	})

	// Logs can hold client addresses and URLs, so only administrators get them.
	s.mux.Handle("GET /api/v1/nginx/logs", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		if unavailable(w) {
			return
		}
		files, err := s.Logs.List()
		if err != nil {
			s.logsError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, files)
	}))
	s.mux.Handle("GET /api/v1/nginx/logs/{name}", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if unavailable(w) {
			return
		}
		name := r.PathValue("name")
		var tail int64
		if v := r.URL.Query().Get("tail"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				writeError(w, http.StatusBadRequest, "tail must be a positive number of bytes")
				return
			}
			tail = n
		}
		f, size, err := s.Logs.Open(name, tail)
		if err != nil {
			s.logsError(w, err)
			return
		}
		defer f.Close()
		s.Store.Audit(r.Context(), id.User.ID, "download", "nginx_log", 0, map[string]any{"name": name, "tail": tail})
		ctype := "text/plain; charset=utf-8"
		if strings.HasSuffix(name, ".gz") {
			ctype = "application/gzip"
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// ?inline=1 shows the text in the browser; the default is a download.
		if r.URL.Query().Get("inline") == "" {
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		}
		if size >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			// The file can grow while it is being sent; send what was promised.
			io.CopyN(w, f, size)
			return
		}
		io.Copy(w, f)
	}))
}

func (s *server) logsError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, nginx.ErrNoSuchLog), errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, "no such log file")
	case errors.Is(err, os.ErrPermission):
		writeError(w, http.StatusForbidden, "ngmym is not allowed to read the nginx logs (add its user to the group that owns them)")
	default:
		s.fail(w, err)
	}
}
