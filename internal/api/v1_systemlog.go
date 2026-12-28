package api

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/mycollablab/ngmym/internal/logbuf"
)

// ngmym's own recent log, the MCP service's lines included (source "mcp").
// Separate from the nginx log files (/api/v1/nginx/logs). Administrators
// only: lines can hold addresses and names. Values of secret-looking fields
// are never kept (see logbuf).
func (s *server) registerServiceLog() {
	s.mux.Handle("GET /api/v1/system/log", s.guard(levelAdmin, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		if s.ServiceLog == nil {
			writeError(w, http.StatusNotFound, "the service log is not kept here")
			return
		}
		q := r.URL.Query()
		f := logbuf.Filter{Source: q.Get("source"), Text: q.Get("q")}
		if v := q.Get("level"); v != "" {
			if err := f.Level.UnmarshalText([]byte(strings.ToUpper(v))); err != nil {
				writeError(w, http.StatusBadRequest, "level is debug, info, warn or error")
				return
			}
		} else {
			f.Level = slog.LevelDebug
		}
		for name, dst := range map[string]any{"after": &f.After, "limit": &f.Limit} {
			v := q.Get(name)
			if v == "" {
				continue
			}
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				writeError(w, http.StatusBadRequest, name+" must be a number")
				return
			}
			switch d := dst.(type) {
			case *uint64:
				*d = n
			case *int:
				*d = int(n)
			}
		}
		res := s.ServiceLog.Query(f)
		if q.Get("format") == "text" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="ngmym.log"`)
			w.Write([]byte(logbuf.Text(res.Lines)))
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))
}
