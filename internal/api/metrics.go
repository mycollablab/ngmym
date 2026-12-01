package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx"
)

// metrics writes the Prometheus text exposition format by hand: the set is
// small and fixed, which does not justify a client library.
type metrics struct{ b strings.Builder }

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// add writes one sample. kind and help are written once per metric name, on
// its first sample; labels come as name, value pairs.
func (m *metrics) add(name, kind, help string, value float64, labels ...string) {
	if help != "" {
		fmt.Fprintf(&m.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	m.b.WriteString(name)
	if len(labels) > 0 {
		m.b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				m.b.WriteByte(',')
			}
			fmt.Fprintf(&m.b, `%s="%s"`, labels[i], labelEscaper.Replace(labels[i+1]))
		}
		m.b.WriteByte('}')
	}
	fmt.Fprintf(&m.b, " %g\n", value)
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// registerMetrics serves /metrics for Prometheus. It needs a login like the
// rest of the API; give Prometheus a read-only API token:
//
//	scrape_configs:
//	  - job_name: ngmym
//	    authorization: { credentials: ngmym_... }
//	    static_configs: [{ targets: ["127.0.0.1:8181"] }]
func (s *server) registerMetrics() {
	s.mux.Handle("GET /metrics", s.guard(levelAnalytics, func(w http.ResponseWriter, r *http.Request, id *identity) {
		if !id.all() {
			writeError(w, http.StatusForbidden, "metrics cover every host; this account is limited to some domains")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var m metrics
		m.add("ngmym_build_info", "gauge", "Version of the running ngmym.", 1, "version", s.Version)

		in := s.IngestStats()
		m.add("ngmym_ingest_datagrams_received_total", "counter", "Access log datagrams received from nginx.", float64(in.Received))
		m.add("ngmym_ingest_dropped_total", "counter", "Log lines dropped because a queue inside ngmym was full.", float64(in.DroppedRecv), "stage", "receive")
		m.add("ngmym_ingest_dropped_total", "", "", float64(in.DroppedParse), "stage", "parse")
		m.add("ngmym_ingest_parse_errors_total", "counter", "Log lines that could not be parsed.", float64(in.ParseErrors))
		m.add("ngmym_ingest_truncated_total", "counter", "Log lines cut off and not recoverable.", float64(in.Truncated))
		m.add("ngmym_ingest_salvaged_total", "counter", "Log lines that arrived cut off and were recovered with one long field shortened.", float64(in.Salvaged))
		m.add("ngmym_ingest_queue_length", "gauge", "Items waiting in the ingest queues.", float64(in.RawQueueLen), "queue", "datagrams")
		m.add("ngmym_ingest_queue_length", "", "", float64(in.RowQueueLen), "queue", "rows")
		m.add("ngmym_ingest_receive_buffer_bytes", "gauge", "Size of the access log socket's receive buffer.", float64(in.RcvBufBytes))

		wr := s.WriterStats()
		m.add("ngmym_writer_rows_appended_total", "counter", "Rows written to the analytics database.", float64(wr.RowsAppended))
		m.add("ngmym_writer_rows_lost_total", "counter", "Rows lost to failed flushes.", float64(wr.RowsLost))
		m.add("ngmym_writer_rows_out_of_range_total", "counter", "Rows dropped because their timestamp was outside the retention window.", float64(wr.RowsOutOfRange))
		m.add("ngmym_writer_flushes_total", "counter", "Flushes to the analytics database.", float64(wr.Flushes))
		m.add("ngmym_writer_flush_errors_total", "counter", "Failed flushes.", float64(wr.FlushErrors))
		m.add("ngmym_writer_last_flush_seconds", "gauge", "Duration of the most recent flush.", wr.LastFlushMS/1000)

		if s.Applier != nil {
			live, _ := nginx.LiveMeta(s.ConfDir)
			gen, err := s.Applier.Probe().Generation(ctx)
			m.add("ngmym_nginx_up", "gauge", "Whether nginx answers on the probe address.", b2f(err == nil))
			m.add("ngmym_nginx_live_generation", "gauge", "Configuration generation live on disk.", float64(live.ID))
			if err == nil {
				m.add("ngmym_nginx_generation", "gauge", "Configuration generation nginx is serving.", float64(gen))
				if st, err := s.Applier.Probe().Status(ctx); err == nil {
					m.add("ngmym_nginx_connections", "gauge", "Client connections by state.", float64(st.Active), "state", "active")
					m.add("ngmym_nginx_connections", "", "", float64(st.Reading), "state", "reading")
					m.add("ngmym_nginx_connections", "", "", float64(st.Writing), "state", "writing")
					m.add("ngmym_nginx_connections", "", "", float64(st.Waiting), "state", "waiting")
					m.add("ngmym_nginx_requests_total", "counter", "Requests nginx has handled since it started.", float64(st.Requests))
				}
			}
			counts := s.Applier.Counts()
			statuses := make([]string, 0, len(counts))
			for k := range counts {
				statuses = append(statuses, k)
			}
			sort.Strings(statuses)
			help := "Configuration applies by outcome."
			for _, k := range statuses {
				m.add("ngmym_nginx_applies_total", "counter", help, float64(counts[k]), "status", k)
				help = ""
			}
		}

		if cfg, err := s.Store.Snapshot(ctx); err == nil {
			enabled := map[string]int{}
			for _, h := range cfg.ProxyHosts {
				enabled["proxy"] += int(b2f(h.Enabled))
			}
			for _, h := range cfg.Redirections {
				enabled["redirection"] += int(b2f(h.Enabled))
			}
			for _, h := range cfg.DeadHosts {
				enabled["404"] += int(b2f(h.Enabled))
			}
			for _, h := range cfg.Streams {
				enabled["stream"] += int(b2f(h.Enabled))
			}
			help := "Enabled hosts by kind."
			for _, k := range []string{"proxy", "redirection", "404", "stream"} {
				m.add("ngmym_hosts", "gauge", help, float64(enabled[k]), "kind", k)
				help = ""
			}
		}
		if certs, err := s.Store.ListCertificates(ctx); err == nil {
			// Alert on: ngmym_certificate_not_after_seconds - time() < 7 * 86400
			help := "When each certificate expires, as a Unix timestamp."
			for _, c := range certs {
				if c.NotAfter != nil {
					m.add("ngmym_certificate_not_after_seconds", "gauge", help, float64(*c.NotAfter), "certificate", c.Name, "status", c.Status)
					help = ""
				}
			}
			byStatus := map[string]int{}
			for _, c := range certs {
				byStatus[c.Status]++
			}
			help = "Certificates by status."
			for _, k := range []string{"valid", "pending", "renewing", "error", "expired"} {
				m.add("ngmym_certificates", "gauge", help, float64(byStatus[k]), "status", k)
				help = ""
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write([]byte(m.b.String()))
	}))
}
