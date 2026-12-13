package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
)

type analyticsAPI struct {
	d     Deps
	s     *server
	cache *cache
}

func (a *analyticsAPI) register(mux *http.ServeMux) {
	q := a.d.Querier
	a.handle(mux, "summary", func(ctx context.Context, f analytics.Filter, _ url.Values) (any, error) {
		return q.Summary(ctx, f)
	})
	a.handle(mux, "timeseries", func(ctx context.Context, f analytics.Filter, v url.Values) (any, error) {
		metric := v.Get("metric")
		if metric == "" {
			metric = "requests"
		}
		return q.Timeseries(ctx, f, metric)
	})
	a.handle(mux, "status", func(ctx context.Context, f analytics.Filter, _ url.Values) (any, error) {
		return q.Status(ctx, f)
	})
	a.handle(mux, "latency", func(ctx context.Context, f analytics.Filter, _ url.Values) (any, error) {
		return q.Latency(ctx, f)
	})
	a.handle(mux, "top", func(ctx context.Context, f analytics.Filter, v url.Values) (any, error) {
		limit, err := intParam(v, "limit", 20, 1, 100)
		if err != nil {
			return nil, err
		}
		by := v.Get("order")
		if by == "" {
			by = "requests"
		}
		return q.TopBy(ctx, f, v.Get("dim"), by, limit)
	})
	a.handle(mux, "visits", func(ctx context.Context, f analytics.Filter, _ url.Values) (any, error) {
		return q.Visits(ctx, f)
	})
	a.handle(mux, "visit-top", func(ctx context.Context, f analytics.Filter, v url.Values) (any, error) {
		limit, err := intParam(v, "limit", 20, 1, 100)
		if err != nil {
			return nil, err
		}
		return q.VisitTop(ctx, f, v.Get("by"), limit)
	})
	a.handle(mux, "requests", a.requests)
	// How each host's most recent requests went: what the live indicator on
	// the hosts page shows. The range (default: the last hour) bounds how
	// far back "recent" reaches.
	a.handle(mux, "host-health", func(ctx context.Context, f analytics.Filter, v url.Values) (any, error) {
		sample, err := intParam(v, "sample", 20, 1, 1000)
		if err != nil {
			return nil, err
		}
		hosts, err := q.HostHealth(ctx, f, sample)
		return map[string]any{"hosts": hosts}, err
	})
	mux.HandleFunc("GET /api/analytics/ingest", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ingest": a.d.IngestStats(), "writer": a.d.WriterStats()})
	})
}

type requestsPage struct {
	Rows []analytics.Request `json:"rows"`
	Next string              `json:"next,omitempty"` // pass as ?before= for the next page
}

func (a *analyticsAPI) requests(ctx context.Context, f analytics.Filter, v url.Values) (any, error) {
	limit, err := intParam(v, "limit", 100, 1, 1000)
	if err != nil {
		return nil, err
	}
	var before *analytics.Cursor
	if s := v.Get("before"); s != "" {
		us, rid, ok := strings.Cut(s, "_")
		n, err := strconv.ParseInt(us, 10, 64)
		if !ok || err != nil {
			return nil, fmt.Errorf("%w: before", analytics.ErrBadParam)
		}
		before = &analytics.Cursor{TS: time.UnixMicro(n), RequestID: rid}
	}
	rows, err := a.d.Querier.Requests(ctx, f, before, limit)
	if err != nil {
		return nil, err
	}
	page := requestsPage{Rows: rows}
	if len(rows) == limit {
		last := rows[len(rows)-1]
		page.Next = strconv.FormatInt(last.TS.UnixMicro(), 10) + "_" + last.RequestID
	}
	return page, nil
}

func (a *analyticsAPI) handle(mux *http.ServeMux, name string, fn func(context.Context, analytics.Filter, url.Values) (any, error)) {
	mux.HandleFunc("GET /api/analytics/"+name, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		now := a.d.Now()
		id := identityFrom(r.Context())
		// Encode sorts by key: a normalized form. The scope is part of the
		// key: two users with different scopes get different answers.
		key := name + "?" + v.Encode() + "#" + id.scopeKey()
		if body, ok := a.cache.get(key, now); ok {
			writeRawJSON(w, http.StatusOK, body)
			return
		}
		f, err := parseFilter(v, now, a.d.Retention())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		allowed, err := a.s.analyticsHosts(r.Context(), id)
		if err != nil {
			a.s.fail(w, err)
			return
		}
		f.HostIDs = allowed
		res, err := fn(r.Context(), f, v)
		switch {
		case errors.Is(err, analytics.ErrBadParam):
			writeError(w, http.StatusBadRequest, err.Error())
			return
		case errors.Is(err, context.DeadlineExceeded):
			writeError(w, http.StatusGatewayTimeout, "query timed out")
			return
		case errors.Is(err, context.Canceled):
			return // client went away
		case err != nil:
			a.d.Log.Error("analytics query failed", "endpoint", name, "err", err)
			writeError(w, http.StatusInternalServerError, "query failed")
			return
		}
		body, err := json.Marshal(res)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encoding failed")
			return
		}
		a.cache.put(key, body, now)
		writeRawJSON(w, http.StatusOK, body)
	})
}

// parseFilter reads from, to, host_id, status_class, method and path_prefix.
// The range is clamped to the retention window, so expired rows never show
// even before they are physically removed.
func parseFilter(v url.Values, now time.Time, retention time.Duration) (analytics.Filter, error) {
	var f analytics.Filter
	var err error
	if f.To, err = timeParam(v.Get("to"), now, now); err != nil {
		return f, fmt.Errorf("%w: to", analytics.ErrBadParam)
	}
	if f.From, err = timeParam(v.Get("from"), now, now.Add(-time.Hour)); err != nil {
		return f, fmt.Errorf("%w: from", analytics.ErrBadParam)
	}
	if cutoff := now.Add(-retention); f.From.Before(cutoff) {
		f.From = cutoff
	}
	if !f.To.After(f.From) {
		return f, fmt.Errorf("%w: to must be after from and inside the retention window", analytics.ErrBadParam)
	}
	if s := v.Get("host_id"); s != "" {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return f, fmt.Errorf("%w: host_id", analytics.ErrBadParam)
		}
		f.HostID = uint32(n)
	}
	if s := v.Get("status_class"); s != "" {
		s = strings.TrimSuffix(strings.ToLower(s), "xx")
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 5 {
			return f, fmt.Errorf("%w: status_class", analytics.ErrBadParam)
		}
		f.StatusClass = n
	}
	f.Method = v.Get("method")
	f.PathPrefix = v.Get("path_prefix")
	if len(f.Method) > 32 || len(f.PathPrefix) > 2048 {
		return f, fmt.Errorf("%w: filter too long", analytics.ErrBadParam)
	}
	switch f.Traffic = v.Get("traffic"); f.Traffic {
	case "", "all":
		f.Traffic = ""
	case "humans", "bots":
	default:
		return f, fmt.Errorf("%w: traffic must be all, humans or bots", analytics.ErrBadParam)
	}
	if s := v.Get("page_views"); s != "" {
		b, err := strconv.ParseBool(s)
		if err != nil {
			return f, fmt.Errorf("%w: page_views", analytics.ErrBadParam)
		}
		f.PageViews = b
	}
	// Sorted, so the same question always builds the same SQL.
	cols := make([]string, 0, len(analytics.MatchColumns))
	for c := range analytics.MatchColumns {
		cols = append(cols, c)
	}
	slices.Sort(cols)
	for _, c := range cols {
		if val := v.Get(c); val != "" {
			if len(val) > 256 {
				return f, fmt.Errorf("%w: %s too long", analytics.ErrBadParam, c)
			}
			f.Match = append(f.Match, analytics.Match{Column: c, Value: val})
		}
	}
	return f, nil
}

// timeParam accepts RFC 3339, a relative offset such as "-6h", or "now".
func timeParam(s string, now, def time.Time) (time.Time, error) {
	switch {
	case s == "":
		return def, nil
	case s == "now":
		return now, nil
	case s[0] == '-' || s[0] == '+':
		d, err := time.ParseDuration(s)
		return now.Add(d), err
	}
	return time.Parse(time.RFC3339, s)
}

func intParam(v url.Values, name string, def, lo, hi int) (int, error) {
	s := v.Get(name)
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%w: %s must be between %d and %d", analytics.ErrBadParam, name, lo, hi)
	}
	return n, nil
}
