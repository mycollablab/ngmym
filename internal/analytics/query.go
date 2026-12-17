package analytics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Filter is the common parameter set of every dashboard query. All values are
// bound parameters; nothing from the request reaches the SQL text.
type Filter struct {
	From, To time.Time
	HostID   uint32 // 0 = all hosts
	// HostIDs, when not nil, limits results to these hosts (a user whose
	// account is scoped to some domains). Empty means no host at all.
	HostIDs     []uint32
	StatusClass int // 2..5, 0 = all
	Method      string
	PathPrefix  string
	// Traffic is "humans" (neither a bot by its User-Agent nor from a
	// hosting network), "bots" (the rest), or "" for all.
	Traffic   string
	PageViews bool // only requests that loaded a page
	// Match limits results to rows whose column equals the value, for the
	// columns in MatchColumns: what clicking a row of a top list does.
	Match []Match
}

type Match struct{ Column, Value string }

// MatchColumns are the columns a Filter may match on. "asn" takes a number.
var MatchColumns = map[string]bool{
	"browser": true, "os": true, "device": true, "country": true, "region": true, "city": true, "asn": true,
	"ref_domain": true, "source": true, "utm_source": true, "utm_medium": true, "utm_campaign": true, "lang": true,
	"blocked": true,
}

const (
	humanSQL = "(coalesce(is_bot, false) = false AND coalesce(datacenter, false) = false)"
	botSQL   = "(coalesce(is_bot, false) OR coalesce(datacenter, false))"
)

// Querier builds and runs the whitelisted dashboard queries.
type Querier struct {
	db         *sql.DB
	partitions func() []Partition
	sem        chan struct{}
	timeout    time.Duration
}

func NewQuerier(db *DB, partitions func() []Partition, concurrency int, timeout time.Duration) *Querier {
	return &Querier{db: db.Read(), partitions: partitions, sem: make(chan struct{}, concurrency), timeout: timeout}
}

// source returns the FROM/WHERE part covering f, or ok=false when no
// partition overlaps the range (the answer is then empty without a query).
func (q *Querier) source(f Filter) (sqlText string, args []any, ok bool) {
	var tables []string
	for _, p := range q.partitions() {
		if p.Day.Before(f.To) && p.End().After(f.From) {
			tables = append(tables, "SELECT * FROM "+p.Table)
		}
	}
	if len(tables) == 0 {
		return "", nil, false
	}
	var b strings.Builder
	b.WriteString(" FROM (" + strings.Join(tables, " UNION ALL BY NAME ") + ") WHERE ts >= ? AND ts < ?")
	args = append(args, f.From.UTC(), f.To.UTC())
	if f.HostID != 0 {
		b.WriteString(" AND host_id = ?")
		args = append(args, f.HostID)
	}
	if f.HostIDs != nil {
		if len(f.HostIDs) == 0 {
			b.WriteString(" AND false")
		} else {
			b.WriteString(" AND host_id IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(f.HostIDs)), ", ") + ")")
			for _, id := range f.HostIDs {
				args = append(args, id)
			}
		}
	}
	if f.StatusClass != 0 {
		b.WriteString(" AND status >= ? AND status < ?")
		args = append(args, f.StatusClass*100, f.StatusClass*100+100)
	}
	if f.Method != "" {
		b.WriteString(" AND method = ?")
		args = append(args, f.Method)
	}
	if f.PathPrefix != "" {
		b.WriteString(" AND starts_with(path, ?)")
		args = append(args, f.PathPrefix)
	}
	switch f.Traffic {
	case "humans":
		b.WriteString(" AND " + humanSQL)
	case "bots":
		b.WriteString(" AND " + botSQL)
	}
	if f.PageViews {
		b.WriteString(" AND page_view")
	}
	for _, m := range f.Match {
		if !MatchColumns[m.Column] { // checked by the caller; never let a name through unchecked
			continue
		}
		if m.Column == "asn" {
			b.WriteString(" AND asn = TRY_CAST(? AS UINTEGER)")
		} else {
			b.WriteString(" AND " + m.Column + " = ?")
		}
		args = append(args, m.Value)
	}
	return b.String(), args, true
}

// run executes one query built by build. If a partition was dropped between
// catalog snapshot and execution, it rebuilds from a fresh snapshot once.
// scan is called once per row. An empty partition set yields no rows.
func (q *Querier) run(ctx context.Context, f Filter, build func(src string) string, extra []any, scan func(*sql.Rows) error) error {
	select {
	case q.sem <- struct{}{}:
		defer func() { <-q.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, q.timeout)
	defer cancel()

	for attempt := 0; ; attempt++ {
		src, args, ok := q.source(f)
		if !ok {
			return nil
		}
		err := q.query(ctx, build(src), append(args, extra...), scan)
		if err != nil && attempt == 0 && strings.Contains(err.Error(), "Catalog Error") {
			continue
		}
		return err
	}
}

func (q *Querier) query(ctx context.Context, text string, args []any, scan func(*sql.Rows) error) error {
	rows, err := q.db.QueryContext(ctx, text, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ---- summary ----

type Summary struct {
	Requests      int64    `json:"requests"`
	Bytes         int64    `json:"bytes"`
	Errors4xx     int64    `json:"errors_4xx"`
	Errors5xx     int64    `json:"errors_5xx"`
	ErrorRate     float64  `json:"error_rate"` // 5xx / requests
	UniqueClients int64    `json:"unique_clients"`
	PageViews     int64    `json:"page_views"`
	Visitors      int64    `json:"visitors"`     // approximate distinct visitor ids; ids change daily
	BotRequests   int64    `json:"bot_requests"` // from bots or hosting networks
	P50US         *float64 `json:"p50_us"`
	P95US         *float64 `json:"p95_us"`
	P99US         *float64 `json:"p99_us"`
}

func (q *Querier) Summary(ctx context.Context, f Filter) (Summary, error) {
	var s Summary
	err := q.run(ctx, f, func(src string) string {
		return `SELECT count(*), coalesce(sum(bytes_sent), 0)::BIGINT,
			count(*) FILTER (WHERE status >= 400 AND status < 500),
			count(*) FILTER (WHERE status >= 500),
			approx_count_distinct(client_ip),
			count(*) FILTER (WHERE page_view),
			approx_count_distinct(visitor),
			count(*) FILTER (WHERE ` + botSQL + `),
			approx_quantile(request_time_us, 0.5)::DOUBLE,
			approx_quantile(request_time_us, 0.95)::DOUBLE,
			approx_quantile(request_time_us, 0.99)::DOUBLE` + src
	}, nil, func(r *sql.Rows) error {
		var p50, p95, p99 sql.NullFloat64
		if err := r.Scan(&s.Requests, &s.Bytes, &s.Errors4xx, &s.Errors5xx, &s.UniqueClients, &s.PageViews, &s.Visitors, &s.BotRequests, &p50, &p95, &p99); err != nil {
			return err
		}
		s.P50US, s.P95US, s.P99US = fptr(p50), fptr(p95), fptr(p99)
		return nil
	})
	if s.Requests > 0 {
		s.ErrorRate = float64(s.Errors5xx) / float64(s.Requests)
	}
	return s, err
}

func fptr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	return &n.Float64
}

// ---- time series ----

var bucketSteps = []time.Duration{
	time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second,
	time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute,
	time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour,
}

// BucketFor picks the smallest step that yields at most ~300 points.
func BucketFor(span time.Duration) time.Duration {
	for _, s := range bucketSteps {
		if span/s <= 300 {
			return s
		}
	}
	return bucketSteps[len(bucketSteps)-1]
}

// bucketExpr is the bucket start as unix seconds. The step is an integer we
// computed, never request input.
func bucketExpr(step time.Duration) string {
	return fmt.Sprintf("epoch(time_bucket(INTERVAL '%d seconds', ts))::BIGINT", int64(step/time.Second))
}

var metricExprs = map[string]string{
	"requests":   "count(*)::DOUBLE",
	"bytes":      "coalesce(sum(bytes_sent), 0)::DOUBLE",
	"p95":        "approx_quantile(request_time_us, 0.95)::DOUBLE",
	"errors":     "(count(*) FILTER (WHERE status >= 500))::DOUBLE",
	"page_views": "(count(*) FILTER (WHERE page_view))::DOUBLE",
	"visitors":   "approx_count_distinct(visitor)::DOUBLE",
}

var ErrBadParam = errors.New("invalid parameter")

type Point struct {
	T int64    `json:"t"` // bucket start, unix seconds
	V *float64 `json:"v"`
}

type Series struct {
	Metric      string  `json:"metric"`
	StepSeconds int64   `json:"step_seconds"`
	Points      []Point `json:"points"`
}

func (q *Querier) Timeseries(ctx context.Context, f Filter, metric string) (Series, error) {
	expr, ok := metricExprs[metric]
	if !ok {
		return Series{}, fmt.Errorf("%w: metric", ErrBadParam)
	}
	step := BucketFor(f.To.Sub(f.From))
	out := Series{Metric: metric, StepSeconds: int64(step / time.Second), Points: []Point{}}
	err := q.run(ctx, f, func(src string) string {
		return "SELECT " + bucketExpr(step) + " AS b, " + expr + src + " GROUP BY b ORDER BY b"
	}, nil, func(r *sql.Rows) error {
		var p Point
		var v sql.NullFloat64
		if err := r.Scan(&p.T, &v); err != nil {
			return err
		}
		p.V = fptr(v)
		out.Points = append(out.Points, p)
		return nil
	})
	return out, err
}

// ---- status ----

type StatusCount struct {
	Status int   `json:"status"`
	Count  int64 `json:"count"`
}

type StatusBreakdown struct {
	StepSeconds int64          `json:"step_seconds"`
	ByStatus    []StatusCount  `json:"by_status"`
	OverTime    []statusBucket `json:"over_time"`
}

type statusBucket struct {
	T    int64 `json:"t"`
	C1xx int64 `json:"1xx"`
	C2xx int64 `json:"2xx"`
	C3xx int64 `json:"3xx"`
	C4xx int64 `json:"4xx"`
	C5xx int64 `json:"5xx"`
}

func (q *Querier) Status(ctx context.Context, f Filter) (StatusBreakdown, error) {
	step := BucketFor(f.To.Sub(f.From))
	out := StatusBreakdown{StepSeconds: int64(step / time.Second), ByStatus: []StatusCount{}, OverTime: []statusBucket{}}
	err := q.run(ctx, f, func(src string) string {
		return "SELECT status, count(*) AS n" + src + " GROUP BY status ORDER BY n DESC, status"
	}, nil, func(r *sql.Rows) error {
		var c StatusCount
		if err := r.Scan(&c.Status, &c.Count); err != nil {
			return err
		}
		out.ByStatus = append(out.ByStatus, c)
		return nil
	})
	if err != nil {
		return out, err
	}
	err = q.run(ctx, f, func(src string) string {
		return "SELECT " + bucketExpr(step) + ` AS b,
			count(*) FILTER (WHERE status < 200),
			count(*) FILTER (WHERE status >= 200 AND status < 300),
			count(*) FILTER (WHERE status >= 300 AND status < 400),
			count(*) FILTER (WHERE status >= 400 AND status < 500),
			count(*) FILTER (WHERE status >= 500)` + src + " GROUP BY b ORDER BY b"
	}, nil, func(r *sql.Rows) error {
		var b statusBucket
		if err := r.Scan(&b.T, &b.C1xx, &b.C2xx, &b.C3xx, &b.C4xx, &b.C5xx); err != nil {
			return err
		}
		out.OverTime = append(out.OverTime, b)
		return nil
	})
	return out, err
}

// ---- latency ----

type Quantiles struct {
	P50 *float64 `json:"p50_us"`
	P90 *float64 `json:"p90_us"`
	P95 *float64 `json:"p95_us"`
	P99 *float64 `json:"p99_us"`
}

type LatencyBucket struct {
	T int64 `json:"t"`
	Quantiles
}

type Latency struct {
	StepSeconds int64           `json:"step_seconds"`
	Total       Quantiles       `json:"total"`
	Upstream    Quantiles       `json:"upstream"`
	OverTime    []LatencyBucket `json:"over_time"` // total request time
}

func quantileCols(col string) string {
	var parts []string
	for _, p := range []string{"0.5", "0.9", "0.95", "0.99"} {
		parts = append(parts, "approx_quantile("+col+", "+p+")::DOUBLE")
	}
	return strings.Join(parts, ", ")
}

func (q *Querier) Latency(ctx context.Context, f Filter) (Latency, error) {
	step := BucketFor(f.To.Sub(f.From))
	out := Latency{StepSeconds: int64(step / time.Second), OverTime: []LatencyBucket{}}
	err := q.run(ctx, f, func(src string) string {
		return "SELECT " + quantileCols("request_time_us") + ", " + quantileCols("upstream_time_us") + src
	}, nil, func(r *sql.Rows) error {
		var v [8]sql.NullFloat64
		if err := r.Scan(&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]); err != nil {
			return err
		}
		out.Total = Quantiles{fptr(v[0]), fptr(v[1]), fptr(v[2]), fptr(v[3])}
		out.Upstream = Quantiles{fptr(v[4]), fptr(v[5]), fptr(v[6]), fptr(v[7])}
		return nil
	})
	if err != nil {
		return out, err
	}
	err = q.run(ctx, f, func(src string) string {
		return "SELECT " + bucketExpr(step) + " AS b, " + quantileCols("request_time_us") + src + " GROUP BY b ORDER BY b"
	}, nil, func(r *sql.Rows) error {
		var b LatencyBucket
		var v [4]sql.NullFloat64
		if err := r.Scan(&b.T, &v[0], &v[1], &v[2], &v[3]); err != nil {
			return err
		}
		b.Quantiles = Quantiles{fptr(v[0]), fptr(v[1]), fptr(v[2]), fptr(v[3])}
		out.OverTime = append(out.OverTime, b)
		return nil
	})
	return out, err
}

// ---- top N ----

var dimExprs = map[string]string{
	"path":          "path",
	"host":          "host",
	"client_ip":     "client_ip",
	"user_agent":    "user_agent",
	"referer":       "referer",
	"upstream_addr": "upstream_addr",
	// The proxy host a request was handled by, as its id: one row per host
	// however many domain names it answers to. Redirection and 404 hosts
	// share id 0.
	"proxy_host": "CAST(host_id AS VARCHAR)",
	// Visitor analytics (package enrich).
	"browser":         "browser",
	"browser_version": "browser || coalesce(' ' || browser_version, '')",
	"os":              "os",
	"device":          "device",
	"country":         "country",
	"region":          "coalesce(country || ', ', '') || region",
	"city":            "coalesce(country || ', ', '') || city",
	"asn":             "CAST(asn AS VARCHAR)",
	"ref_domain":      "CASE WHEN source IS DISTINCT FROM 'internal' THEN ref_domain END", // other sites only
	"source":          "source",
	"utm_source":      "utm_source",
	"utm_medium":      "utm_medium",
	"utm_campaign":    "utm_campaign",
	"lang":            "lang",
	// Why bot protection stopped a request; empty for the requests it let through.
	"blocked": "blocked",
}

// dimLabels give some dimensions a readable label beside the key.
var dimLabels = map[string]string{
	"asn": "any_value(as_org)",
}

type TopRow struct {
	Key       *string  `json:"key"`
	Label     *string  `json:"label,omitempty"` // a name for the key, such as a network's owner
	Requests  int64    `json:"requests"`
	PageViews int64    `json:"page_views"`
	Visitors  int64    `json:"visitors"`
	Bytes     int64    `json:"bytes"`
	P95US     *float64 `json:"p95_us"`
}

// topOrders are what a top list can be ranked by.
var topOrders = map[string]string{
	"requests":   "n",
	"page_views": "count(*) FILTER (WHERE page_view)",
	"visitors":   "approx_count_distinct(visitor)",
}

func (q *Querier) Top(ctx context.Context, f Filter, dim string, limit int) ([]TopRow, error) {
	return q.TopBy(ctx, f, dim, "requests", limit)
}

// TopBy is Top ranked by requests, page_views or visitors.
func (q *Querier) TopBy(ctx context.Context, f Filter, dim, by string, limit int) ([]TopRow, error) {
	order, ok := topOrders[by]
	if !ok {
		return nil, fmt.Errorf("%w: order", ErrBadParam)
	}
	col, ok := dimExprs[dim]
	if !ok {
		return nil, fmt.Errorf("%w: dim", ErrBadParam)
	}
	out := []TopRow{}
	label := "NULL::VARCHAR"
	if l, ok := dimLabels[dim]; ok {
		label = l
	}
	err := q.run(ctx, f, func(src string) string {
		return "SELECT " + col + ` AS k, count(*) AS n, coalesce(sum(bytes_sent), 0)::BIGINT,
			approx_quantile(request_time_us, 0.95)::DOUBLE, ` + label + `,
			count(*) FILTER (WHERE page_view), approx_count_distinct(visitor)` + src + " GROUP BY k ORDER BY " + order + " DESC, n DESC, k LIMIT ?"
	}, []any{limit}, func(r *sql.Rows) error {
		var t TopRow
		var k, l sql.NullString
		var p sql.NullFloat64
		if err := r.Scan(&k, &t.Requests, &t.Bytes, &p, &l, &t.PageViews, &t.Visitors); err != nil {
			return err
		}
		if k.Valid {
			t.Key = &k.String
		}
		t.Label = sptr(l)
		t.P95US = fptr(p)
		out = append(out, t)
		return nil
	})
	return out, err
}

// ---- host health ----

// HostHealth says how the most recent requests of one host went.
type HostHealth struct {
	HostID   uint32 `json:"host_id"`
	Sampled  int64  `json:"sampled"`    // requests looked at: the most recent ones, at most the sample size
	Down     int64  `json:"down"`       // of those, answered 502 or 504: the backend could not be reached or did not answer
	Errors5x int64  `json:"errors_5xx"` // of those, any 5xx
	Last     int64  `json:"last"`       // time of the newest request, unix seconds
}

// HostHealth looks at the last sample requests of every host inside the
// filter's range. Hosts without a request in the range are left out.
func (q *Querier) HostHealth(ctx context.Context, f Filter, sample int) ([]HostHealth, error) {
	out := []HostHealth{}
	err := q.run(ctx, f, func(src string) string {
		return `SELECT host_id, count(*), count(*) FILTER (WHERE status IN (502, 504)), count(*) FILTER (WHERE status >= 500),
			epoch(max(ts))::BIGINT
			FROM (SELECT host_id, status, ts, row_number() OVER (PARTITION BY host_id ORDER BY ts DESC) AS rn` + src + `)
			WHERE rn <= ? GROUP BY host_id ORDER BY host_id`
	}, []any{sample}, func(r *sql.Rows) error {
		var h HostHealth
		if err := r.Scan(&h.HostID, &h.Sampled, &h.Down, &h.Errors5x, &h.Last); err != nil {
			return err
		}
		out = append(out, h)
		return nil
	})
	return out, err
}

// ---- raw requests ----

type Request struct {
	TS             time.Time `json:"ts"`
	HostID         uint32    `json:"host_id"`
	Host           *string   `json:"host"`
	ClientIP       *string   `json:"client_ip"`
	Method         *string   `json:"method"`
	Path           *string   `json:"path"`
	Query          *string   `json:"query"`
	Protocol       *string   `json:"protocol"`
	Status         int       `json:"status"`
	BytesSent      *int64    `json:"bytes_sent"`
	RequestTimeUS  *int64    `json:"request_time_us"`
	UpstreamTimeUS *int64    `json:"upstream_time_us"`
	UpstreamStatus *int64    `json:"upstream_status"`
	UpstreamAddr   *string   `json:"upstream_addr"`
	Referer        *string   `json:"referer"`
	UserAgent      *string   `json:"user_agent"`
	RequestID      string    `json:"request_id"`
	Browser        *string   `json:"browser"`
	OS             *string   `json:"os"`
	Device         *string   `json:"device"`
	Country        *string   `json:"country"`
	City           *string   `json:"city"`
	ASOrg          *string   `json:"as_org"`
	IsBot          *bool     `json:"is_bot"` // by its User-Agent or its network
}

// Cursor is the keyset position: rows strictly before (TS, RequestID).
type Cursor struct {
	TS        time.Time
	RequestID string
}

// Requests returns the most recent rows first, paginated by (ts, request_id).
func (q *Querier) Requests(ctx context.Context, f Filter, before *Cursor, limit int) ([]Request, error) {
	out := []Request{}
	var extra []any
	keyset := ""
	if before != nil {
		keyset = " AND (ts < ? OR (ts = ? AND coalesce(request_id, '') < ?))"
		extra = append(extra, before.TS.UTC(), before.TS.UTC(), before.RequestID)
	}
	extra = append(extra, limit)
	err := q.run(ctx, f, func(src string) string {
		return `SELECT ts, host_id, host, client_ip, method, path, query, protocol, status,
			bytes_sent::BIGINT, request_time_us::BIGINT, upstream_time_us::BIGINT, upstream_status::BIGINT,
			upstream_addr, referer, user_agent, coalesce(request_id, ''),
			browser, os, device, country, city, as_org, CASE WHEN is_bot IS NULL AND datacenter IS NULL THEN NULL ELSE ` + botSQL + ` END` + src + keyset +
			" ORDER BY ts DESC, coalesce(request_id, '') DESC LIMIT ?"
	}, extra, func(r *sql.Rows) error {
		var x Request
		var host, ip, method, path, query, proto, uaddr, ref, ua sql.NullString
		var bytes, rt, ut, us sql.NullInt64
		var browser, os, device, country, city, org sql.NullString
		var bot sql.NullBool
		if err := r.Scan(&x.TS, &x.HostID, &host, &ip, &method, &path, &query, &proto, &x.Status,
			&bytes, &rt, &ut, &us, &uaddr, &ref, &ua, &x.RequestID,
			&browser, &os, &device, &country, &city, &org, &bot); err != nil {
			return err
		}
		x.Browser, x.OS, x.Device, x.Country, x.City, x.ASOrg = sptr(browser), sptr(os), sptr(device), sptr(country), sptr(city), sptr(org)
		if bot.Valid {
			x.IsBot = &bot.Bool
		}
		x.Host, x.ClientIP, x.Method, x.Path, x.Query, x.Protocol = sptr(host), sptr(ip), sptr(method), sptr(path), sptr(query), sptr(proto)
		x.UpstreamAddr, x.Referer, x.UserAgent = sptr(uaddr), sptr(ref), sptr(ua)
		x.BytesSent, x.RequestTimeUS, x.UpstreamTimeUS, x.UpstreamStatus = iptr(bytes), iptr(rt), iptr(ut), iptr(us)
		out = append(out, x)
		return nil
	})
	return out, err
}

func sptr(n sql.NullString) *string {
	if !n.Valid {
		return nil
	}
	return &n.String
}

func iptr(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	return &n.Int64
}

// ---- visits ----

// VisitGap ends a visit: a visitor's next page view after this long starts
// a new one (the common 30 minutes).
const VisitGap = 30 * time.Minute

// Visits are put together at query time from page views: one visitor id's
// page views with less than VisitGap between them form a visit. Visitor ids
// change daily, so a visit never spans midnight UTC. Everything here is a
// sum, so answers of several nodes can be added up; ratios (pages per
// visit, bounce rate, average length) are for the reader to work out.
type VisitStats struct {
	Visits    int64   `json:"visits"`
	Bounces   int64   `json:"bounces"`    // visits of a single page view
	PageViews int64   `json:"page_views"` // in all visits
	DurationS float64 `json:"duration_s"` // sum of the visits' lengths (first to last page view)
}

// VisitRow is one entry page, exit page or entry source.
type VisitRow struct {
	Key       *string `json:"key"`
	Visits    int64   `json:"visits"`
	Bounces   int64   `json:"bounces"`
	PageViews int64   `json:"page_views"`
	DurationS float64 `json:"duration_s"`
}

// visitsSQL builds the visits of the page views in src.
func visitsSQL(src string) string {
	gap := fmt.Sprintf("INTERVAL '%d seconds'", int64(VisitGap/time.Second))
	return `WITH pv AS (
		SELECT visitor, ts, path, source, ref_domain` + src + ` AND page_view AND visitor IS NOT NULL
	), marked AS (
		SELECT *, CASE WHEN ts - lag(ts) OVER (PARTITION BY visitor ORDER BY ts) <= ` + gap + ` THEN 0 ELSE 1 END AS starts FROM pv
	), numbered AS (
		SELECT *, sum(starts) OVER (PARTITION BY visitor ORDER BY ts ROWS UNBOUNDED PRECEDING) AS n FROM marked
	), visits AS (
		SELECT count(*) AS pages, epoch(max(ts)) - epoch(min(ts)) AS secs,
			arg_min(path, ts) AS entry_page, arg_max(path, ts) AS exit_page,
			arg_min(source, ts) AS entry_source, arg_min(CASE WHEN source IS DISTINCT FROM 'internal' THEN ref_domain END, ts) AS entry_ref
		FROM numbered GROUP BY visitor, n
	)`
}

func (q *Querier) Visits(ctx context.Context, f Filter) (VisitStats, error) {
	var s VisitStats
	err := q.run(ctx, f, func(src string) string {
		return visitsSQL(src) + ` SELECT count(*), count(*) FILTER (WHERE pages = 1), coalesce(sum(pages), 0)::BIGINT,
			round(coalesce(sum(secs), 0), 3)::DOUBLE FROM visits`
	}, nil, func(r *sql.Rows) error {
		return r.Scan(&s.Visits, &s.Bounces, &s.PageViews, &s.DurationS)
	})
	return s, err
}

var visitDims = map[string]string{
	"entry_page":   "entry_page",
	"exit_page":    "exit_page",
	"entry_source": "entry_source",
	"entry_ref":    "entry_ref",
}

// VisitTop lists entry pages, exit pages, entry sources or referring sites
// of visits, most visits first.
func (q *Querier) VisitTop(ctx context.Context, f Filter, by string, limit int) ([]VisitRow, error) {
	col, ok := visitDims[by]
	if !ok {
		return nil, fmt.Errorf("%w: by", ErrBadParam)
	}
	out := []VisitRow{}
	err := q.run(ctx, f, func(src string) string {
		return visitsSQL(src) + ` SELECT ` + col + ` AS k, count(*) AS v, count(*) FILTER (WHERE pages = 1),
			sum(pages)::BIGINT, round(sum(secs), 3)::DOUBLE FROM visits GROUP BY k ORDER BY v DESC, k LIMIT ?`
	}, []any{limit}, func(r *sql.Rows) error {
		var x VisitRow
		var k sql.NullString
		if err := r.Scan(&k, &x.Visits, &x.Bounces, &x.PageViews, &x.DurationS); err != nil {
			return err
		}
		x.Key = sptr(k)
		out = append(out, x)
		return nil
	})
	return out, err
}
