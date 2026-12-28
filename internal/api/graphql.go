package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/mycollablab/ngmym/internal/analytics"
)

// GraphQLSchema is the analytics API as a GraphQL schema. It covers the same
// data as the REST endpoints under /api/analytics; its point is that one
// request can ask for every panel of a dashboard at once, each with its own
// filter, and receive exactly the fields it names.
const GraphQLSchema = `
schema { query: Query }

"A whole number that may exceed 32 bits: counters, byte totals, Unix timestamps."
scalar BigInt

"Which requests to look at. Every field is optional."
input Filter {
  "Start of the range: RFC 3339, or relative to now such as -6h. Default -1h. Clamped to the retention window."
  from: String
  "End of the range: RFC 3339, relative, or now. Default now."
  to: String
  "Only this proxy host. Redirection and 404 hosts are host 0."
  hostId: Int
  "Only this status class: 2, 3, 4 or 5."
  statusClass: Int
  "Only this request method, for example GET."
  method: String
  "Only paths that start with this."
  pathPrefix: String
  "People, bots, or both (the default)."
  traffic: Traffic
  "Only requests that loaded a page (an HTML document), not images, scripts or API calls."
  pageViews: Boolean
  "Only requests whose visitor field equals this (the keys of the matching top list)."
  browser: String
  os: String
  device: String
  "ISO 3166-1 alpha-2 code, such as DE."
  country: String
  asn: Int
  refDomain: String
  source: String
  utmSource: String
  utmMedium: String
  utmCampaign: String
  lang: String
  "Only requests bot protection stopped for this reason (see Dimension BLOCKED)."
  blocked: String
}

"HUMANS: neither a bot by its User-Agent nor from a hosting or cloud network. BOTS: the rest."
enum Traffic { ALL HUMANS BOTS }

enum TopOrder { REQUESTS PAGE_VIEWS VISITORS }

enum Metric {
  REQUESTS
  BYTES
  "95th percentile of the response time, in microseconds"
  P95
  "responses with a 5xx status"
  ERRORS
  PAGE_VIEWS
  "approximate distinct visitors per bucket"
  VISITORS
}

"HOST is the host name a request asked for; PROXY_HOST is the id of the proxy host that handled it (0 for redirection and 404 hosts). The visitor dimensions are worked out from the User-Agent (BROWSER, BROWSER_VERSION, OS, DEVICE), the referrer (REF_DOMAIN, SOURCE: direct, internal, search, social, email or website), the query string (UTM_*), Accept-Language (LANG) and, with an IP database, the client address (COUNTRY, REGION, CITY, ASN; the row's label names the network)."
enum Dimension {
  PATH HOST CLIENT_IP USER_AGENT REFERER UPSTREAM_ADDR PROXY_HOST
  BROWSER BROWSER_VERSION OS DEVICE COUNTRY REGION CITY ASN REF_DOMAIN SOURCE UTM_SOURCE UTM_MEDIUM UTM_CAMPAIGN LANG
  "why bot protection stopped the request: banned, fake_crawler, country, probe, bot:<category> or challenge"
  BLOCKED
}

type Summary {
  requests: BigInt!
  bytes: BigInt!
  errors4xx: BigInt!
  errors5xx: BigInt!
  "5xx responses as a fraction of all requests"
  errorRate: Float!
  "approximate number of distinct client addresses"
  uniqueClients: BigInt!
  "requests that loaded a page"
  pageViews: BigInt!
  "approximate number of distinct visitors; a visitor's id changes every day, so over several days this counts visitor-days"
  visitors: BigInt!
  "requests from bots or hosting networks"
  botRequests: BigInt!
  "response time percentiles in microseconds; null when there were no requests"
  p50Us: Float
  p95Us: Float
  p99Us: Float
}

type Point {
  "start of the bucket, Unix seconds"
  t: BigInt!
  v: Float
}

"Buckets without traffic are omitted: treat a missing bucket as zero requests."
type Series {
  metric: Metric!
  stepSeconds: Int!
  points: [Point!]!
}

type StatusCount { status: Int! count: BigInt! }
type StatusBucket { t: BigInt! c1xx: BigInt! c2xx: BigInt! c3xx: BigInt! c4xx: BigInt! c5xx: BigInt! }
type StatusBreakdown {
  stepSeconds: Int!
  byStatus: [StatusCount!]!
  overTime: [StatusBucket!]!
}

type Quantiles { p50Us: Float p90Us: Float p95Us: Float p99Us: Float }
type LatencyBucket { t: BigInt! p50Us: Float p90Us: Float p95Us: Float p99Us: Float }
type Latency {
  stepSeconds: Int!
  "whole request, as the client saw it"
  total: Quantiles!
  "time spent waiting for the backend"
  upstream: Quantiles!
  overTime: [LatencyBucket!]!
}

"Visits: a visitor's page views with less than 30 minutes between them. All fields are sums, so ratios (pages per visit, bounce rate, average length) are worked out by the reader."
type Visits {
  visits: BigInt!
  "visits of a single page view"
  bounces: BigInt!
  pageViews: BigInt!
  "sum of the visits' lengths, first to last page view, in seconds"
  durationS: Float!
}

enum VisitDimension { ENTRY_PAGE EXIT_PAGE ENTRY_SOURCE ENTRY_REF }

type VisitRow { key: String visits: BigInt! bounces: BigInt! pageViews: BigInt! durationS: Float! }

type TopRow { key: String label: String requests: BigInt! pageViews: BigInt! visitors: BigInt! bytes: BigInt! p95Us: Float }

type Request {
  "RFC 3339 with microseconds"
  ts: String!
  hostId: Int!
  host: String
  clientIp: String
  method: String
  path: String
  query: String
  protocol: String
  status: Int!
  bytesSent: BigInt
  requestTimeUs: BigInt
  upstreamTimeUs: BigInt
  upstreamStatus: Int
  upstreamAddr: String
  referer: String
  userAgent: String
  requestId: String!
  browser: String
  os: String
  device: String
  isBot: Boolean
  country: String
  city: String
  asOrg: String
}

type RequestPage {
  rows: [Request!]!
  "pass as before to get the next, older page; null on the last page"
  next: String
}

"Health of the log pipeline since ngmym started. Non-zero drop counters mean the numbers undercount."
type IngestStats {
  datagramsReceived: BigInt!
  droppedReceive: BigInt!
  droppedParse: BigInt!
  parseErrors: BigInt!
  truncated: BigInt!
  rowsAppended: BigInt!
  rowsLost: BigInt!
  rowsOutOfRange: BigInt!
  flushErrors: BigInt!
  lastFlushMs: Float!
  rowsPerSecond: Float!
}

"A proxy host, to turn a hostId into names."
type Host { id: Int! domains: [String!]! enabled: Boolean! }

type Query {
  summary(filter: Filter): Summary!
  timeseries(filter: Filter, metric: Metric = REQUESTS): Series!
  status(filter: Filter): StatusBreakdown!
  latency(filter: Filter): Latency!
  "Only page views count; the traffic filter applies as usual."
  visits(filter: Filter): Visits!
  visitTop(filter: Filter, by: VisitDimension!, limit: Int = 20): [VisitRow!]!
  top(filter: Filter, dimension: Dimension!, limit: Int = 20, orderBy: TopOrder = REQUESTS): [TopRow!]!
  "Raw requests, newest first."
  requests(filter: Filter, limit: Int = 100, before: String): RequestPage!
  ingest: IngestStats!
  hosts: [Host!]!
}
`

// BigInt is the scalar for 64-bit integers; it travels as a JSON number.
type BigInt int64

func (BigInt) ImplementsGraphQLType(name string) bool { return name == "BigInt" }

func (b *BigInt) UnmarshalGraphQL(input any) error {
	switch v := input.(type) {
	case int32:
		*b = BigInt(v)
	case int64:
		*b = BigInt(v)
	case float64:
		*b = BigInt(v)
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return err
		}
		*b = BigInt(n)
	default:
		return fmt.Errorf("BigInt: unexpected %T", input)
	}
	return nil
}

func (b BigInt) MarshalJSON() ([]byte, error) { return strconv.AppendInt(nil, int64(b), 10), nil }

// ---- result types; field names match the schema ----

type gqlFilter struct {
	From                                                 *string
	To                                                   *string
	HostID                                               *int32
	StatusClass                                          *int32
	Method                                               *string
	PathPrefix                                           *string
	Traffic                                              *string
	PageViews                                            *bool
	Browser, Os, Device, Country                         *string
	Asn                                                  *int32
	RefDomain, Source, UtmSource, UtmMedium, UtmCampaign *string
	Lang                                                 *string
	Blocked                                              *string
}

type gqlSummary struct {
	Requests, Bytes, Errors4xx, Errors5xx, UniqueClients BigInt
	PageViews, Visitors, BotRequests                     BigInt
	ErrorRate                                            float64
	P50Us, P95Us, P99Us                                  *float64
}

type gqlPoint struct {
	T BigInt
	V *float64
}

type gqlSeries struct {
	Metric      string
	StepSeconds int32
	Points      []gqlPoint
}

type gqlStatusCount struct {
	Status int32
	Count  BigInt
}

type gqlStatusBucket struct{ T, C1xx, C2xx, C3xx, C4xx, C5xx BigInt }

type gqlStatus struct {
	StepSeconds int32
	ByStatus    []gqlStatusCount
	OverTime    []gqlStatusBucket
}

type gqlQuantiles struct{ P50Us, P90Us, P95Us, P99Us *float64 }

type gqlLatencyBucket struct {
	T                          BigInt
	P50Us, P90Us, P95Us, P99Us *float64
}

type gqlLatency struct {
	StepSeconds int32
	Total       gqlQuantiles
	Upstream    gqlQuantiles
	OverTime    []gqlLatencyBucket
}

type gqlTopRow struct {
	Key, Label                           *string
	Requests, PageViews, Visitors, Bytes BigInt
	P95Us                                *float64
}

type gqlRequest struct {
	Ts                                            string
	HostID                                        int32
	Host, ClientIP, Method, Path, Query, Protocol *string
	Status                                        int32
	BytesSent, RequestTimeUs, UpstreamTimeUs      *BigInt
	UpstreamStatus                                *int32
	UpstreamAddr, Referer, UserAgent              *string
	RequestID                                     string
	Browser, Os, Device, Country, City, AsOrg     *string
	IsBot                                         *bool
}

type gqlRequestPage struct {
	Rows []gqlRequest
	Next *string
}

type gqlIngest struct {
	DatagramsReceived, DroppedReceive, DroppedParse, ParseErrors, Truncated BigInt
	RowsAppended, RowsLost, RowsOutOfRange, FlushErrors                     BigInt
	LastFlushMs, RowsPerSecond                                              float64
}

type gqlHost struct {
	ID      int32
	Domains []string
	Enabled bool
}

// ---- resolvers ----

// maxResolversPerRequest bounds how many analytics queries one GraphQL
// request may start. Aliases let a client repeat a field many times; a
// dashboard needs a handful.
const maxResolversPerRequest = 24

type resolverBudget struct{ left atomic.Int32 }

type budgetKey struct{}

type gqlRoot struct {
	s     *server
	mu    sync.Mutex
	cache map[string]gqlCached
}

type gqlCached struct {
	value   any
	expires time.Time
}

// charge takes one resolver from the request's budget.
func charge(ctx context.Context) error {
	if b, _ := ctx.Value(budgetKey{}).(*resolverBudget); b != nil && b.left.Add(-1) < 0 {
		return fmt.Errorf("this request asks for more than %d analytics fields; split it up", maxResolversPerRequest)
	}
	return nil
}

// run is the common path of every analytics resolver: charge the request's
// budget, build the filter with the same rules as the REST API, and reuse a
// result computed in the last five seconds for the same question.
func gqlRun[T any](r *gqlRoot, ctx context.Context, name string, f *gqlFilter, extra any, fn func(analytics.Filter) (T, error)) (T, error) {
	var zero T
	if err := charge(ctx); err != nil {
		return zero, err
	}
	v := url.Values{}
	if f != nil {
		set := func(k string, s *string) {
			if s != nil {
				v.Set(k, *s)
			}
		}
		set("from", f.From)
		set("to", f.To)
		set("method", f.Method)
		set("path_prefix", f.PathPrefix)
		if f.HostID != nil {
			v.Set("host_id", strconv.Itoa(int(*f.HostID)))
		}
		if f.StatusClass != nil {
			v.Set("status_class", strconv.Itoa(int(*f.StatusClass)))
		}
		if f.Traffic != nil {
			v.Set("traffic", strings.ToLower(*f.Traffic))
		}
		if f.PageViews != nil {
			v.Set("page_views", strconv.FormatBool(*f.PageViews))
		}
		set("browser", f.Browser)
		set("os", f.Os)
		set("device", f.Device)
		set("country", f.Country)
		set("ref_domain", f.RefDomain)
		set("source", f.Source)
		set("utm_source", f.UtmSource)
		set("utm_medium", f.UtmMedium)
		set("utm_campaign", f.UtmCampaign)
		set("lang", f.Lang)
		set("blocked", f.Blocked)
		if f.Asn != nil {
			v.Set("asn", strconv.Itoa(int(*f.Asn)))
		}
	}
	now := r.s.Now()
	extraKey, _ := json.Marshal(extra)
	id := identityFrom(ctx)
	key := name + "?" + v.Encode() + "#" + string(extraKey) + "#" + id.scopeKey()
	r.mu.Lock()
	if c, ok := r.cache[key]; ok && now.Before(c.expires) {
		r.mu.Unlock()
		return c.value.(T), nil
	}
	r.mu.Unlock()

	filter, err := parseFilter(v, now, r.s.Retention())
	if err != nil {
		return zero, errors.New(strings.TrimPrefix(err.Error(), analytics.ErrBadParam.Error()+": "))
	}
	allowed, err := r.s.analyticsHosts(ctx, id)
	if err != nil {
		r.s.Log.Error("graphql scope lookup failed", "err", err)
		return zero, errors.New("query failed")
	}
	filter.HostIDs = allowed
	out, err := fn(filter)
	switch {
	case errors.Is(err, analytics.ErrBadParam):
		return zero, err
	case errors.Is(err, context.DeadlineExceeded):
		return zero, errors.New("query timed out")
	case err != nil:
		// The cause goes to the log, not to the client.
		if !errors.Is(err, context.Canceled) {
			r.s.Log.Error("graphql analytics query failed", "field", name, "err", err)
		}
		return zero, errors.New("query failed")
	}
	r.mu.Lock()
	if len(r.cache) >= 512 {
		for k, c := range r.cache {
			if now.After(c.expires) {
				delete(r.cache, k)
			}
		}
	}
	if len(r.cache) < 512 {
		r.cache[key] = gqlCached{out, now.Add(5 * time.Second)}
	}
	r.mu.Unlock()
	return out, nil
}

func big(n int64) BigInt { return BigInt(n) }

func bigPtr(n *int64) *BigInt {
	if n == nil {
		return nil
	}
	b := BigInt(*n)
	return &b
}

func (r *gqlRoot) Summary(ctx context.Context, args struct{ Filter *gqlFilter }) (gqlSummary, error) {
	return gqlRun(r, ctx, "summary", args.Filter, nil, func(f analytics.Filter) (gqlSummary, error) {
		s, err := r.s.Querier.Summary(ctx, f)
		return gqlSummary{Requests: big(s.Requests), Bytes: big(s.Bytes), Errors4xx: big(s.Errors4xx), Errors5xx: big(s.Errors5xx),
			UniqueClients: big(s.UniqueClients), PageViews: big(s.PageViews), Visitors: big(s.Visitors), BotRequests: big(s.BotRequests), ErrorRate: s.ErrorRate, P50Us: s.P50US, P95Us: s.P95US, P99Us: s.P99US}, err
	})
}

func (r *gqlRoot) Timeseries(ctx context.Context, args struct {
	Filter *gqlFilter
	Metric string
}) (gqlSeries, error) {
	return gqlRun(r, ctx, "timeseries", args.Filter, args.Metric, func(f analytics.Filter) (gqlSeries, error) {
		s, err := r.s.Querier.Timeseries(ctx, f, strings.ToLower(args.Metric))
		out := gqlSeries{Metric: args.Metric, StepSeconds: int32(s.StepSeconds), Points: make([]gqlPoint, len(s.Points))}
		for i, p := range s.Points {
			out.Points[i] = gqlPoint{big(p.T), p.V}
		}
		return out, err
	})
}

func (r *gqlRoot) Status(ctx context.Context, args struct{ Filter *gqlFilter }) (gqlStatus, error) {
	return gqlRun(r, ctx, "status", args.Filter, nil, func(f analytics.Filter) (gqlStatus, error) {
		s, err := r.s.Querier.Status(ctx, f)
		out := gqlStatus{StepSeconds: int32(s.StepSeconds), ByStatus: make([]gqlStatusCount, len(s.ByStatus)), OverTime: make([]gqlStatusBucket, len(s.OverTime))}
		for i, c := range s.ByStatus {
			out.ByStatus[i] = gqlStatusCount{int32(c.Status), big(c.Count)}
		}
		for i, b := range s.OverTime {
			out.OverTime[i] = gqlStatusBucket{big(b.T), big(b.C1xx), big(b.C2xx), big(b.C3xx), big(b.C4xx), big(b.C5xx)}
		}
		return out, err
	})
}

func (r *gqlRoot) Latency(ctx context.Context, args struct{ Filter *gqlFilter }) (gqlLatency, error) {
	return gqlRun(r, ctx, "latency", args.Filter, nil, func(f analytics.Filter) (gqlLatency, error) {
		l, err := r.s.Querier.Latency(ctx, f)
		q := func(x analytics.Quantiles) gqlQuantiles { return gqlQuantiles{x.P50, x.P90, x.P95, x.P99} }
		out := gqlLatency{StepSeconds: int32(l.StepSeconds), Total: q(l.Total), Upstream: q(l.Upstream), OverTime: make([]gqlLatencyBucket, len(l.OverTime))}
		for i, b := range l.OverTime {
			out.OverTime[i] = gqlLatencyBucket{big(b.T), b.P50, b.P90, b.P95, b.P99}
		}
		return out, err
	})
}

func (r *gqlRoot) Top(ctx context.Context, args struct {
	Filter    *gqlFilter
	Dimension string
	Limit     int32
	OrderBy   string
}) ([]gqlTopRow, error) {
	if args.Limit < 1 || args.Limit > 100 {
		return nil, errors.New("limit must be between 1 and 100")
	}
	return gqlRun(r, ctx, "top", args.Filter, []any{args.Dimension, args.Limit, args.OrderBy}, func(f analytics.Filter) ([]gqlTopRow, error) {
		rows, err := r.s.Querier.TopBy(ctx, f, strings.ToLower(args.Dimension), strings.ToLower(args.OrderBy), int(args.Limit))
		out := make([]gqlTopRow, len(rows))
		for i, t := range rows {
			out[i] = gqlTopRow{Key: t.Key, Label: t.Label, Requests: big(t.Requests), PageViews: big(t.PageViews),
				Visitors: big(t.Visitors), Bytes: big(t.Bytes), P95Us: t.P95US}
		}
		return out, err
	})
}

type gqlVisits struct {
	Visits, Bounces, PageViews BigInt
	DurationS                  float64
}

type gqlVisitRow struct {
	Key                        *string
	Visits, Bounces, PageViews BigInt
	DurationS                  float64
}

func (r *gqlRoot) Visits(ctx context.Context, args struct{ Filter *gqlFilter }) (gqlVisits, error) {
	return gqlRun(r, ctx, "visits", args.Filter, nil, func(f analytics.Filter) (gqlVisits, error) {
		v, err := r.s.Querier.Visits(ctx, f)
		return gqlVisits{big(v.Visits), big(v.Bounces), big(v.PageViews), v.DurationS}, err
	})
}

func (r *gqlRoot) VisitTop(ctx context.Context, args struct {
	Filter *gqlFilter
	By     string
	Limit  int32
}) ([]gqlVisitRow, error) {
	if args.Limit < 1 || args.Limit > 100 {
		return nil, errors.New("limit must be between 1 and 100")
	}
	return gqlRun(r, ctx, "visitTop", args.Filter, []any{args.By, args.Limit}, func(f analytics.Filter) ([]gqlVisitRow, error) {
		rows, err := r.s.Querier.VisitTop(ctx, f, strings.ToLower(args.By), int(args.Limit))
		out := make([]gqlVisitRow, len(rows))
		for i, x := range rows {
			out[i] = gqlVisitRow{x.Key, big(x.Visits), big(x.Bounces), big(x.PageViews), x.DurationS}
		}
		return out, err
	})
}

func (r *gqlRoot) Requests(ctx context.Context, args struct {
	Filter *gqlFilter
	Limit  int32
	Before *string
}) (gqlRequestPage, error) {
	if args.Limit < 1 || args.Limit > 1000 {
		return gqlRequestPage{}, errors.New("limit must be between 1 and 1000")
	}
	var before *analytics.Cursor
	if args.Before != nil && *args.Before != "" {
		us, rid, ok := strings.Cut(*args.Before, "_")
		n, err := strconv.ParseInt(us, 10, 64)
		if !ok || err != nil {
			return gqlRequestPage{}, errors.New("invalid before cursor")
		}
		before = &analytics.Cursor{TS: time.UnixMicro(n), RequestID: rid}
	}
	return gqlRun(r, ctx, "requests", args.Filter, []any{args.Limit, args.Before}, func(f analytics.Filter) (gqlRequestPage, error) {
		rows, err := r.s.Querier.Requests(ctx, f, before, int(args.Limit))
		page := gqlRequestPage{Rows: make([]gqlRequest, len(rows))}
		for i, x := range rows {
			var us *int32
			if x.UpstreamStatus != nil {
				n := int32(*x.UpstreamStatus)
				us = &n
			}
			page.Rows[i] = gqlRequest{Ts: x.TS.UTC().Format("2006-01-02T15:04:05.000000Z"), HostID: int32(x.HostID), Host: x.Host, ClientIP: x.ClientIP,
				Method: x.Method, Path: x.Path, Query: x.Query, Protocol: x.Protocol, Status: int32(x.Status), BytesSent: bigPtr(x.BytesSent),
				RequestTimeUs: bigPtr(x.RequestTimeUS), UpstreamTimeUs: bigPtr(x.UpstreamTimeUS), UpstreamStatus: us,
				UpstreamAddr: x.UpstreamAddr, Referer: x.Referer, UserAgent: x.UserAgent, RequestID: x.RequestID,
				Browser: x.Browser, Os: x.OS, Device: x.Device, Country: x.Country, City: x.City, AsOrg: x.ASOrg, IsBot: x.IsBot}
		}
		if len(rows) == int(args.Limit) && len(rows) > 0 {
			last := rows[len(rows)-1]
			next := strconv.FormatInt(last.TS.UnixMicro(), 10) + "_" + last.RequestID
			page.Next = &next
		}
		return page, err
	})
}

func (r *gqlRoot) Ingest(ctx context.Context) (gqlIngest, error) {
	if err := charge(ctx); err != nil {
		return gqlIngest{}, err
	}
	// Server-wide counters: only for those who see every host.
	if id := identityFrom(ctx); id == nil || !id.all() {
		return gqlIngest{}, errors.New("ingest counters cover every host; your account is limited to some")
	}
	in, w := r.s.IngestStats(), r.s.WriterStats()
	u := func(n uint64) BigInt { return BigInt(n) }
	return gqlIngest{DatagramsReceived: u(in.Received), DroppedReceive: u(in.DroppedRecv), DroppedParse: u(in.DroppedParse),
		ParseErrors: u(in.ParseErrors), Truncated: u(in.Truncated), RowsAppended: u(w.RowsAppended), RowsLost: u(w.RowsLost),
		RowsOutOfRange: u(w.RowsOutOfRange), FlushErrors: u(w.FlushErrors), LastFlushMs: w.LastFlushMS, RowsPerSecond: w.RowsPerSecond}, nil
}

func (r *gqlRoot) Hosts(ctx context.Context) ([]gqlHost, error) {
	if err := charge(ctx); err != nil {
		return nil, err
	}
	hosts, err := r.s.Store.ListProxyHosts(ctx)
	if err != nil {
		r.s.Log.Error("graphql hosts failed", "err", err)
		return nil, errors.New("query failed")
	}
	hosts = visibleHosts(identityFrom(ctx), hosts)
	out := make([]gqlHost, len(hosts))
	for i, h := range hosts {
		out[i] = gqlHost{int32(h.ID), h.Domains, h.Enabled}
	}
	return out, nil
}

// registerGraphQL serves the schema at /api/graphql. Queries arrive as a
// POST with a JSON body {query, variables, operationName}, or as a GET with
// the same names in the query string. GET /api/graphql/schema returns the
// schema text.
func (s *server) registerGraphQL() {
	schema := graphql.MustParseSchema(GraphQLSchema, &gqlRoot{s: s, cache: map[string]gqlCached{}},
		graphql.UseFieldResolvers(), graphql.UseStringDescriptions(),
		graphql.MaxDepth(8), graphql.MaxQueryLength(16<<10), graphql.MaxParallelism(4))

	exec := func(w http.ResponseWriter, r *http.Request, id *identity) {
		r = withIdentity(r, id)
		var in struct {
			Query         string         `json:"query"`
			OperationName string         `json:"operationName"`
			Variables     map[string]any `json:"variables"`
		}
		if r.Method == http.MethodGet {
			q := r.URL.Query()
			in.Query, in.OperationName = q.Get("query"), q.Get("operationName")
			if v := q.Get("variables"); v != "" {
				if err := json.Unmarshal([]byte(v), &in.Variables); err != nil {
					writeError(w, http.StatusBadRequest, "variables must be a JSON object")
					return
				}
			}
		} else if !decode(w, r, &in) {
			return
		}
		if strings.TrimSpace(in.Query) == "" {
			writeError(w, http.StatusBadRequest, "no query given")
			return
		}
		budget := &resolverBudget{}
		budget.left.Store(maxResolversPerRequest)
		resp := schema.Exec(context.WithValue(r.Context(), budgetKey{}, budget), in.Query, in.OperationName, in.Variables)
		// GraphQL reports errors in the body with status 200, by convention.
		writeJSON(w, http.StatusOK, resp)
	}
	s.gqlExec = exec
	s.mux.Handle("GET /api/graphql", s.guard(levelAnalytics, s.federated(exec)))
	s.mux.Handle("POST /api/graphql", s.guardQuery(s.federated(exec)))
	s.mux.Handle("GET /api/graphql/schema", s.guard(levelAnalytics, func(w http.ResponseWriter, r *http.Request, _ *identity) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(strings.TrimLeft(GraphQLSchema, "\n")))
	}))
}

// guardQuery protects a read-only operation that arrives as a POST: any
// signed-in user or token may call it, read-only tokens included. A browser
// session must still send the CSRF header, because the request is a POST.
func (s *server) guardQuery(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := s.identify(r)
		switch {
		case err != nil:
			s.Log.Error("authentication lookup failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
		case id == nil:
			writeError(w, http.StatusUnauthorized, "authentication required")
		case !id.ViaToken && r.Header.Get(csrfHeader) == "":
			writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
		case mcpRefusal(id, r) != "":
			writeError(w, http.StatusForbidden, mcpRefusal(id, r))
		case !id.can(RoleAnalytics):
			writeError(w, http.StatusForbidden, "your account cannot view analytics")
		default:
			h(w, r, id)
		}
	})
}
