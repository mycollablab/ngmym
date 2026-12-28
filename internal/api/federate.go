package api

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/mycollablab/ngmym/internal/store"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Analytics data stays on the node that recorded it. A request with
// ?nodes=<id>,<id> (or "all") is answered by asking those nodes and
// combining what they say:
//
//   - counts (requests, bytes, status codes, per-bucket series, top lists,
//     ingest counters) are added up, which is exact;
//   - percentiles cannot be added. They are averaged, weighted by each
//     node's number of requests in the range, which is an approximation;
//   - distinct client counts are added, so a visitor seen by two nodes
//     counts twice;
//   - the request log is merged by time.
//
// The answer names the nodes that could not be asked.

// recorder captures a handler's response in memory.
type recorder struct {
	status int
	hdr    http.Header
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header {
	if r.hdr == nil {
		r.hdr = http.Header{}
	}
	return r.hdr
}
func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
}
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}

// analyticsLocal runs one analytics request on this node as the given user,
// without going through a session. It serves the node's own share of a
// combined answer, and the requests other nodes send on a user's behalf.
func (s *server) analyticsLocal(ctx context.Context, id *identity, method, target string, body []byte) (int, []byte) {
	if s.AnalyticsOff != "" {
		return http.StatusNotFound, []byte(`{"error":"analytics are off on this node"}`)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return http.StatusBadRequest, []byte(`{"error":"bad request"}`)
	}
	rec := &recorder{}
	switch {
	case req.URL.Path == "/api/graphql":
		s.gqlExec(rec, req, id)
	case strings.HasPrefix(req.URL.Path, "/api/analytics/"):
		s.analyticsMux.ServeHTTP(rec, withIdentity(req, id))
	default:
		return http.StatusNotFound, []byte(`{"error":"not found"}`)
	}
	return rec.status, rec.body.Bytes()
}

// fedCaller is who asks another node of the cluster for analytics: the same
// credential, rebuilt there with no more than it has here.
type fedCaller struct {
	Kind     string   `json:"kind"`
	UserID   int64    `json:"user_id"`
	ClientID string   `json:"client_id,omitempty"`
	Scopes   []string `json:"scopes"`
	Limit    []string `json:"limit,omitempty"`
	MCP      bool     `json:"mcp,omitempty"`
}

func callerOf(id *identity) json.RawMessage {
	c := fedCaller{Kind: id.Kind, UserID: id.User.ID, ClientID: id.ClientID, Limit: id.limit, MCP: id.mcp}
	for sc, ok := range id.scopes {
		if ok {
			c.Scopes = append(c.Scopes, sc)
		}
	}
	slices.Sort(c.Scopes)
	b, _ := json.Marshal(c)
	return b
}

// AnalyticsAs is analyticsLocal for a caller from another node. The user
// (or client) is looked up here, so a disabled account or client is
// refused, and the caller keeps at most the scopes and the domain limit it
// had where it asked: a domain-limited token stays limited on every node.
func (s *server) AnalyticsAs(ctx context.Context, raw json.RawMessage, method, target string, body []byte) (int, []byte) {
	refuse := func(msg string) (int, []byte) {
		b, _ := json.Marshal(map[string]string{"error": msg})
		return http.StatusForbidden, b
	}
	var c fedCaller
	if json.Unmarshal(raw, &c) != nil {
		return refuse("bad request")
	}
	var id *identity
	switch c.Kind {
	case "client":
		cl, err := s.Store.OAuthClient(ctx, c.ClientID)
		if err != nil || !cl.Enabled {
			return refuse("unknown or disabled client")
		}
		stand := store.User{ID: 0, Name: cl.Name, Email: "client:" + cl.ClientID, IsAdmin: true, Scope: []string{"*"}}
		id = newIdentity(stand, "client", cl.ClientID, c.Scopes, c.Limit)
	case "session", "token", "oauth":
		u, err := s.Store.UserByID(ctx, c.UserID)
		if err != nil || u.Disabled {
			return refuse("unknown or disabled account")
		}
		id = newIdentity(u, c.Kind, c.ClientID, c.Scopes, c.Limit)
		id.ViaToken = c.Kind != "session"
	default:
		return refuse("bad request")
	}
	id.mcp = c.MCP
	if c.MCP && !id.has(ScopeMCP) {
		return refuse("this account or token may not use the MCP service")
	}
	if !id.can(RoleAnalytics) {
		return refuse("your account cannot view analytics")
	}
	return s.analyticsLocal(ctx, id, method, target, body)
}

type nodeAnswer struct {
	id, name string
	status   int
	body     []byte
	err      string
}

// federated wraps an analytics handler: with ?nodes= it asks the named
// nodes; without, or outside a cluster, it answers from this node alone.
func (s *server) federated(local handler) handler {
	return func(w http.ResponseWriter, r *http.Request, id *identity) {
		want := r.URL.Query().Get("nodes")
		if want == "" || s.Cluster == nil || !s.Cluster.Enabled() {
			if s.AnalyticsOff != "" {
				writeError(w, http.StatusNotFound, "analytics are off on this server: "+s.AnalyticsOff)
				return
			}
			local(w, r, id)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "request body too large")
			return
		}
		q := r.URL.Query()
		q.Del("nodes")
		target := r.URL.Path
		if enc := q.Encode(); enc != "" {
			target += "?" + enc
		}
		self := s.Cluster.SelfID()
		chosen := map[string]bool{}
		for _, n := range strings.Split(want, ",") {
			chosen[strings.TrimSpace(n)] = true
		}
		var answers []*nodeAnswer
		for _, m := range s.Cluster.Members(r.Context()) {
			if chosen["all"] || chosen[m.ID] {
				answers = append(answers, &nodeAnswer{id: m.ID, name: m.Name})
			}
		}
		if len(answers) == 0 {
			writeError(w, http.StatusBadRequest, "nodes names no node of this cluster")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		for _, a := range answers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if a.id == self {
					a.status, a.body = s.analyticsLocal(ctx, id, r.Method, target, body)
				} else {
					var err error
					if a.status, a.body, err = s.Cluster.Analytics(ctx, a.id, callerOf(id), r.Method, target, body); err != nil {
						a.err = err.Error()
					}
				}
				if a.err == "" && a.status != http.StatusOK {
					var e struct {
						Error string `json:"error"`
					}
					json.Unmarshal(a.body, &e)
					if a.err = e.Error; a.err == "" {
						a.err = "HTTP " + strconv.Itoa(a.status)
					}
				}
			}()
		}
		wg.Wait()
		// A request this node itself would refuse (a bad parameter) is not a
		// node problem: pass the refusal on as it is.
		if len(answers) == 1 || allFailedAlike(answers) {
			if a := answers[0]; a.status != 0 && a.status != http.StatusOK {
				writeRawJSON(w, a.status, a.body)
				return
			}
		}
		writeJSON(w, http.StatusOK, combine(r.URL.Path == "/api/graphql", answers))
	}
}

func allFailedAlike(answers []*nodeAnswer) bool {
	for _, a := range answers {
		if a.status == http.StatusOK || a.status == 0 || a.status != answers[0].status {
			return false
		}
	}
	return true
}

type nodeReport struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// combine merges the nodes' answers. For GraphQL the result keeps the
// GraphQL envelope and reports on the nodes under "extensions"; for REST
// the report is the field "nodes" beside the data.
func combine(graphQL bool, answers []*nodeAnswer) any {
	var parts []part
	var report []nodeReport
	var gqlErrors []any
	for _, a := range answers {
		rep := nodeReport{ID: a.id, Name: a.name, OK: a.err == "", Error: a.err}
		var v any
		if a.err == "" {
			dec := json.NewDecoder(bytes.NewReader(a.body))
			if err := dec.Decode(&v); err != nil {
				rep.OK, rep.Error = false, "unreadable answer"
			}
		}
		if rep.OK && graphQL {
			env, _ := v.(map[string]any)
			if errs, _ := env["errors"].([]any); len(errs) > 0 {
				gqlErrors = append(gqlErrors, errs...)
				if m, _ := errs[0].(map[string]any); m != nil {
					rep.Error, _ = m["message"].(string)
				}
				rep.OK = false
			}
			v = env["data"]
		}
		if rep.OK && v != nil {
			parts = append(parts, part{node: a.name, v: v})
		}
		report = append(report, rep)
	}
	var merged any
	if len(parts) > 0 {
		weigh(parts)
		merged = mergeParts(parts, true)
	}
	if graphQL {
		out := map[string]any{"data": merged, "extensions": map[string]any{"nodes": report}}
		if merged == nil && len(gqlErrors) > 0 {
			out["errors"] = gqlErrors
		}
		return out
	}
	if obj, ok := merged.(map[string]any); ok {
		obj["nodes"] = report
		return obj
	}
	return map[string]any{"data": merged, "nodes": report}
}

// part is one node's answer (or a piece of it) with that node's weight: its
// number of requests in the range, used to average what cannot be added.
type part struct {
	node   string
	v      any
	weight float64
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

// field reads a value under either spelling: GraphQL's (camelCase) or the
// REST API's (snake_case).
func field(m map[string]any, names ...string) (any, string, bool) {
	for _, n := range names {
		if v, ok := m[n]; ok {
			return v, n, true
		}
	}
	return nil, "", false
}

// weigh sets each part's weight from the summary it carries, if any.
func weigh(parts []part) {
	for i := range parts {
		parts[i].weight = 1
		m, _ := parts[i].v.(map[string]any)
		if m == nil {
			continue
		}
		candidates := []any{m}
		for _, v := range m {
			candidates = append(candidates, v)
		}
		for _, c := range candidates {
			if sm, _ := c.(map[string]any); sm != nil {
				_, _, isSummary := field(sm, "errorRate", "error_rate")
				if n, ok := num(sm["requests"]); ok && isSummary {
					parts[i].weight = n
					break
				}
			}
		}
	}
}

func sub(parts []part, get func(m map[string]any) (any, bool)) []part {
	var out []part
	for _, p := range parts {
		if m, _ := p.v.(map[string]any); m != nil {
			if v, ok := get(m); ok && v != nil {
				out = append(out, part{p.node, v, p.weight})
			}
		}
	}
	return out
}

func isPercentile(key string) bool {
	k := strings.ToLower(key)
	return len(k) >= 3 && k[0] == 'p' && k[1] >= '0' && k[1] <= '9' && (strings.HasSuffix(k, "us") || strings.HasSuffix(k, "ms"))
}

// mergeParts combines the same piece of every node's answer. The shape of
// the piece says what it is.
func mergeParts(parts []part, top bool) any {
	if len(parts) == 0 {
		return nil
	}
	switch first := parts[0].v.(type) {
	case map[string]any:
		return mergeObject(parts, first, top)
	case []any:
		return mergeList(parts)
	default:
		return first
	}
}

func mergeObject(parts []part, first map[string]any, top bool) any {
	_, _, isSeries := field(first, "points")
	_, _, isPage := field(first, "rows")
	if isPage {
		return mergeRequestPage(parts)
	}
	metric, _ := first["metric"].(string)
	out := map[string]any{}
	for key := range first {
		vals := sub(parts, func(m map[string]any) (any, bool) { v, ok := m[key]; return v, ok })
		if len(vals) == 0 {
			out[key] = nil
			continue
		}
		switch v0 := vals[0].v.(type) {
		case float64:
			lk := strings.ToLower(key)
			switch {
			case isPercentile(key):
				out[key] = weightedAverage(vals)
			case lk == "errorrate" || lk == "error_rate":
				out[key] = nil // recomputed below
			case lk == "stepseconds" || lk == "step_seconds" || lk == "t" || lk == "status":
				out[key] = v0
			case lk == "lastflushms" || lk == "last_flush_ms" || lk == "last":
				out[key] = maxOf(vals)
			default:
				out[key] = sumOf(vals)
			}
		case []any:
			if isSeries && key == "points" {
				out[key] = mergeBuckets(vals, strings.EqualFold(metric, "p95"))
			} else {
				out[key] = mergeList(vals)
			}
		case map[string]any:
			out[key] = mergeParts(vals, false)
		default:
			out[key] = v0
		}
	}
	// The error rate is a ratio of two sums, not a sum of ratios.
	if _, name, ok := field(first, "errorRate", "error_rate"); ok {
		req, _ := num(out["requests"])
		e5, _, _ := field(out, "errors5xx", "errors_5xx")
		if n, isNum := num(e5); isNum && req > 0 {
			out[name] = n / req
		} else {
			out[name] = 0.0
		}
	}
	return out
}

func sumOf(parts []part) float64 {
	t := 0.0
	for _, p := range parts {
		if f, ok := num(p.v); ok {
			t += f
		}
	}
	return t
}

func maxOf(parts []part) float64 {
	m := 0.0
	for _, p := range parts {
		if f, ok := num(p.v); ok && f > m {
			m = f
		}
	}
	return m
}

func weightedAverage(parts []part) any {
	total, w := 0.0, 0.0
	for _, p := range parts {
		if f, ok := num(p.v); ok {
			weight := p.weight
			if weight <= 0 {
				continue // a node without requests has nothing to say
			}
			total += f * weight
			w += weight
		}
	}
	if w == 0 {
		return nil
	}
	return total / w
}

// mergeList combines lists by what their elements are keyed on.
func mergeList(parts []part) any {
	var sample map[string]any
	for _, p := range parts {
		if l, _ := p.v.([]any); len(l) > 0 {
			sample, _ = l[0].(map[string]any)
			break
		}
	}
	if sample == nil {
		return []any{}
	}
	switch {
	case has(sample, "t"):
		return mergeBuckets(parts, false)
	case has(sample, "key"):
		return mergeKeyed(parts, "key", true)
	case has(sample, "status") && has(sample, "count"):
		return mergeKeyed(parts, "status", false)
	case has(sample, "host_id") && has(sample, "sampled"):
		// Host health: each node's recent requests add up; no list is cut.
		return mergeKeyed(parts, "host_id", false)
	default:
		// Things that are the same on every node (the host list).
		return parts[0].v
	}
}

func has(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// mergeBuckets combines time buckets: one output bucket per start time.
func mergeBuckets(parts []part, average bool) any {
	byT := map[float64][]part{}
	var order []float64
	for _, p := range parts {
		l, _ := p.v.([]any)
		for _, e := range l {
			m, _ := e.(map[string]any)
			t, ok := num(m["t"])
			if !ok {
				continue
			}
			if _, seen := byT[t]; !seen {
				order = append(order, t)
			}
			byT[t] = append(byT[t], part{p.node, m, p.weight})
		}
	}
	sort.Float64s(order)
	out := make([]any, 0, len(order))
	for _, t := range order {
		group := byT[t]
		first := group[0].v.(map[string]any)
		if _, isPoint := first["v"]; isPoint && average {
			vals := sub(group, func(m map[string]any) (any, bool) { v, ok := m["v"]; return v, ok })
			out = append(out, map[string]any{"t": t, "v": weightedAverage(vals)})
			continue
		}
		out = append(out, mergeObject(group, first, false))
	}
	return out
}

// mergeKeyed adds up rows that share a key (a path, a status code) and
// orders them by size again.
func mergeKeyed(parts []part, key string, cut bool) any {
	groups := map[string][]part{}
	var order []string
	longest := 0
	for _, p := range parts {
		l, _ := p.v.([]any)
		if len(l) > longest {
			longest = len(l)
		}
		for _, e := range l {
			m, _ := e.(map[string]any)
			if m == nil {
				continue
			}
			kb, _ := json.Marshal(m[key])
			k := string(kb)
			if _, seen := groups[k]; !seen {
				order = append(order, k)
			}
			// Weight a row's percentile by the row's own request count.
			w := p.weight
			if n, ok := num(m["requests"]); ok {
				w = n
			}
			groups[k] = append(groups[k], part{p.node, m, w})
		}
	}
	out := make([]any, 0, len(order))
	for _, k := range order {
		g := groups[k]
		first := g[0].v.(map[string]any)
		row := mergeObject(g, first, false).(map[string]any)
		row[key] = first[key]
		out = append(out, row)
	}
	size := func(v any) float64 {
		m := v.(map[string]any)
		if n, ok := num(m["requests"]); ok {
			return n
		}
		n, _ := num(m["count"])
		return n
	}
	if key == "host_id" {
		sort.SliceStable(out, func(i, j int) bool {
			a, _ := num(out[i].(map[string]any)["host_id"])
			b, _ := num(out[j].(map[string]any)["host_id"])
			return a < b
		})
	} else if key == "status" {
		sort.SliceStable(out, func(i, j int) bool {
			a, _ := num(out[i].(map[string]any)["status"])
			b, _ := num(out[j].(map[string]any)["status"])
			return a < b
		})
	} else {
		sort.SliceStable(out, func(i, j int) bool { return size(out[i]) > size(out[j]) })
	}
	// Each node sent its own top N; the combined list is cut to N again.
	if cut && len(out) > longest {
		out = out[:longest]
	}
	return out
}

// mergeRequestPage merges pages of the request log, newest first, and marks
// each row with the node it came from. The cursor for the next page is the
// position of the last row kept, which every node understands.
func mergeRequestPage(parts []part) any {
	type row struct {
		m  map[string]any
		ts time.Time
	}
	var rows []row
	limit, more := 0, false
	for _, p := range parts {
		m, _ := p.v.(map[string]any)
		l, _ := m["rows"].([]any)
		if len(l) > limit {
			limit = len(l)
		}
		if next, _ := m["next"].(string); next != "" {
			more = true
		}
		for _, e := range l {
			r, _ := e.(map[string]any)
			if r == nil {
				continue
			}
			s, _ := r["ts"].(string)
			ts, _ := time.Parse(time.RFC3339Nano, s)
			r["node"] = p.node
			rows = append(rows, row{r, ts})
		}
	}
	rid := func(r row) string {
		v, _, _ := field(r.m, "request_id", "requestId")
		s, _ := v.(string)
		return s
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].ts.Equal(rows[j].ts) {
			return rows[i].ts.After(rows[j].ts)
		}
		return rid(rows[i]) > rid(rows[j])
	})
	if len(rows) > limit {
		rows, more = rows[:limit], true
	}
	out := map[string]any{"rows": []any{}}
	list := make([]any, len(rows))
	for i, r := range rows {
		list[i] = r.m
	}
	out["rows"] = list
	if more && len(rows) > 0 {
		last := rows[len(rows)-1]
		out["next"] = strconv.FormatInt(last.ts.UnixMicro(), 10) + "_" + rid(last)
	} else if _, isGQL := parts[0].v.(map[string]any)["next"]; isGQL {
		out["next"] = nil
	}
	return out
}
