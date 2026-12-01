package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/store"
)

// gqlServer is a server with a real analytics database holding 120 requests
// from the last two minutes: two hosts, some 404s and 500s.
func gqlServer(t *testing.T) (url_ string, readToken string, cookie *http.Cookie, st *store.Store) {
	if !analytics.Available {
		t.Skip("this build has no analytics database")
	}
	t.Helper()
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	var err error
	st, err = store.Open(ctx, filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := analytics.Open(ctx, analytics.Options{Path: filepath.Join(t.TempDir(), "a.duckdb"), MemoryLimit: "256MiB", Threads: 2, ReadPool: 2}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	rows := make(chan analytics.Row, 256)
	w, err := analytics.NewWriter(ctx, db, rows, analytics.WriterOptions{FlushRows: 50, FlushInterval: 10 * time.Millisecond,
		Retention: func() time.Duration { return 72 * time.Hour }}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	go w.Run()
	t.Cleanup(func() { close(rows); <-w.Stopped(); db.Close(); st.Close() })

	now := time.Now()
	for i := range 120 {
		status := uint16(200)
		switch {
		case i%10 == 0:
			status = 500
		case i%10 == 1:
			status = 404
		}
		rows <- analytics.Row{TS: now.Add(-time.Duration(i) * time.Second).UnixMicro(), HostID: uint32(1 + i%2), Status: status,
			Method: "GET", Path: fmt.Sprintf("/p%d", i%3), Host: "h.example", ClientIP: fmt.Sprintf("10.0.0.%d", i%5),
			BytesSent: 1000, RequestTimeUS: uint32(1000 + i), RequestID: fmt.Sprintf("r%04d", i)}
	}
	for len(rows) > 0 {
		time.Sleep(time.Millisecond)
	}
	if err := w.Checkpoint(ctx); err != nil { // commands flush first
		t.Fatal(err)
	}

	hash, _ := auth.HashPassword("correct horse battery")
	u, _ := st.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	token, tokenHash, _ := auth.NewToken(auth.TokenPrefix)
	st.CreateAPIToken(ctx, u.ID, "reader", tokenHash, "read", nil)
	st.CreateProxyHost(ctx, store.ProxyHost{Enabled: true, Domains: []string{"app.example.com"}, ForwardScheme: "http",
		Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}}})

	srv := httptest.NewServer(New(Deps{
		Log: quiet, Version: "test", UI: fstest.MapFS{"index.html": {Data: []byte("ui")}}, Store: st,
		Querier:     analytics.NewQuerier(db, w.Partitions, 2, 10*time.Second),
		WriterStats: w.Stats, IngestStats: func() ingest.Stats { return ingest.Stats{Received: 120} },
		Retention: func() time.Duration { return 72 * time.Hour },
	}))
	t.Cleanup(srv.Close)

	body, _ := json.Marshal(map[string]string{"email": "admin@example.com", "password": "correct horse battery"})
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set(csrfHeader, "ngmym")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()
	return srv.URL, token, resp.Cookies()[0], st
}

type gqlResponse struct {
	Data   map[string]json.RawMessage `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func gqlPost(t *testing.T, base, token, query string, vars map[string]any) (int, gqlResponse) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	req, _ := http.NewRequest("POST", base+"/api/graphql", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out gqlResponse
	raw, _ := io.ReadAll(resp.Body)
	json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestGraphQL(t *testing.T) {
	base, token, cookie, _ := gqlServer(t)

	// One request for a whole dashboard, with variables and two filters.
	const dashboard = `query Dash($f: Filter, $errors: Filter) {
	  summary(filter: $f) { requests bytes errors4xx errors5xx errorRate uniqueClients p95Us }
	  failing: summary(filter: $errors) { requests }
	  traffic: timeseries(filter: $f, metric: REQUESTS) { metric stepSeconds points { t v } }
	  status(filter: $f) { byStatus { status count } overTime { t c2xx c5xx } }
	  latency(filter: $f) { total { p50Us p99Us } upstream { p50Us } overTime { t p95Us } }
	  top(filter: $f, dimension: PATH, limit: 2) { key requests bytes }
	  requests(filter: $f, limit: 5) { rows { ts status path requestId bytesSent upstreamStatus } next }
	  ingest { datagramsReceived rowsAppended droppedParse }
	  hosts { id domains enabled }
	}`
	code, res := gqlPost(t, base, token, dashboard, map[string]any{"f": map[string]any{"from": "-10m"}, "errors": map[string]any{"from": "-10m", "statusClass": 5}})
	if code != 200 || len(res.Errors) > 0 {
		t.Fatalf("dashboard query: %d %+v", code, res.Errors)
	}
	var summary struct {
		Requests, Bytes, Errors4xx, Errors5xx, UniqueClients int64
		ErrorRate                                            float64
		P95Us                                                *float64
	}
	json.Unmarshal(res.Data["summary"], &summary)
	if summary.Requests != 120 || summary.Bytes != 120000 || summary.Errors4xx != 12 || summary.Errors5xx != 12 || summary.ErrorRate != 0.1 || summary.P95Us == nil {
		t.Errorf("summary: %+v", summary)
	}
	var failing struct{ Requests int64 }
	json.Unmarshal(res.Data["failing"], &failing)
	if failing.Requests != 12 {
		t.Errorf("aliased summary with its own filter: %+v", failing)
	}
	var traffic struct {
		Metric      string
		StepSeconds int
		Points      []struct {
			T int64
			V float64
		}
	}
	json.Unmarshal(res.Data["traffic"], &traffic)
	total := 0.0
	for _, p := range traffic.Points {
		total += p.V
	}
	if traffic.Metric != "REQUESTS" || traffic.StepSeconds != 5 || total != 120 {
		t.Errorf("timeseries: metric %s step %d total %v", traffic.Metric, traffic.StepSeconds, total)
	}
	var top []struct {
		Key      string
		Requests int64
	}
	json.Unmarshal(res.Data["top"], &top)
	if len(top) != 2 || top[0].Requests != 40 {
		t.Errorf("top: %+v", top)
	}
	var page struct {
		Rows []struct {
			Ts, RequestID  string
			Status         int
			BytesSent      *int64
			UpstreamStatus *int
		}
		Next *string
	}
	json.Unmarshal(res.Data["requests"], &page)
	if len(page.Rows) != 5 || page.Rows[0].RequestID != "r0000" || page.Next == nil || *page.Rows[0].BytesSent != 1000 || page.Rows[0].UpstreamStatus != nil {
		t.Errorf("requests: %+v", page)
	}
	// The cursor continues where the page ended.
	_, res2 := gqlPost(t, base, token, `query($b: String) { requests(filter: {from: "-10m"}, limit: 5, before: $b) { rows { requestId } } }`, map[string]any{"b": *page.Next})
	if !strings.Contains(string(res2.Data["requests"]), `"r0005"`) || strings.Contains(string(res2.Data["requests"]), `"r0004"`) {
		t.Errorf("second page: %s %+v", res2.Data["requests"], res2.Errors)
	}
	var hosts []struct {
		ID      int
		Domains []string
	}
	json.Unmarshal(res.Data["hosts"], &hosts)
	if len(hosts) != 1 || hosts[0].Domains[0] != "app.example.com" {
		t.Errorf("hosts: %+v", hosts)
	}
	if !strings.Contains(string(res.Data["ingest"]), `"datagramsReceived":120`) || !strings.Contains(string(res.Data["ingest"]), `"rowsAppended":120`) {
		t.Errorf("ingest: %s", res.Data["ingest"])
	}

	// The same over GET, as curl or a browser link would send it.
	resp, err := http.Get(base + "/api/graphql?query=" + url.QueryEscape(`{ summary(filter: {hostId: 1, from: "-10m"}) { requests } }`))
	if err != nil || resp.StatusCode != 401 {
		t.Errorf("GET without credentials: %v", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", base+"/api/graphql?query="+url.QueryEscape(`{ summary(filter: {hostId: 1, from: "-10m"}) { requests } }`), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	raw, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(raw), `"requests":60`) {
		t.Errorf("GET query: %s", raw)
	}

	// Errors: bad input comes back as GraphQL errors, never as a 500 or with internals.
	for name, q := range map[string]string{
		"unknown field":    `{ summary { passwords } }`,
		"unknown metric":   `{ timeseries(metric: EVERYTHING) { stepSeconds } }`,
		"bad range":        `{ summary(filter: {from: "yesterday"}) { requests } }`,
		"bad status class": `{ summary(filter: {statusClass: 9}) { requests } }`,
		"limit too large":  `{ top(dimension: PATH, limit: 100000) { key } }`,
		"mutation":         `mutation { summary { requests } }`,
		"too deep":         `{ status { overTime { t } } latency { overTime { t } total { p50Us } } a: __schema { types { fields { type { ofType { ofType { ofType { ofType { name } } } } } } } } }`,
	} {
		code, res := gqlPost(t, base, token, q, nil)
		if code != 200 || len(res.Errors) == 0 {
			t.Errorf("%s: status %d, errors %+v", name, code, res.Errors)
		}
		for _, e := range res.Errors {
			if strings.Contains(e.Message, "duckdb") || strings.Contains(e.Message, "SELECT") || strings.Contains(e.Message, ".go:") {
				t.Errorf("%s leaks internals: %s", name, e.Message)
			}
		}
	}

	// A request cannot fan out into an unbounded number of queries through aliases.
	var many strings.Builder
	many.WriteString("{")
	for i := range 40 {
		fmt.Fprintf(&many, ` a%d: summary(filter: {hostId: %d}) { requests }`, i, i+10)
	}
	many.WriteString(" }")
	if _, res := gqlPost(t, base, token, many.String(), nil); len(res.Errors) == 0 || !strings.Contains(res.Errors[0].Message, "more than 24") {
		t.Errorf("40 aliased queries were all run: %d errors", len(res.Errors))
	}

	// Authentication: nothing without credentials; a browser session needs the CSRF header on POST.
	if code, _ := gqlPost(t, base, "", `{ ingest { rowsAppended } }`, nil); code != 401 {
		t.Errorf("POST without credentials: %d", code)
	}
	post := func(withHeader bool) int {
		req, _ := http.NewRequest("POST", base+"/api/graphql", strings.NewReader(`{"query":"{ ingest { rowsAppended } }"}`))
		req.AddCookie(cookie)
		if withHeader {
			req.Header.Set(csrfHeader, "ngmym")
		}
		resp, _ := http.DefaultClient.Do(req)
		resp.Body.Close()
		return resp.StatusCode
	}
	if post(false) != 403 || post(true) != 200 {
		t.Errorf("session POST: without header %d (want 403), with header %d (want 200)", post(false), post(true))
	}

	// The schema is published for client tooling.
	req, _ = http.NewRequest("GET", base+"/api/graphql/schema", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	raw, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.HasPrefix(string(raw), "schema { query: Query }") || !strings.Contains(string(raw), "timeseries(filter: Filter") {
		t.Errorf("schema endpoint: %d %.60s", resp.StatusCode, raw)
	}
	// Introspection works too (GraphiQL and code generators rely on it).
	if _, res := gqlPost(t, base, token, `{ __type(name: "Summary") { fields { name } } }`, nil); !strings.Contains(string(res.Data["__type"]), "uniqueClients") {
		t.Errorf("introspection: %s %+v", res.Data["__type"], res.Errors)
	}
}

// An account limited to some domains sees analytics for those hosts only,
// through REST and GraphQL alike, whatever filter it sends.
func TestAnalyticsScope(t *testing.T) {
	base, _, _, st := gqlServer(t)
	ctx := context.Background()
	// gqlServer made host 1 (app.example.com); traffic is split evenly
	// between host ids 1 and 2.
	st.CreateProxyHost(ctx, store.ProxyHost{Enabled: true, Domains: []string{"other.example.com"}, ForwardScheme: "http",
		Upstreams: []store.Upstream{{Host: "10.0.0.2", Port: 80, Weight: 1}}})
	mk := func(email string, roles, scope []string) string {
		u, err := st.CreateUser(ctx, email, email, "x", false)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetUserAccess(ctx, u.ID, false, roles, scope); err != nil {
			t.Fatal(err)
		}
		token, hash, _ := auth.NewToken(auth.TokenPrefix)
		st.CreateAPIToken(ctx, u.ID, "t", hash, "read", nil)
		return token
	}
	scoped := mk("scoped@example.com", []string{"analytics"}, []string{"app.example.com"})
	everything := mk("all@example.com", []string{"analytics"}, []string{"*"})
	nobody := mk("none@example.com", []string{"analytics"}, []string{"unrelated.example.org"})
	configOnly := mk("config@example.com", []string{"config_read"}, []string{"*"})

	rest := func(token, path string) (int, string) {
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	requests := func(token, query string) string {
		_, body := rest(token, "/api/analytics/summary?from=-10m"+query)
		return body[:strings.Index(body, ",")]
	}
	if got := requests(everything, ""); got != `{"requests":120` {
		t.Errorf("unlimited account: %s", got)
	}
	if got := requests(scoped, ""); got != `{"requests":60` {
		t.Errorf("scoped account, all hosts: %s", got)
	}
	// Asking for a host outside the scope returns nothing, not that host.
	if got := requests(scoped, "&host_id=2"); got != `{"requests":0` {
		t.Errorf("scoped account asking for another host: %s", got)
	}
	if got := requests(scoped, "&host_id=1"); got != `{"requests":60` {
		t.Errorf("scoped account asking for its own host: %s", got)
	}
	if got := requests(nobody, ""); got != `{"requests":0` {
		t.Errorf("account with no matching host: %s", got)
	}
	// The raw request log and top lists are limited the same way.
	if _, body := rest(scoped, "/api/analytics/requests?from=-10m&limit=1000"); strings.Contains(body, `"host_id":2`) || !strings.Contains(body, `"host_id":1`) {
		t.Error("the raw request log leaks another host's requests")
	}
	// GraphQL: same numbers, and the host list is limited too.
	_, res := gqlPost(t, base, scoped, `{ summary(filter:{from:"-10m"}) { requests } other: summary(filter:{from:"-10m", hostId: 2}) { requests } hosts { domains } }`, nil)
	if string(res.Data["summary"]) != `{"requests":60}` || string(res.Data["other"]) != `{"requests":0}` ||
		strings.Contains(string(res.Data["hosts"]), "other.example.com") || !strings.Contains(string(res.Data["hosts"]), "app.example.com") {
		t.Errorf("graphql for a scoped account: %s %s %s", res.Data["summary"], res.Data["other"], res.Data["hosts"])
	}
	// A cached answer for one account is never served to another.
	if got := requests(everything, ""); got != `{"requests":120` {
		t.Errorf("unlimited account after a scoped one asked the same question: %s", got)
	}
	// Metrics cover everything, so a scoped account is refused; the
	// analytics role is required for all of it.
	if code, _ := rest(scoped, "/metrics"); code != 403 {
		t.Errorf("scoped account reading metrics: %d", code)
	}
	if code, _ := rest(everything, "/metrics"); code != 200 {
		t.Errorf("unlimited analytics account reading metrics: %d", code)
	}
	for _, path := range []string{"/api/analytics/summary", "/api/graphql?query=%7Bingest%7BrowsAppended%7D%7D", "/metrics"} {
		if code, _ := rest(configOnly, path); code != 403 {
			t.Errorf("account without the analytics role on %s: %d", path, code)
		}
	}
}
