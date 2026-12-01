package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/cluster"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
)

// clusterServer is an ngmym API with a cluster node, as app.Run wires it.
func clusterServer(t *testing.T) (*httptest.Server, *store.Store, *cluster.Node) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, hash, _ := auth.NewToken("setup_")
	st.SetSetting(context.Background(), SetupTokenKey, hex.EncodeToString(hash))
	box, err := secrets.Load(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	node := cluster.New(cluster.Options{Store: st, Box: box, KeyPath: filepath.Join(dir, "master.key"), Software: "test", Log: log, Interval: time.Hour})
	srv := httptest.NewServer(New(Deps{
		Log: log, Version: "test", UI: fstest.MapFS{"index.html": {Data: []byte("<html>ui</html>")}}, Store: st, Cluster: node,
		WriterStats: func() analytics.WriterStats { return analytics.WriterStats{RowsAppended: 5} },
		IngestStats: func() ingest.Stats { return ingest.Stats{} },
		Retention:   func() time.Duration { return 72 * time.Hour },
	}))
	t.Cleanup(srv.Close)
	return srv, st, node
}

func TestClusterAPI(t *testing.T) {
	ctx := context.Background()
	srvA, stA, nodeA := clusterServer(t)
	srvB, stB, nodeB := clusterServer(t)
	hash, _ := auth.HashPassword("correct horse battery")
	stA.CreateFirstUser(ctx, "admin@example.com", "Admin", hash)
	otherHash, _ := auth.HashPassword("the password of node b")
	stB.CreateFirstUser(ctx, "b-admin@example.com", "B", otherHash)
	// The test nodes compare notes only when poked, not on a timer.
	runCtx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	go nodeA.Run(runCtx)
	go nodeB.Run(runCtx)
	a, b := browser(t, srvA.URL), browser(t, srvB.URL)
	if code := a.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil); code != 200 {
		t.Fatal(code)
	}
	if code := b.do("POST", "/api/v1/auth/login", map[string]string{"email": "b-admin@example.com", "password": "the password of node b"}, nil); code != 200 {
		t.Fatal(code)
	}
	type status struct {
		Enabled bool `json:"enabled"`
		Nodes   []struct {
			ID, Name string
			Self     bool `json:"self"`
			InSync   bool `json:"in_sync"`
			Reach    bool `json:"reachable"`
			Issues   bool `json:"issues_certificates"`
		} `json:"nodes"`
	}
	var st status
	if code := a.do("GET", "/api/v1/cluster", nil, &st); code != 200 || st.Enabled {
		t.Fatalf("before a cluster exists: %d %+v", code, st)
	}
	for name, body := range map[string]map[string]any{"no name": {"url": srvA.URL}, "bad address": {"name": "alpha", "url": "ftp://x"}} {
		if code := a.do("POST", "/api/v1/cluster", body, nil); code != 400 {
			t.Errorf("create with %s: %d", name, code)
		}
	}
	if code := a.do("POST", "/api/v1/cluster", map[string]any{"name": "alpha", "url": srvA.URL}, &st); code != 201 || !st.Enabled || len(st.Nodes) != 1 {
		t.Fatalf("create: %d %+v", code, st)
	}
	var tok struct{ Token string }
	if code := a.do("GET", "/api/v1/cluster/token", nil, &tok); code != 200 || tok.Token == "" {
		t.Fatalf("token: %d", code)
	}
	// A host made on A before B joins.
	up := []map[string]any{{"host": "10.0.0.5", "port": 80}}
	if code := a.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"one.example.com"}, "upstreams": up}, nil); code != 201 {
		t.Fatal(code)
	}
	join := map[string]any{"token": tok.Token, "name": "beta", "url": srvB.URL}
	if code := b.do("POST", "/api/v1/cluster/join", join, nil); code != 400 {
		t.Errorf("join without confirming that the configuration is replaced: %d", code)
	}
	join["replace_configuration"] = true
	if code := b.do("POST", "/api/v1/cluster/join", join, nil); code != 200 {
		t.Fatalf("join: %d", code)
	}
	// B now has the cluster's users: its old login is gone, the cluster's works.
	if code := b.do("GET", "/api/v1/auth/me", nil, nil); code != 401 {
		t.Errorf("the session of an account that no longer exists: %d", code)
	}
	b = browser(t, srvB.URL)
	if code := b.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "correct horse battery"}, nil); code != 200 {
		t.Fatalf("the cluster's administrator on the joined node: %d", code)
	}
	var hosts []store.ProxyHost
	if b.do("GET", "/api/v1/proxy-hosts", nil, &hosts); len(hosts) != 1 || hosts[0].Domains[0] != "one.example.com" {
		t.Fatalf("hosts on B after joining: %+v", hosts)
	}
	// A change through B's API reaches A, pushed right away.
	if code := b.do("POST", "/api/v1/proxy-hosts", map[string]any{"domains": []string{"two.example.com"}, "upstreams": up}, nil); code != 201 {
		t.Fatal(code)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if hosts, _ := stA.ListProxyHosts(ctx); len(hosts) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a change made on B did not reach A")
		}
	}
	if code := a.do("POST", "/api/v1/cluster/sync", nil, &st); code != 200 || len(st.Nodes) != 2 {
		t.Fatalf("sync: %d %+v", code, st)
	}
	for _, n := range st.Nodes {
		if !n.Reach || !n.InSync || (n.Name == "alpha") != n.Issues {
			t.Errorf("node %+v", n)
		}
	}
	// A user who may only look at analytics sees the node names, nothing more, and no token.
	var viewer store.User
	a.do("POST", "/api/v1/users", map[string]any{"email": "viewer@example.com", "password": "correct horse battery", "roles": []string{"analytics"}}, &viewer)
	v := browser(t, srvA.URL)
	v.do("POST", "/api/v1/auth/login", map[string]string{"email": "viewer@example.com", "password": "correct horse battery"}, nil)
	var raw map[string]any
	if code := v.do("GET", "/api/v1/cluster", nil, &raw); code != 200 {
		t.Fatal(code)
	}
	if blob, _ := json.Marshal(raw); len(raw["nodes"].([]any)) != 2 || containsAny(string(blob), srvA.URL, srvB.URL) {
		t.Errorf("an analytics-only user sees node addresses: %s", blob)
	}
	for _, path := range []string{"/api/v1/cluster/token"} {
		if code := v.do("GET", path, nil, nil); code != 403 {
			t.Errorf("%s as a non-administrator: %d", path, code)
		}
	}
	if code := v.do("POST", "/api/v1/cluster/leave", nil, nil); code != 403 {
		t.Errorf("leave as a non-administrator: %d", code)
	}
	// The node-to-node endpoint takes nothing that is not sealed.
	resp, err := http.Post(srvA.URL+cluster.RPCPath, "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("unsealed message: %d", resp.StatusCode)
	}
	// Remove B from A: A is alone again, B stands on its own with its configuration.
	var bID string
	for _, n := range st.Nodes {
		if n.Name == "beta" {
			bID = n.ID
		}
	}
	if code := a.do("DELETE", "/api/v1/cluster/nodes/"+bID, nil, &st); code != 200 || len(st.Nodes) != 1 {
		t.Fatalf("remove: %d %+v", code, st)
	}
	for deadline := time.Now().Add(5 * time.Second); nodeB.Enabled(); time.Sleep(50 * time.Millisecond) {
		nodeA.Poke()
		if time.Now().After(deadline) {
			t.Fatal("the removed node still thinks it is in the cluster")
		}
	}
	if hosts, _ := stB.ListProxyHosts(ctx); len(hosts) != 2 {
		t.Errorf("the removed node lost its hosts: %d", len(hosts))
	}
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if len(x) > 0 && len(s) >= len(x) {
			for i := 0; i+len(x) <= len(s); i++ {
				if s[i:i+len(x)] == x {
					return true
				}
			}
		}
	}
	return false
}

// Combining answers of several nodes: counts add up, percentiles are
// averaged by traffic, ratios are recomputed, lists are merged.
func TestCombineAnalytics(t *testing.T) {
	a := `{"data":{
	  "summary":{"requests":300,"bytes":3000,"errors4xx":3,"errors5xx":30,"errorRate":0.1,"uniqueClients":10,"p50Us":100,"p95Us":1000,"p99Us":null},
	  "requests":{"stepSeconds":60,"points":[{"t":60,"v":100},{"t":120,"v":200}]},
	  "status":{"stepSeconds":60,"byStatus":[{"status":200,"count":270},{"status":500,"count":30}],"overTime":[{"t":60,"c1xx":0,"c2xx":90,"c3xx":0,"c4xx":0,"c5xx":10}]},
	  "latency":{"stepSeconds":60,"total":{"p50Us":100,"p95Us":1000},"overTime":[{"t":60,"p50Us":100,"p95Us":1000}]},
	  "top":[{"key":"/a","requests":200,"bytes":2000,"p95Us":1000},{"key":"/b","requests":100,"bytes":1000,"p95Us":500}],
	  "ingest":{"rowsAppended":300,"lastFlushMs":4,"rowsPerSecond":3},
	  "hosts":[{"id":1,"domains":["x"],"enabled":true}]}}`
	b := `{"data":{
	  "summary":{"requests":100,"bytes":500,"errors4xx":1,"errors5xx":0,"errorRate":0,"uniqueClients":5,"p50Us":300,"p95Us":2000,"p99Us":null},
	  "requests":{"stepSeconds":60,"points":[{"t":120,"v":40},{"t":180,"v":60}]},
	  "status":{"stepSeconds":60,"byStatus":[{"status":200,"count":99},{"status":404,"count":1}],"overTime":[{"t":60,"c1xx":0,"c2xx":50,"c3xx":0,"c4xx":1,"c5xx":0}]},
	  "latency":{"stepSeconds":60,"total":{"p50Us":300,"p95Us":2000},"overTime":[{"t":60,"p50Us":300,"p95Us":2000}]},
	  "top":[{"key":"/b","requests":60,"bytes":300,"p95Us":900},{"key":"/c","requests":40,"bytes":200,"p95Us":100}],
	  "ingest":{"rowsAppended":100,"lastFlushMs":9,"rowsPerSecond":1},
	  "hosts":[{"id":1,"domains":["x"],"enabled":true}]}}`
	out := combine(true, []*nodeAnswer{
		{id: "a", name: "alpha", status: 200, body: []byte(a)},
		{id: "b", name: "beta", status: 200, body: []byte(b)},
		{id: "c", name: "gamma", err: "connection refused"},
	})
	blob, _ := json.Marshal(out)
	var got struct {
		Data struct {
			Summary  map[string]any
			Requests struct{ Points []struct{ T, V float64 } }
			Status   struct {
				ByStatus []struct{ Status, Count float64 }
				OverTime []map[string]float64
			}
			Latency struct {
				Total    map[string]float64
				OverTime []map[string]float64
			}
			Top []struct {
				Key                    string
				Requests, Bytes, P95Us float64
			}
			Ingest map[string]float64
			Hosts  []any
		}
		Extensions struct{ Nodes []nodeReport }
	}
	if err := json.Unmarshal(blob, &got); err != nil {
		t.Fatal(err)
	}
	d := got.Data
	sm := d.Summary
	if sm["requests"] != 400.0 || sm["bytes"] != 3500.0 || sm["errors5xx"] != 30.0 || sm["uniqueClients"] != 15.0 {
		t.Errorf("summary counts: %v", sm)
	}
	if sm["errorRate"] != 30.0/400.0 {
		t.Errorf("error rate must be recomputed from the sums: %v", sm["errorRate"])
	}
	if sm["p50Us"] != (100.0*300+300.0*100)/400 || sm["p95Us"] != (1000.0*300+2000.0*100)/400 || sm["p99Us"] != nil {
		t.Errorf("percentiles weighted by requests: %v", sm)
	}
	if len(d.Requests.Points) != 3 || d.Requests.Points[0].V != 100 || d.Requests.Points[1].V != 240 || d.Requests.Points[2].V != 60 {
		t.Errorf("series: %+v", d.Requests.Points)
	}
	if len(d.Status.ByStatus) != 3 || d.Status.ByStatus[0].Count != 369 || d.Status.ByStatus[1].Status != 404 || d.Status.OverTime[0]["c2xx"] != 140 || d.Status.OverTime[0]["t"] != 60 {
		t.Errorf("status: %+v", d.Status)
	}
	if d.Latency.Total["p95Us"] != 1250 || d.Latency.OverTime[0]["p50Us"] != 150 || d.Latency.OverTime[0]["t"] != 60 {
		t.Errorf("latency: %+v", d.Latency)
	}
	if len(d.Top) != 2 || d.Top[0].Key != "/a" || d.Top[1].Key != "/b" || d.Top[1].Requests != 160 || d.Top[1].Bytes != 1300 || d.Top[1].P95Us != (500.0*100+900.0*60)/160 {
		t.Errorf("top (cut to the size each node sent): %+v", d.Top)
	}
	if d.Ingest["rowsAppended"] != 400 || d.Ingest["lastFlushMs"] != 9 || d.Ingest["rowsPerSecond"] != 4 {
		t.Errorf("ingest: %v", d.Ingest)
	}
	if len(d.Hosts) != 1 {
		t.Errorf("hosts are the same on every node and must not be doubled: %v", d.Hosts)
	}
	rep := got.Extensions.Nodes
	if len(rep) != 3 || !rep[0].OK || !rep[1].OK || rep[2].OK || rep[2].Error == "" {
		t.Errorf("node report: %+v", rep)
	}

	// The request log: merged by time, marked with its node, one cursor.
	pa := `{"rows":[{"ts":"2026-01-01T10:00:03Z","request_id":"a3","path":"/3"},{"ts":"2026-01-01T10:00:01Z","request_id":"a1","path":"/1"}],"next":"x"}`
	pb := `{"rows":[{"ts":"2026-01-01T10:00:02.5Z","request_id":"b2","path":"/2"},{"ts":"2026-01-01T10:00:00Z","request_id":"b0","path":"/0"}]}`
	page, _ := json.Marshal(combine(false, []*nodeAnswer{{id: "a", name: "alpha", status: 200, body: []byte(pa)}, {id: "b", name: "beta", status: 200, body: []byte(pb)}}))
	var pg struct {
		Rows []struct{ Path, Node string }
		Next string
	}
	json.Unmarshal(page, &pg)
	if len(pg.Rows) != 2 || pg.Rows[0].Path != "/3" || pg.Rows[0].Node != "alpha" || pg.Rows[1].Path != "/2" || pg.Rows[1].Node != "beta" {
		t.Errorf("merged request log: %s", page)
	}
	want := time.Date(2026, 1, 1, 10, 0, 2, 500_000_000, time.UTC).UnixMicro()
	if pg.Next != jsonNumber(want)+"_b2" {
		t.Errorf("cursor: %q", pg.Next)
	}
}

func jsonNumber(n int64) string { b, _ := json.Marshal(n); return string(b) }

// Host health from several nodes: each node's recent requests add up, the
// newest request wins, and no host is dropped.
func TestCombineHostHealth(t *testing.T) {
	a := `{"hosts":[{"host_id":1,"sampled":20,"down":20,"errors_5xx":20,"last":1000},{"host_id":2,"sampled":20,"down":0,"errors_5xx":1,"last":900}]}`
	b := `{"hosts":[{"host_id":3,"sampled":5,"down":0,"errors_5xx":0,"last":800},{"host_id":4,"sampled":2,"down":2,"errors_5xx":2,"last":700},{"host_id":1,"sampled":20,"down":0,"errors_5xx":0,"last":1200}]}`
	out := combine(false, []*nodeAnswer{{id: "a", name: "alpha", status: 200, body: []byte(a)}, {id: "b", name: "beta", status: 200, body: []byte(b)}})
	blob, _ := json.Marshal(out)
	var got struct {
		Hosts []struct {
			HostID        int64 `json:"host_id"`
			Sampled, Down int64
			Last          int64
			Errors5x      int64 `json:"errors_5xx"`
		}
		Nodes []nodeReport
	}
	if err := json.Unmarshal(blob, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Hosts) != 4 || len(got.Nodes) != 2 {
		t.Fatalf("combined: %s", blob)
	}
	if h := got.Hosts[0]; h.HostID != 1 || h.Sampled != 40 || h.Down != 20 || h.Errors5x != 20 || h.Last != 1200 {
		t.Errorf("host 1: %+v", h)
	}
	if h := got.Hosts[3]; h.HostID != 4 || h.Sampled != 2 || h.Down != 2 {
		t.Errorf("host 4: %+v", h)
	}
}
