package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

// TestPostmanCollectionRoutes keeps the published API documentation honest:
// every request in the Postman collection (from which the API page's
// reference is generated) must reach a route of its own, not the web
// interface's catch-all.
func TestPostmanCollectionRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../site/ngmym.postman_collection.json")
	if err != nil {
		t.Fatal(err)
	}
	var coll struct {
		Item []struct {
			Name string `json:"name"`
			Item []struct {
				Name    string `json:"name"`
				Request struct {
					Method string `json:"method"`
					URL    struct {
						Raw string `json:"raw"`
					} `json:"url"`
				} `json:"request"`
			} `json:"item"`
		} `json:"item"`
	}
	if err := json.Unmarshal(raw, &coll); err != nil {
		t.Fatal(err)
	}
	s, _, _ := docsServer(t)
	vars := regexp.MustCompile(`\{\{[a-z_]+\}\}`)
	n := 0
	for _, g := range coll.Item {
		for _, it := range g.Item {
			path := strings.TrimPrefix(it.Request.URL.Raw, "{{base_url}}")
			path, _, _ = strings.Cut(path, "?")
			path = vars.ReplaceAllString(path, "1")
			_, pattern := s.mux.Handler(httptest.NewRequest(it.Request.Method, path, nil))
			// "/" is the web interface and "/api/" the JSON 404 for unknown
			// API paths: neither is a route of the request's own.
			if pattern == "" || pattern == "/" || pattern == "/api/" {
				t.Errorf("%s / %s: %s %s matches no route", g.Name, it.Name, it.Request.Method, path)
			}
			n++
		}
	}
	if n < 100 {
		t.Errorf("only %d requests in the collection", n)
	}
}

// TestAPIPageScopes checks the "Needs" column of the published API page
// against the server: a token with exactly the documented scope gets past
// the scope check, and a token with an unrelated scope does not.
func TestAPIPageScopes(t *testing.T) {
	raw, err := os.ReadFile("../../site/api.html")
	if err != nil {
		t.Fatal(err)
	}
	_, srv, setup := docsServer(t)
	admin := adminOf(t, srv, setup)
	tokens := map[string]string{}
	token := func(scope string) string {
		if tokens[scope] == "" {
			var out struct{ Token string }
			if code := admin.do("POST", "/api/v1/tokens", map[string]any{"name": scope, "scopes": scope}, &out); code != 201 {
				t.Fatalf("token for %s: %d", scope, code)
			}
			tokens[scope] = out.Token
		}
		return tokens[scope]
	}
	row := regexp.MustCompile(`<span class="m (\w+)">\w+</span><code>([^<]+)</code></td><td><b>([^<]+)</b>.*?<td class="lv">([^<]+)</td>`)
	vars := regexp.MustCompile(`\{[a-z_]+\}`)
	checked := 0
	for _, m := range row.FindAllStringSubmatch(string(raw), -1) {
		method, path, name, need := strings.ToUpper(m[1]), m[2], m[3], m[4]
		path = strings.ReplaceAll(path, "&amp;", "&")
		path, _, _ = strings.Cut(vars.ReplaceAllString(path, "1"), "?")
		if need == "browser session" {
			// Refused to any token, even one with every scope.
			req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+token(ScopeAdmin))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 403 {
				t.Errorf("%s %s (%s): documented as browser session only, but a token gets %d", method, path, name, resp.StatusCode)
			}
			continue
		}
		if !knownScope(need) {
			continue // none, any account, client credentials, ...
		}
		other := ScopeHostsRead
		if strings.HasPrefix(need, "hosts") {
			other = ScopeCertsRead
		}
		call := func(tok string) (int, bool) {
			req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode, strings.Contains(resp.Header.Get("WWW-Authenticate"), "insufficient_scope")
		}
		if code, insufficient := call(token(need)); code == 403 && insufficient {
			t.Errorf("%s %s (%s): documented as %s, but that scope is not enough", method, path, name, need)
		}
		if code, _ := call(token(other)); code != 403 {
			t.Errorf("%s %s (%s): documented as %s, but %s gets %d", method, path, name, need, other, code)
		}
		checked++
	}
	if checked < 60 {
		t.Errorf("only %d documented scopes checked", checked)
	}
}

// docsServer is a server with everything the documented routes need
// registered: OAuth (a Box) and clustering.
func docsServer(t *testing.T) (*server, *httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := make([]byte, 32)
	box, _ := secrets.New(key)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	node := cluster.New(cluster.Options{Store: st, Box: box, KeyPath: filepath.Join(dir, "master.key"), Software: "test", Log: log, Interval: time.Hour})
	setup, hash, _ := auth.NewToken("setup_")
	st.SetSetting(context.Background(), SetupTokenKey, hex.EncodeToString(hash))
	d := Deps{Log: log, Version: "test", UI: fstest.MapFS{"index.html": {Data: []byte("x")}}, Store: st, Box: box, Cluster: node,
		WriterStats: func() analytics.WriterStats { return analytics.WriterStats{} }, IngestStats: func() ingest.Stats { return ingest.Stats{} },
		Retention: func() time.Duration { return time.Hour }}
	srv := httptest.NewServer(New(d))
	t.Cleanup(srv.Close)
	return build(d), srv, setup
}
