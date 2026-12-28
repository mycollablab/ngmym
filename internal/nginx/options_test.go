package nginx

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mycollablab/ngmym/internal/store"
)

func ip(n int) *int       { return &n }
func bp(b bool) *bool     { return &b }
func sp(s string) *string { return &s }

// optionsBackend answers /slow after 2.5 s, /big with compressible text, and
// counts every request so caching can be observed.
func optionsBackend(t *testing.T) (string, int, *atomic.Int64, *atomic.Int64) {
	var hits, conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch r.URL.Path {
		case "/slow":
			time.Sleep(2500 * time.Millisecond)
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, strings.Repeat("compress me please. ", 500))
			return
		case "/upload":
			b, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "got %d", len(b))
			return
		}
		fmt.Fprintf(w, "hit %d", n)
	}))
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, &hits, &conns
}

func (e *env) request(method, host, path string, body []byte, hdr map[string]string) (int, []byte, http.Header) {
	e.t.Helper()
	req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", e.p.HTTPPort, path), bytes.NewReader(body))
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s%s: %v", method, host, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

// settle waits until nginx's new workers answer: for a moment after a reload
// an old worker can still take a connection.
func (e *env) settle(ok func() bool) {
	e.t.Helper()
	for deadline := time.Now().Add(4 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			e.t.Fatal("nginx did not pick up the new configuration")
		}
	}
}

func (e *env) update(h store.ProxyHost) store.ProxyHost {
	e.t.Helper()
	out, err := e.st.UpdateProxyHost(context.Background(), h)
	if err != nil {
		e.t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		e.t.Fatalf("apply: %+v", res)
	}
	return out
}

func TestRequestAndSecurityOptions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	bh, bport, _, _ := optionsBackend(t)
	up := []store.Upstream{{Host: bh, Port: bport, Weight: 1}}
	a := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"a.example.com"}, ForwardScheme: "http", Upstreams: up})
	b := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"b.example.com"}, ForwardScheme: "http", Upstreams: up})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}

	// Nothing set: nginx's own behaviour (1 MB uploads, version shown).
	twoMB := bytes.Repeat([]byte("x"), 2<<20)
	if code, _, hdr := e.request("POST", "a.example.com", "/upload", twoMB, nil); code != 413 || !strings.Contains(hdr.Get("Server"), "/") {
		t.Errorf("without options: %d, Server %q; want 413 and a version", code, hdr.Get("Server"))
	}

	// Server-wide defaults reach every host.
	if err := e.st.SetNginxDefaults(ctx, store.NginxOptions{MaxBodyMB: ip(8), SecurityHeaders: bp(true), HideVersion: bp(true), Gzip: bp(true)}); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply defaults: %+v", res)
	}
	e.settle(func() bool {
		_, _, hdr := e.request("GET", "a.example.com", "/", nil, nil)
		return hdr.Get("Server") == "nginx"
	})
	for _, host := range []string{"a.example.com", "b.example.com"} {
		code, body, hdr := e.request("POST", host, "/upload", twoMB, nil)
		if code != 200 || string(body) != fmt.Sprintf("got %d", len(twoMB)) {
			t.Errorf("%s: 2 MB upload under an 8 MB default: %d %q", host, code, body)
		}
		if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("X-Frame-Options") != "SAMEORIGIN" || hdr.Get("Referrer-Policy") == "" {
			t.Errorf("%s: security headers missing: %v", host, hdr)
		}
		if hdr.Get("Server") != "nginx" {
			t.Errorf("%s: Server header %q still shows the version", host, hdr.Get("Server"))
		}
	}
	// A name no host claims lands on ngmym's catch-all server: no version there either.
	// (Polled: for a moment after a reload an old worker can still answer.)
	e.settle(func() bool {
		_, _, hdr := e.request("GET", "unknown.example.com", "/", nil, nil)
		return hdr.Get("Server") == "nginx"
	})
	// Compression, only for clients that ask.
	code, body, hdr := e.request("GET", "a.example.com", "/big", nil, map[string]string{"Accept-Encoding": "gzip"})
	if code != 200 || hdr.Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip: %d, Content-Encoding %q", code, hdr.Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if len(plain) != 10000 || len(body) > 1000 {
		t.Errorf("gzip: %d bytes on the wire for %d bytes of text", len(body), len(plain))
	}
	if _, _, hdr := e.request("GET", "a.example.com", "/big", nil, nil); hdr.Get("Content-Encoding") != "" {
		t.Errorf("compressed for a client that did not ask: %q", hdr.Get("Content-Encoding"))
	}

	// A host overrides the defaults; the other host keeps them.
	b.Options = store.NginxOptions{MaxBodyMB: ip(1), SecurityHeaders: bp(false), Gzip: bp(false), ReadTimeoutS: ip(1)}
	b = e.update(b)
	e.settle(func() bool {
		_, _, hdr := e.request("GET", "b.example.com", "/", nil, nil)
		return hdr.Get("X-Frame-Options") == ""
	})
	if code, _, _ := e.request("POST", "b.example.com", "/upload", twoMB, nil); code != 413 {
		t.Errorf("host override of 1 MB: %d, want 413", code)
	}
	if code, _, hdr := e.request("POST", "a.example.com", "/upload", twoMB, nil); code != 200 || hdr.Get("X-Frame-Options") == "" {
		t.Errorf("the other host lost the defaults: %d %v", code, hdr)
	}
	// Tried a few times, like the timeout below: for a moment after a reload
	// an old worker, still with gzip on, can take one more connection.
	compressed := true
	for i := 0; i < 10 && compressed; i++ {
		_, _, hdr := e.request("GET", "b.example.com", "/big", nil, map[string]string{"Accept-Encoding": "gzip"})
		compressed = hdr.Get("Content-Encoding") != ""
		if compressed {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if compressed {
		t.Errorf("gzip turned off on the host but still compressed")
	}
	// Response timeout: 1 s on b, nginx's 60 s on a. (Tried a few times: for
	// a moment after a reload an old worker, without the timeout, can still
	// take one more connection even after a new worker has answered.)
	var slowCode int
	var took time.Duration
	for attempt := 0; attempt < 4; attempt++ {
		start := time.Now()
		slowCode, _, _ = e.request("GET", "b.example.com", "/slow", nil, nil)
		if took = time.Since(start); slowCode == 504 && took <= 2400*time.Millisecond {
			break
		}
	}
	if slowCode != 504 || took > 2400*time.Millisecond {
		t.Errorf("read timeout of 1 s: %d after %v, want 504 after about 1 s", slowCode, took)
	}
	if code, _, _ := e.request("GET", "a.example.com", "/slow", nil, nil); code != 200 {
		t.Errorf("slow backend without a timeout override: %d", code)
	}

	// Custom configuration that sets the same directive as an option wins,
	// instead of nginx refusing the directive given twice.
	raw := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"raw.example.com"}, ForwardScheme: "http", Upstreams: up,
		AdvancedConfig: "client_max_body_size 1m;\ngzip off;"})
	if res := e.apply(); !res.OK() {
		t.Fatalf("an option and custom configuration set the same directive: %+v", res)
	}
	e.settle(func() bool { code, _, _ := e.request("GET", "raw.example.com", "/", nil, nil); return code == 200 })
	if code, _, hdr := e.request("POST", "raw.example.com", "/upload", twoMB, nil); code != 413 || hdr.Get("X-Frame-Options") == "" {
		t.Errorf("custom configuration should win for its directive only: %d %v", code, hdr)
	}
	_ = raw

	// Rate limit: 2 requests per second with a burst of 3, per host.
	a.Options = store.NginxOptions{RateLimitRPS: ip(2), RateLimitBurst: ip(3)}
	a = e.update(a)
	limited := func(host string) (ok, refused int) {
		for i := 0; i < 15; i++ {
			switch code, _, _ := e.request("GET", host, "/", nil, nil); code {
			case 200:
				ok++
			case 429:
				refused++
			default:
				t.Errorf("%s: unexpected status %d", host, code)
			}
		}
		return
	}
	e.settle(func() bool {
		time.Sleep(2 * time.Second) // let the bucket drain between attempts
		_, refused := limited("a.example.com")
		return refused > 0
	})
	time.Sleep(2500 * time.Millisecond)
	if ok, refused := limited("a.example.com"); ok < 4 || ok > 7 || refused < 8 {
		t.Errorf("rate limit: %d passed, %d refused; want about 4 passed", ok, refused)
	}
	if ok, refused := limited("b.example.com"); ok != 15 || refused != 0 {
		t.Errorf("the host without a limit: %d passed, %d refused", ok, refused)
	}
}

func TestCacheAndBalancingOptions(t *testing.T) {
	e := newEnv(t)
	bh, bport, hits, conns := optionsBackend(t)
	up := []store.Upstream{{Host: bh, Port: bport, Weight: 1}}
	h := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"c.example.com"}, ForwardScheme: "http", Upstreams: up, Caching: true,
		Options: store.NginxOptions{CacheMinutes: ip(30), UpstreamKeepalive: ip(4), LBMethod: sp("least_conn")}})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	raw, err := os.ReadFile(filepath.Join(e.p.ConfDir, "live", "hosts", fmt.Sprintf("proxy_%d.conf", h.ID)))
	if err != nil {
		t.Fatal(err)
	}
	conf := string(raw)
	for _, want := range []string{"least_conn;", "keepalive 4;", "proxy_cache_valid 200 301 302 30m;"} {
		if !strings.Contains(conf, want) {
			t.Errorf("configuration lacks %q:\n%s", want, conf)
		}
	}
	get := func(hdr map[string]string) (string, string) {
		code, body, h := e.request("GET", "c.example.com", "/page", nil, hdr)
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		return string(body), h.Get("X-Cache-Status")
	}
	first, st1 := get(nil)
	second, st2 := get(nil)
	if st1 != "MISS" || st2 != "HIT" || first != second {
		t.Fatalf("cache: %q (%s) then %q (%s); want MISS then HIT with the same body", first, st1, second, st2)
	}
	// A signed-in client is neither served from the cache nor stored.
	withCookie, st3 := get(map[string]string{"Cookie": "session=1"})
	if st3 != "BYPASS" || withCookie == first {
		t.Errorf("request with a cookie: %q (%s), want BYPASS and a fresh answer", withCookie, st3)
	}
	if again, st := get(nil); again != first || st != "HIT" {
		t.Errorf("the cookie request replaced the cached entry: %q (%s)", again, st)
	}

	// Purge: a new epoch makes the old entry unreachable.
	h.Options.CacheEpoch++
	e.update(h)
	var purged, st string
	e.settle(func() bool {
		purged, st = get(nil)
		return st == "MISS"
	})
	if purged == first {
		t.Errorf("after the purge the old body %q was served again", purged)
	}
	if _, st := get(nil); st != "HIT" {
		t.Errorf("after the purge the fresh answer is not cached: %s", st)
	}

	// Backend keepalive: many requests, few connections.
	before := conns.Load()
	for i := 0; i < 20; i++ {
		get(map[string]string{"Cookie": "x=1"})
	}
	if opened := conns.Load() - before; opened > 4 {
		t.Errorf("20 requests opened %d backend connections; keepalive should reuse them", opened)
	}
	_ = hits
}

func TestTLSProfile(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h1, p1 := backend(t, "one")
	certID := int64(7)
	now := time.Now().Unix()
	if err := e.st.ExecForTest(ctx, `INSERT INTO certificates (id, name, source, status, created_at, updated_at) VALUES (?, 'test', 'custom', 'valid', ?, ?)`, certID, now, now); err != nil {
		t.Fatal(err)
	}
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"secure.example.com"}, ForwardScheme: "http", CertificateID: &certID,
		Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}})
	writeSelfSigned(t, filepath.Join(e.p.ConfDir, "certs", "7"), "secure.example.com")
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	dial := func(max uint16) (uint16, error) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", e.p.HTTPSPort),
			&tls.Config{InsecureSkipVerify: true, ServerName: "secure.example.com", MinVersion: tls.VersionTLS12, MaxVersion: max})
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		return conn.ConnectionState().Version, nil
	}
	e.settle(func() bool { _, err := dial(tls.VersionTLS13); return err == nil })
	if v, err := dial(tls.VersionTLS12); err != nil || v != tls.VersionTLS12 {
		t.Fatalf("intermediate profile refuses TLS 1.2: %v", err)
	}
	if err := e.st.SetNginxDefaults(ctx, store.NginxOptions{TLSProfile: sp("modern")}); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply modern: %+v", res)
	}
	e.settle(func() bool { _, err := dial(tls.VersionTLS12); return err != nil })
	if v, err := dial(tls.VersionTLS13); err != nil || v != tls.VersionTLS13 {
		t.Errorf("modern profile: TLS 1.3 failed: %v", err)
	}
}

// An apply killed between "candidate is live on disk" and "nginx confirmed
// it" must not leave nginx to restart on the unconfirmed generation.
func TestInterruptedApplyIsRecovered(t *testing.T) {
	e := newEnv(t)
	h1, p1 := backend(t, "one")
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"a.example.com"}, ForwardScheme: "http", Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	good := e.liveID()
	if _, err := os.Stat(pendingFile(e.p.ConfDir)); !os.IsNotExist(err) {
		t.Fatalf("the marker of an apply in progress was left behind: %v", err)
	}
	// What a kill in the middle of the next apply leaves: a later generation
	// live, and the marker naming the confirmed one.
	files, hash, err := e.a.render(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeGeneration(e.p, good+1, files, hash+"x", time.Now()); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(pendingFile(e.p.ConfDir), []byte(fmt.Sprint(good)), 0o600)
	if err := swapLive(e.p.ConfDir, good+1); err != nil {
		t.Fatal(err)
	}
	if err := e.a.EnsureLive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.liveID(); got != good {
		t.Errorf("live generation after recovery: %d, want the confirmed %d", got, good)
	}
	if _, err := os.Stat(pendingFile(e.p.ConfDir)); !os.IsNotExist(err) {
		t.Errorf("marker not removed after recovery: %v", err)
	}
}

// After a rollback nothing but an explicit apply brings the newer
// configuration back: not a restart's reconcile, not a renewal, not a save.
func TestRollbackHolds(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h1, p1 := backend(t, "one")
	up := []store.Upstream{{Host: h1, Port: p1, Weight: 1}}
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"a.example.com"}, ForwardScheme: "http", Upstreams: up})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	first := e.liveID()
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"b.example.com"}, ForwardScheme: "http", Upstreams: up})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	if res, err := e.a.Rollback(ctx, first, 1); err != nil || !res.OK() {
		t.Fatalf("rollback: %+v %v", res, err)
	}
	if Held(e.p.ConfDir) != first {
		t.Fatalf("held generation: %d, want %d", Held(e.p.ConfDir), first)
	}
	// An automatic apply (startup, renewal) and a save by a user: both held.
	for _, user := range []int64{0, 7} {
		res, err := e.a.Apply(ctx, user)
		if err != nil || res.Status != StatusHeld || res.Generation != first || e.liveID() != first {
			t.Errorf("apply by %d while held: %+v %v, live %d", user, res, err, e.liveID())
		}
	}
	if res, err := e.a.Reload(ctx); err != nil || !res.OK() || e.liveID() != first {
		t.Errorf("reload while held: %+v %v", res, err)
	}
	// The explicit apply ends it and goes live with the database.
	res, err := e.a.ApplyNow(ctx, 7)
	if err != nil || !res.OK() || e.liveID() == first || Held(e.p.ConfDir) != 0 {
		t.Errorf("explicit apply: %+v %v, live %d, held %d", res, err, e.liveID(), Held(e.p.ConfDir))
	}
	e.settle(func() bool { code, _, _ := e.request("GET", "b.example.com", "/", nil, nil); return code == 200 })
}

// One host nginx refuses is
// left out; every other host and every later change still goes live. The
// host comes back by itself once nginx accepts it.
func TestBrokenHostIsIsolated(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h1, p1 := backend(t, "one")
	up := []store.Upstream{{Host: h1, Port: p1, Weight: 1}}
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"good.example.com"}, ForwardScheme: "http", Upstreams: up})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	// (A backend name that does not resolve is the everyday case; resolvers
	// differ between machines, so the test uses a directive nginx refuses.)
	bad := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"bad.example.com"}, ForwardScheme: "http", Upstreams: up,
		AdvancedConfig: "no_such_directive on;"})
	res := e.apply()
	if !res.OK() || len(res.Skipped) != 1 || res.Skipped[0].Kind != "proxy" || res.Skipped[0].ID != bad.ID || !strings.Contains(res.Skipped[0].Error, "no_such_directive") {
		t.Fatalf("apply with one broken host: %+v", res)
	}
	if got := SkippedHosts(e.p.ConfDir); len(got) != 1 || got[0].ID != bad.ID {
		t.Errorf("remembered skipped hosts: %+v", got)
	}
	// Later changes by anyone still go live.
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"later.example.com"}, ForwardScheme: "http", Upstreams: up})
	if res := e.apply(); !res.OK() || len(res.Skipped) != 1 {
		t.Fatalf("a later change while one host is broken: %+v", res)
	}
	e.settle(func() bool { code, _, _ := e.request("GET", "later.example.com", "/", nil, nil); return code == 200 })
	if code, _, _ := e.request("GET", "good.example.com", "/", nil, nil); code != 200 {
		t.Errorf("the good host: %d", code)
	}
	if pending, err := e.a.Pending(ctx); err != nil || pending {
		t.Errorf("with the broken host set aside nothing is pending: %v %v", pending, err)
	}
	// Repaired: it is part of the configuration again and nothing is skipped.
	bad.AdvancedConfig = ""
	if _, err := e.st.UpdateProxyHost(ctx, bad); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() || len(res.Skipped) != 0 || len(SkippedHosts(e.p.ConfDir)) != 0 {
		t.Fatalf("after the repair: %+v, remembered %+v", res, SkippedHosts(e.p.ConfDir))
	}
	e.settle(func() bool { code, _, _ := e.request("GET", "bad.example.com", "/", nil, nil); return code == 200 })
}

// With analytics off nobody listens on ngmym's log socket, so nginx must not
// be told to log there; a host's own log file still works.
func TestNoAnalyticsRendersNoSyslog(t *testing.T) {
	hosts := []store.ProxyHost{
		{ID: 1, Enabled: true, Domains: []string{"a.example.com"}, ForwardScheme: "http", Analytics: true, Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}}},
		{ID: 2, Enabled: true, Domains: []string{"b.example.com"}, ForwardScheme: "http", Analytics: true, FileLog: true, Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}}},
	}
	cfg := store.Config{ProxyHosts: hosts, Redirections: []store.RedirectionHost{{ID: 1, Enabled: true, Domains: []string{"old.example.com"}, ForwardDomain: "a.example.com", ForwardScheme: "auto", HTTPCode: 301}},
		DeadHosts: []store.DeadHost{{ID: 1, Enabled: true, Domains: []string{"gone.example.com"}}}}
	p := Params{ConfDir: "/etc/nginx/ngmym", RunDir: "/run/ngmym", LogDir: "/var/log/nginx", ProbeAddr: "127.0.0.1:8182", HTTPPort: 80, HTTPSPort: 443}
	on, err := Render(p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.NoAnalytics = true
	off, err := Render(p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Even with no host at all, switching analytics must count as a change:
	// the test location on the status port starts or stops logging.
	empty := Params{ConfDir: "/etc/nginx/ngmym", RunDir: "/run/ngmym", LogDir: "/var/log/nginx", ProbeAddr: "127.0.0.1:8182", HTTPPort: 80, HTTPSPort: 443}
	a, _ := Render(empty, store.Config{})
	empty.NoAnalytics = true
	b, _ := Render(empty, store.Config{})
	if Hash(a) == Hash(b) {
		t.Error("switching analytics with no hosts does not change the configuration's fingerprint, so it would never be applied")
	}
	for name, body := range off {
		if strings.Contains(string(body), "access.sock") {
			t.Errorf("%s still logs to ngmym's socket with analytics off", name)
		}
	}
	if !strings.Contains(string(on["hosts/proxy_1.conf"]), "access.sock") {
		t.Fatal("with analytics on the host must log to the socket")
	}
	one, two := string(off["hosts/proxy_1.conf"]), string(off["hosts/proxy_2.conf"])
	if !strings.Contains(one, "access_log off;") {
		t.Errorf("a host with nothing to log to should have access_log off:\n%s", one)
	}
	if !strings.Contains(two, "access_log /var/log/nginx/ngmym_proxy_2.log;") || strings.Contains(two, "access_log off;") {
		t.Errorf("a host's own log file must keep working (\"off\" would cancel it):\n%s", two)
	}
}
