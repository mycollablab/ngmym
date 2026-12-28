package nginx

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/valyala/fastjson"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/selfsigned"
	"github.com/mycollablab/ngmym/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// freePort returns a port nobody listens on, for nginx to bind later. It is
// taken below the kernel's ephemeral range (32768 and up on Linux), so no
// outgoing connection gets it in between, and never handed out twice in one
// test run, so two tests (or two ports of one test) never get the same.
var handedOut = struct {
	sync.Mutex
	ports map[int]bool
}{ports: map[int]bool{}}

func freePort(t *testing.T) int {
	t.Helper()
	handedOut.Lock()
	defer handedOut.Unlock()
	for range 500 {
		port := 20000 + mrand.IntN(12000)
		if handedOut.ports[port] {
			continue
		}
		l, err := net.Listen("tcp", ":"+strconv.Itoa(port)) // nginx listens on all addresses
		if err != nil {
			continue
		}
		l.Close()
		handedOut.ports[port] = true
		return port
	}
	t.Fatal("no free port below the ephemeral range")
	return 0
}

// env is a private nginx instance running as the current user on high
// ports, with the ngmym include in its http block: the real thing, without
// root.
type env struct {
	t       *testing.T
	dir     string
	p       Params
	st      *store.Store
	a       *Applier
	runner  Runner
	cancel  context.CancelFunc
	dgram   *net.UnixConn // stands in for ngmym's access log socket
	streams bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if bin = "/usr/sbin/nginx"; !fileExists(bin) {
			t.Skip("nginx is not installed")
		}
	}
	// Unix socket paths are limited to ~108 bytes, so keep the root short.
	dir, err := os.MkdirTemp("", "ngmymt")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dir: dir}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e.p = Params{
		ConfDir: filepath.Join(dir, "ngmym"), RunDir: filepath.Join(dir, "run"), LogDir: dir, CacheDir: filepath.Join(dir, "cache"),
		ProbeAddr: "127.0.0.1:" + strconv.Itoa(freePort(t)), HTTPPort: freePort(t), HTTPSPort: freePort(t),
	}
	// Stands in for ngmym's own listener, the target of the admin interface.
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ngmym-ui host=%s proto=%s ip=%s", r.Host, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Real-IP"))
	}))
	t.Cleanup(admin.Close)
	e.p.AdminUpstream, e.p.AdminDefaultServer, e.p.AdminIPs = admin.Listener.Addr().String(), true, []string{"127.0.0.1"}
	os.MkdirAll(e.p.RunDir, 0o755)
	if err := PrepareDirs(e.p.ConfDir); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "nginx.conf")
	body := fmt.Sprintf(`pid %[1]s/nginx.pid;
error_log %[1]s/error.log info;
events {}
http {
    access_log off;
    client_body_temp_path %[1]s/tmp_body;
    proxy_temp_path %[1]s/tmp_proxy;
    fastcgi_temp_path %[1]s/tmp_fcgi;
    uwsgi_temp_path %[1]s/tmp_uwsgi;
    scgi_temp_path %[1]s/tmp_scgi;
    include %[2]s/live/http.conf;
}
`, dir, e.p.ConfDir)
	// TCP/UDP forwarding needs the stream module, which distributions ship
	// as a loadable module; tests that need it check e.streams.
	if mod := "/usr/lib/nginx/modules/ngx_stream_module.so"; fileExists(mod) {
		body = "load_module " + mod + ";\n" + body + "stream {\n    include " + e.p.ConfDir + "/live/stream.conf;\n}\n"
		e.streams = true
	}
	if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	base := []string{bin, "-c", conf, "-p", dir, "-e", filepath.Join(dir, "error.log")}
	e.runner = Runner{TestCmd: append(base[:len(base):len(base)], "-t"), ReloadCmd: append(base[:len(base):len(base)], "-s", "reload")}

	e.st, err = store.Open(context.Background(), filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.st.Close() })
	e.a = NewApplier(e.st, ApplierOptions{Params: e.p, Runner: e.runner, BackupDir: filepath.Join(dir, "backups"),
		ErrorLog: filepath.Join(dir, "error.log"), Debounce: 20 * time.Millisecond, ProbeTimeout: 3 * time.Second, Keep: 3}, quiet)
	if err := e.a.EnsureLive(context.Background()); err != nil {
		t.Fatal(err)
	}

	e.dgram, err = net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(e.p.RunDir, "access.sock"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.dgram.Close() })

	if out, err := exec.Command(base[0], base[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("start nginx: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		exec.Command(base[0], append(base[1:len(base):len(base)], "-s", "quit")...).Run()
	})
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	t.Cleanup(cancel)
	go e.a.Run(ctx)
	return e
}

func (e *env) apply() Result {
	e.t.Helper()
	res, err := e.a.Apply(context.Background(), 0)
	if err != nil {
		e.t.Fatalf("apply: %v", err)
	}
	return res
}

func (e *env) addHost(h store.ProxyHost) store.ProxyHost {
	e.t.Helper()
	out, err := e.st.CreateProxyHost(context.Background(), h)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// get requests path from nginx with the given Host header.
func (e *env) get(host, path string) (int, string, http.Header) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", e.p.HTTPPort, path), nil)
	req.Host = host
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("GET %s%s: %v", host, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func (e *env) liveID() int64 {
	m, err := LiveMeta(e.p.ConfDir)
	if err != nil {
		e.t.Fatal(err)
	}
	return m.ID
}

func backend(t *testing.T, name string) (host string, port int) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", name)
		fmt.Fprintf(w, "%s %s host=%s xfp=%s custom=%s", name, r.URL.Path, r.Host, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Custom"))
	}))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func TestApplyProxiesAndLogs(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// Startup reconcile: disk already matches, but nginx must be confirmed.
	if res := e.apply(); !res.OK() || res.Generation != 1 {
		t.Fatalf("first apply: %+v", res)
	}
	if res := e.apply(); res.Status != StatusUnchanged {
		t.Fatalf("second apply should be a no-op: %+v", res)
	}

	h1, p1 := backend(t, "one")
	h2, p2 := backend(t, "two")
	host := e.addHost(store.ProxyHost{
		Enabled: true, Domains: []string{"app.example.com", "www.example.com"}, ForwardScheme: "http", Analytics: true,
		Websockets: true, BlockExploits: true,
		Upstreams:      []store.Upstream{{Host: h1, Port: p1, Weight: 1}},
		Headers:        []store.Header{{Direction: "request", Name: "X-Custom", Value: `va"l $host`}, {Direction: "response", Name: "X-Out", Value: "yes"}},
		AdvancedConfig: "location = /adv { return 418; }",
		Locations:      []store.Location{{Match: "/two", ForwardScheme: "http", ForwardHost: h2, ForwardPort: p2}},
	})
	res := e.apply()
	if !res.OK() || res.Generation != 2 {
		t.Fatalf("apply with a host: %+v", res)
	}

	code, body, hdr := e.get("app.example.com", "/hello?x=1")
	if code != 200 || !strings.HasPrefix(body, "one /hello host=app.example.com xfp=http") {
		t.Errorf("proxy: %d %q", code, body)
	}
	// The header value was quoted safely and its variable expanded.
	if !strings.HasSuffix(body, `custom=va"l app.example.com`) || hdr.Get("X-Out") != "yes" {
		t.Errorf("custom headers: body %q, X-Out %q", body, hdr.Get("X-Out"))
	}
	if code, body, _ := e.get("www.example.com", "/two/x"); code != 200 || !strings.HasPrefix(body, "two /two/x") {
		t.Errorf("custom location: %d %q", code, body)
	}
	if code, _, _ := e.get("app.example.com", "/adv"); code != 418 {
		t.Errorf("advanced config: %d", code)
	}
	if code, _, _ := e.get("app.example.com", "/?q=<script>alert(1)</script>"); code != 403 {
		t.Errorf("block exploits: %d", code)
	}

	// The access log line nginx wrote must be what the ingest parser expects.
	e.dgram.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	var line string
	for !strings.Contains(line, `"u":"/hello?x=1"`) {
		n, err := e.dgram.Read(buf)
		if err != nil {
			t.Fatalf("no access log datagram for /hello: %v (last: %s)", err, line)
		}
		line = string(buf[:n])
	}
	for _, want := range []string{"<190>", " ngmym: {", fmt.Sprintf(`"h":"%d"`, host.ID), `"host":"app.example.com"`, `"s":200`, `"m":"GET"`,
		`"ut":"0.`, `"us":"200"`, fmt.Sprintf(`"ua_addr":"%s:%d"`, h1, p1)} {
		if !strings.Contains(line, want) {
			t.Errorf("log line lacks %s:\n%s", want, line)
		}
	}

	// Disabling the host removes it.
	host.Enabled = false
	if _, err := e.st.UpdateProxyHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply after disable: %+v", res)
	}
	// It was the only server on the HTTP port, so nothing listens there now.
	// nginx closes the old listener a moment after the new workers are up.
	closed := false
	for deadline := time.Now().Add(3 * time.Second); !closed && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", e.p.HTTPPort), time.Second)
		if closed = err != nil; !closed {
			c.Close()
		}
	}
	if !closed {
		t.Error("the disabled host's port is still served")
	}
	revs, _ := e.st.ListRevisions(ctx, 10)
	if len(revs) != 2 || revs[0].Status != StatusApplied {
		t.Errorf("revisions: %+v", revs)
	}
	if files, _ := filepath.Glob(filepath.Join(e.dir, "backups", "config-*.db")); len(files) != 2 {
		t.Errorf("expected a database backup per changing apply, found %d", len(files))
	}
}

func TestBrokenConfigIsRolledBack(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h1, p1 := backend(t, "one")
	good := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"good.example.com"}, ForwardScheme: "http",
		Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}})
	if res := e.apply(); !res.OK() {
		t.Fatalf("baseline: %+v", res)
	}
	baseline := e.liveID()

	// 1. nginx -t fails on the new host's file: live must point back at the
	// previous generation, nginx must still serve it, and the apply reports
	// the host it left out with nginx's message.
	bad := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"bad.example.com"}, ForwardScheme: "http",
		Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}, AdvancedConfig: "this_is_not_a_directive on;"})
	res := e.apply()
	if !res.OK() || len(res.Skipped) != 1 || res.Skipped[0].ID != bad.ID || !strings.Contains(res.Skipped[0].Error, "this_is_not_a_directive") || res.Generation != baseline {
		t.Fatalf("expected the broken host to be left out with nginx's message: %+v", res)
	}
	if e.liveID() != baseline {
		t.Fatalf("live points at %d after a failed test, want %d", e.liveID(), baseline)
	}
	if code, body, _ := e.get("good.example.com", "/"); code != 200 || !strings.HasPrefix(body, "one") {
		t.Errorf("good host broken by a failed apply: %d %q", code, body)
	}

	// 2. -t passes but the reload cannot take effect: the new host's
	// upstream block name is fine, but a listen address that is already
	// bound by someone else makes nginx keep the old workers.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	bad.AdvancedConfig = fmt.Sprintf("listen %s;", busy.Addr())
	if _, err := e.st.UpdateProxyHost(ctx, bad); err != nil {
		t.Fatal(err)
	}
	res = e.apply()
	if res.Status != StatusFailedReload || res.Generation != baseline || !strings.Contains(res.Error, "did not load generation") {
		t.Fatalf("expected failed_reload: %+v", res)
	}
	if !strings.Contains(res.Error, "bind()") {
		t.Errorf("the nginx error log tail should explain the failure:\n%s", res.Error)
	}
	if e.liveID() != baseline {
		t.Fatalf("live points at %d after a failed reload, want %d", e.liveID(), baseline)
	}
	if got, err := e.a.Probe().Generation(ctx); err != nil || got != baseline {
		t.Errorf("nginx serves generation %d (%v), want %d", got, err, baseline)
	}

	// 3. Fixing the host applies cleanly, and both failures are on record.
	bad.AdvancedConfig = ""
	if _, err := e.st.UpdateProxyHost(ctx, bad); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply after the fix: %+v", res)
	}
	if code, _, _ := e.get("bad.example.com", "/"); code != 200 {
		t.Errorf("fixed host: %d", code)
	}
	statuses := map[string]int{}
	revs, _ := e.st.ListRevisions(ctx, 20)
	for _, r := range revs {
		statuses[r.Status]++
	}
	if statuses[StatusFailedTest] != 1 || statuses[StatusFailedReload] != 1 || statuses[StatusApplied] != 2 {
		t.Errorf("revision statuses: %v", statuses)
	}

	// 4. Manual rollback to the baseline generation, then pruning: only the
	// newest generations plus the live one stay on disk.
	rb, err := e.a.Rollback(ctx, baseline, 0)
	if err != nil || !rb.OK() || e.liveID() != baseline {
		t.Fatalf("rollback: %+v %v", rb, err)
	}
	if code, _, _ := e.get("bad.example.com", "/"); code == 200 {
		// bad.example.com did not exist in the baseline; nginx falls back to
		// the first server, which is good.example.com's.
		if _, body, _ := e.get("bad.example.com", "/"); !strings.Contains(body, "host=bad.example.com") {
			t.Errorf("unexpected body after rollback: %q", body)
		}
	}
	if _, err := e.a.Rollback(ctx, 9999, 0); err == nil {
		t.Error("rollback to a missing generation should fail")
	}
	_ = good
	if ids := generationIDs(e.p.ConfDir); len(ids) > 5 {
		t.Errorf("generations were not pruned: %v", ids)
	}
}

func TestConcurrentAppliesCoalesce(t *testing.T) {
	e := newEnv(t)
	e.apply()
	h1, p1 := backend(t, "one")
	for i := range 5 {
		e.addHost(store.ProxyHost{Enabled: true, Domains: []string{fmt.Sprintf("h%d.example.com", i)}, ForwardScheme: "http",
			Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}, {Host: h1, Port: p1, Weight: 3, Backup: true}}})
	}
	before := e.liveID()
	results := make(chan Result, 8)
	for range 8 {
		go func() {
			res, _ := e.a.Apply(context.Background(), 0)
			results <- res
		}()
	}
	for range 8 {
		if res := <-results; !res.OK() {
			t.Fatalf("apply: %+v", res)
		}
	}
	// Eight requests inside the debounce window render one generation.
	if got := e.liveID(); got != before+1 {
		t.Errorf("live generation %d, want %d", got, before+1)
	}
	if code, body, _ := e.get("h3.example.com", "/"); code != 200 || !strings.HasPrefix(body, "one") {
		t.Errorf("upstream block host: %d %q", code, body)
	}
}

func TestTLSHost(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h1, p1 := backend(t, "one")

	// Phase 3 will issue certificates; here one is placed by hand.
	certID := int64(7)
	now := time.Now().Unix()
	if err := e.st.ExecForTest(ctx, `INSERT INTO certificates (id, name, source, status, created_at, updated_at) VALUES (?, 'test', 'custom', 'valid', ?, ?)`, certID, now, now); err != nil {
		t.Fatal(err)
	}
	host := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"secure.example.com"}, ForwardScheme: "http", HTTP2: true,
		CertificateID: &certID, SSLForced: true, HSTS: true, Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}})

	// Certificate files are not there yet: the host is served without TLS
	// instead of breaking nginx.
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply without certificate files: %+v", res)
	}
	if code, _, _ := e.get("secure.example.com", "/"); code != 200 {
		t.Errorf("plain HTTP before the certificate exists: %d", code)
	}

	writeSelfSigned(t, filepath.Join(e.p.ConfDir, "certs", "7"), "secure.example.com")
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply with certificate files: %+v", res)
	}
	// For a moment after a reload an old worker may still accept a
	// connection and answer with the previous configuration.
	var code int
	var hdr http.Header
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if code, _, hdr = e.get("secure.example.com", "/path?q=1"); code == 301 || time.Now().After(deadline) {
			break
		}
	}
	want := fmt.Sprintf("https://secure.example.com:%d/path?q=1", e.p.HTTPSPort)
	if code != 301 || hdr.Get("Location") != want {
		t.Errorf("ssl_forced redirect: %d %q, want 301 %q", code, hdr.Get("Location"), want)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "secure.example.com"}, ForceAttemptHTTP2: true}}
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", e.p.HTTPSPort), nil)
	req.Host = "secure.example.com"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "xfp=https") || resp.ProtoMajor != 2 {
		t.Errorf("https: %d %s %q", resp.StatusCode, resp.Proto, body)
	}
	if hsts := resp.Header.Get("Strict-Transport-Security"); !strings.HasPrefix(hsts, "max-age=") {
		t.Errorf("HSTS header: %q", hsts)
	}
	_ = host
}

func writeSelfSigned(t *testing.T, dir, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o640)
	os.WriteFile(filepath.Join(dir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o640)
}

func renderHosts(p Params, hosts []store.ProxyHost) (Files, error) {
	return Render(p, store.Config{ProxyHosts: hosts})
}

func TestRenderIsDeterministic(t *testing.T) {
	p := Params{ConfDir: "/etc/nginx/ngmym", RunDir: "/run/ngmym", LogDir: "/var/log/nginx", CacheDir: "/var/cache/x",
		ProbeAddr: "127.0.0.1:8182", HTTPPort: 80, HTTPSPort: 443, IPv6: true, ACMEDefaultServer: true}
	hosts := func() []store.ProxyHost {
		return []store.ProxyHost{
			{ID: 2, Enabled: true, Domains: []string{"b.example.com"}, ForwardScheme: "https", Caching: true, FileLog: true,
				Upstreams: []store.Upstream{{Host: "2001:db8::1", Port: 8443, Weight: 1}}},
			{ID: 1, Enabled: true, Domains: []string{"a.example.com"}, ForwardScheme: "http", Analytics: true,
				Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}}},
			{ID: 3, Enabled: false, Domains: []string{"off.example.com"}, ForwardScheme: "http",
				Upstreams: []store.Upstream{{Host: "10.0.0.3", Port: 80, Weight: 1}}},
		}
	}
	a, err := renderHosts(p, hosts())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := renderHosts(p, hosts())
	if Hash(a) != Hash(b) {
		t.Error("the same input rendered two different hashes")
	}
	if _, ok := a["hosts/proxy_3.conf"]; ok {
		t.Error("a disabled host was rendered")
	}
	h2 := string(a["hosts/proxy_2.conf"])
	for _, want := range []string{"proxy_pass https://[2001:db8::1]:8443;", "listen [::]:80;", "proxy_cache ngmym_cache;",
		"access_log /var/log/nginx/ngmym_proxy_2.log;", "set $ngmym_host_id 2;"} {
		if !strings.Contains(h2, want) {
			t.Errorf("proxy_2.conf lacks %q:\n%s", want, h2)
		}
	}
	if strings.Contains(h2, "syslog:") {
		t.Error("a host with analytics off logs to the socket")
	}
	httpConf := string(a["http.conf"])
	for _, want := range []string{"proxy_cache_path /var/cache/x", "listen 80 default_server;", "include /etc/nginx/ngmym/live/hosts/*.conf;"} {
		if !strings.Contains(httpConf, want) {
			t.Errorf("http.conf lacks %q", want)
		}
	}
	// Any change must change the hash.
	changed := hosts()
	changed[0].Upstreams[0].Port = 8444
	c, _ := renderHosts(p, changed)
	if Hash(a) == Hash(c) {
		t.Error("a changed upstream port did not change the hash")
	}
}

func TestServiceStartStopRestart(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	base := e.runner.TestCmd[:len(e.runner.TestCmd)-1] // nginx -c ... -p ... -e ...
	with := func(extra ...string) []string { return append(base[:len(base):len(base)], extra...) }
	svc := &Service{StartCmd: base, StopCmd: with("-s", "quit"), Probe: e.a.Probe()}

	if !svc.Running(ctx) {
		t.Fatal("nginx should be running")
	}
	if err := svc.Start(ctx); err != nil {
		t.Errorf("starting a running nginx should be a no-op: %v", err)
	}
	if err := svc.Stop(ctx); err != nil || svc.Running(ctx) {
		t.Fatalf("stop: %v, running=%v", err, svc.Running(ctx))
	}
	if err := svc.Stop(ctx); err != nil {
		t.Errorf("stopping a stopped nginx should not fail: %v", err)
	}
	// While nginx is down an apply must fail cleanly, not hang or panic.
	h1, p1 := backend(t, "one")
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"a.example.com"}, ForwardScheme: "http",
		Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}})
	if res := e.apply(); res.OK() {
		t.Errorf("apply with nginx stopped reported success: %+v", res)
	}
	if err := svc.Start(ctx); err != nil || !svc.Running(ctx) {
		t.Fatalf("start: %v", err)
	}
	// After a start nginx serves whatever is live; an apply brings in the host.
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply after start: %+v", res)
	}
	if code, _, _ := e.get("a.example.com", "/"); code != 200 {
		t.Errorf("host after restart cycle: %d", code)
	}
	pidBefore, _ := os.ReadFile(filepath.Join(e.dir, "nginx.pid"))
	if err := svc.Restart(ctx); err != nil || !svc.Running(ctx) {
		t.Fatalf("restart: %v", err)
	}
	pidAfter, _ := os.ReadFile(filepath.Join(e.dir, "nginx.pid"))
	if string(pidBefore) == string(pidAfter) {
		t.Error("restart kept the same master process")
	}
}

func TestSupervisedService(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	base := e.runner.TestCmd[:len(e.runner.TestCmd)-1]
	// Stop the daemonized instance from newEnv; the supervised one replaces it.
	ext := &Service{StartCmd: base, StopCmd: append(base[:len(base):len(base)], "-s", "quit"), Probe: e.a.Probe()}
	if err := ext.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	svc := &Service{Supervise: true, StartCmd: append(base[:len(base):len(base)], "-g", "daemon off;"), Probe: e.a.Probe()}
	if err := svc.Start(ctx); err != nil || !svc.Running(ctx) {
		t.Fatalf("supervised start: %v", err)
	}
	// A requested stop is not a death.
	if err := svc.Stop(ctx); err != nil || svc.Running(ctx) {
		t.Fatalf("supervised stop: %v", err)
	}
	select {
	case err := <-svc.Died():
		t.Fatalf("a requested stop was reported as a death: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// Killing nginx behind ngmym's back is.
	pid, _ := os.ReadFile(filepath.Join(e.dir, "nginx.pid"))
	n, _ := strconv.Atoi(strings.TrimSpace(string(pid)))
	if n <= 1 {
		t.Fatalf("bad pid %q", pid)
	}
	// Remember this master's workers: once it is killed they are orphans.
	workers, _ := exec.Command("pgrep", "-P", strconv.Itoa(n)).Output()
	exec.Command("kill", "-KILL", strconv.Itoa(n)).Run()
	select {
	case err := <-svc.Died():
		if err == nil {
			t.Error("Died delivered nil")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an unexpected nginx exit was not reported")
	}
	svc.Shutdown()
	// Only the workers of the master killed above, never another nginx.
	for _, w := range strings.Fields(string(workers)) {
		exec.Command("kill", "-KILL", w).Run()
	}
}

func TestLogs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "error.log"), []byte("line one\nline two\nline three\n"), 0o640)
	os.WriteFile(filepath.Join(dir, "access.log.2.gz"), []byte{0x1f, 0x8b}, 0o640)
	os.WriteFile(filepath.Join(dir, "ngmym_proxy_3.log"), nil, 0o640)
	os.WriteFile(filepath.Join(dir, "secret.key"), []byte("no"), 0o600)
	os.WriteFile(filepath.Join(dir, ".hidden.log"), []byte("no"), 0o600)
	os.Mkdir(filepath.Join(dir, "dir.log"), 0o755)
	os.Symlink("/etc/passwd", filepath.Join(dir, "link.log"))
	logs := Logs{Dir: dir}

	files, err := logs.List()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, ","); got != "access.log.2.gz,error.log,ngmym_proxy_3.log" {
		t.Errorf("listed: %s", got)
	}
	read := func(name string, tail int64) (string, error) {
		f, _, err := logs.Open(name, tail)
		if err != nil {
			return "", err
		}
		defer f.Close()
		b, _ := io.ReadAll(f)
		return string(b), nil
	}
	if s, err := read("error.log", 0); err != nil || s != "line one\nline two\nline three\n" {
		t.Errorf("full read: %q %v", s, err)
	}
	// A tail starts at a line boundary.
	if s, err := read("error.log", 15); err != nil || s != "line three\n" {
		t.Errorf("tail: %q %v", s, err)
	}
	for _, bad := range []string{"../error.log", "/etc/passwd", "secret.key", ".hidden.log", "link.log", "dir.log", "missing.log", "..", ""} {
		if _, err := read(bad, 0); err != ErrNoSuchLog {
			t.Errorf("Open(%q) = %v, want ErrNoSuchLog", bad, err)
		}
	}
}

// getAuth is get with optional basic auth credentials.
func (e *env) getAuth(host, path, user, pass string) (int, string, http.Header) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", e.p.HTTPPort, path), nil)
	req.Host = host
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("GET %s%s: %v", host, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestAccessListsErrorPagesRedirectsAndStreams(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	h1, p1 := backend(t, "one")
	// A backend that answers 404 with its own body, and a port nothing listens on.
	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "backend says no", 404) }))
	defer notFound.Close()
	nfPort := notFound.Listener.Addr().(*net.TCPAddr).Port
	deadPort := freePort(t)

	hash, err := auth.CryptSHA512("open sesame")
	if err != nil {
		t.Fatal(err)
	}
	// Login required; the address rule alone is not enough (satisfy all).
	strict, err := e.st.SaveAccessList(ctx, store.AccessList{Name: "staff", Rules: []store.AccessRule{{Action: "allow", CIDR: "127.0.0.0/8"}},
		Users: []store.AccessUser{{Username: "alice", PasswordCrypt: hash}}})
	if err != nil {
		t.Fatal(err)
	}
	// Nobody from this address gets in.
	blocked, _ := e.st.SaveAccessList(ctx, store.AccessList{Name: "nobody", Rules: []store.AccessRule{{Action: "deny", CIDR: "127.0.0.1"}, {Action: "allow", CIDR: "all"}}})
	// Either an allowed address or a login: the address matches, so no login is asked.
	either, _ := e.st.SaveAccessList(ctx, store.AccessList{Name: "office or login", SatisfyAny: true, PassAuthUpstream: true,
		Rules: []store.AccessRule{{Action: "allow", CIDR: "127.0.0.1"}}, Users: []store.AccessUser{{Username: "bob", PasswordCrypt: hash}}})

	host := func(domain string, port int, mutate func(*store.ProxyHost)) {
		h := store.ProxyHost{Enabled: true, Domains: []string{domain}, ForwardScheme: "http", Analytics: true, ErrorPages: true,
			Upstreams: []store.Upstream{{Host: h1, Port: port, Weight: 1}}}
		if mutate != nil {
			mutate(&h)
		}
		e.addHost(h)
	}
	host("private.example.com", p1, func(h *store.ProxyHost) { h.AccessListID = &strict.ID })
	host("blocked.example.com", p1, func(h *store.ProxyHost) { h.AccessListID = &blocked.ID })
	host("either.example.com", p1, func(h *store.ProxyHost) { h.AccessListID = &either.ID })
	host("down.example.com", deadPort, nil)
	host("passthrough.example.com", nfPort, nil)
	host("intercept.example.com", nfPort, func(h *store.ProxyHost) { h.InterceptErrors = true })
	host("plain.example.com", deadPort, func(h *store.ProxyHost) { h.ErrorPages = false })

	if _, err := e.st.SaveRedirectionHost(ctx, store.RedirectionHost{Enabled: true, Domains: []string{"old.example.com"},
		ForwardScheme: "https", ForwardDomain: "new.example.com", HTTPCode: 308, PreservePath: true}); err != nil {
		t.Fatal(err)
	}
	e.st.SaveRedirectionHost(ctx, store.RedirectionHost{Enabled: true, Domains: []string{"short.example.com"},
		ForwardScheme: "auto", ForwardDomain: "landing.example.com:8443", HTTPCode: 302})
	if _, err := e.st.SaveDeadHost(ctx, store.DeadHost{Enabled: true, Domains: []string{"gone.example.com"}}); err != nil {
		t.Fatal(err)
	}
	for code, body := range map[int]string{401: "<h1>custom 401: sign in</h1>", 403: "<h1>custom 403</h1>", 404: "<h1>custom 404 ünïcode</h1>", 502: "<h1>custom 502: backend down</h1>"} {
		if err := e.st.SetErrorPage(ctx, code, body); err != nil {
			t.Fatal(err)
		}
	}
	streamPort := freePort(t)
	if e.streams {
		if _, err := e.st.SaveStream(ctx, store.Stream{Enabled: true, ListenPort: streamPort, TCP: true, ForwardHost: h1, ForwardPort: p1}); err != nil {
			t.Fatal(err)
		}
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}

	// --- access lists, with the custom pages for 401 and 403 ---
	code, body, hdr := e.getAuth("private.example.com", "/", "", "")
	if code != 401 || !strings.Contains(body, "custom 401") || !strings.HasPrefix(hdr.Get("WWW-Authenticate"), "Basic") {
		t.Errorf("no credentials: %d %q %q", code, body, hdr.Get("WWW-Authenticate"))
	}
	if code, _, _ := e.getAuth("private.example.com", "/", "alice", "wrong"); code != 401 {
		t.Errorf("wrong password: %d", code)
	}
	code, body, _ = e.getAuth("private.example.com", "/x", "alice", "open sesame")
	if code != 200 || !strings.HasPrefix(body, "one /x") {
		t.Errorf("right password: %d %q", code, body)
	}
	if code, body, _ := e.get("blocked.example.com", "/"); code != 403 || !strings.Contains(body, "custom 403") {
		t.Errorf("denied address: %d %q", code, body)
	}
	if code, body, _ := e.get("either.example.com", "/"); code != 200 || !strings.HasPrefix(body, "one") {
		t.Errorf("satisfy any with an allowed address: %d %q", code, body)
	}
	// The ACME challenge path stays open on a protected host (502: nothing
	// listens on the challenge socket in this test, but it was not a 401).
	if code, _, _ := e.get("private.example.com", "/.well-known/acme-challenge/x"); code == 401 || code == 403 {
		t.Errorf("ACME challenge path is behind the access list: %d", code)
	}
	// The htpasswd file holds a crypt hash, never the password.
	htpasswd, err := os.ReadFile(filepath.Join(e.p.ConfDir, "live", "access", fmt.Sprintf("al_%d.htpasswd", strict.ID)))
	if err != nil || !strings.HasPrefix(string(htpasswd), "alice:$6$") || strings.Contains(string(htpasswd), "open sesame") {
		t.Errorf("htpasswd: %q %v", htpasswd, err)
	}

	// --- custom error pages ---
	code, body, hdr = e.get("down.example.com", "/")
	if csp := hdr.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "sandbox;") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("error page served without a restrictive policy: %q", csp)
	}
	if code != 502 || !strings.Contains(body, "custom 502") || !strings.Contains(hdr.Get("Content-Type"), "text/html") {
		t.Errorf("backend down: %d %q %q", code, body, hdr.Get("Content-Type"))
	}
	if code, body, _ := e.get("gone.example.com", "/anything"); code != 404 || !strings.Contains(body, "custom 404 ünïcode") {
		t.Errorf("404 host: %d %q", code, body)
	}
	// A backend's own error passes through unless the host asks to replace it.
	if code, body, _ := e.get("passthrough.example.com", "/"); code != 404 || !strings.Contains(body, "backend says no") {
		t.Errorf("backend 404 without interception: %d %q", code, body)
	}
	if code, body, _ := e.get("intercept.example.com", "/"); code != 404 || !strings.Contains(body, "custom 404") {
		t.Errorf("backend 404 with interception: %d %q", code, body)
	}
	// A host that opted out gets nginx's built-in page.
	if code, body, _ := e.get("plain.example.com", "/"); code != 502 || strings.Contains(body, "custom") || !strings.Contains(body, "nginx") {
		t.Errorf("opted-out host: %d %q", code, body)
	}
	// The pages cannot be fetched directly.
	if code, _, _ := e.get("down.example.com", "/__ngmym_errors/502.html"); code != 404 {
		t.Errorf("error page location is not internal: %d", code)
	}

	// --- redirection hosts ---
	code, _, hdr = e.get("old.example.com", "/a/b?c=1")
	if code != 308 || hdr.Get("Location") != "https://new.example.com/a/b?c=1" {
		t.Errorf("redirect with path: %d %q", code, hdr.Get("Location"))
	}
	code, _, hdr = e.get("short.example.com", "/a/b")
	if code != 302 || hdr.Get("Location") != "http://landing.example.com:8443" {
		t.Errorf("redirect without path: %d %q", code, hdr.Get("Location"))
	}

	// --- TCP stream: a plain HTTP request through the forwarded port ---
	if e.streams {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/via-stream", streamPort))
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.HasPrefix(string(b), "one /via-stream") {
			t.Errorf("stream forwarded to the wrong place: %q", b)
		}
	} else {
		t.Log("stream module not available: TCP forwarding not tested")
	}

	// Removing the custom pages brings nginx's own back.
	for _, code := range []int{401, 403, 404, 502} {
		e.st.DeleteErrorPage(ctx, code)
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply without pages: %+v", res)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, body, _ = e.get("down.example.com", "/"); !strings.Contains(body, "custom") || time.Now().After(deadline) {
			break
		}
	}
	if strings.Contains(body, "custom") {
		t.Errorf("custom page still served after deletion: %q", body)
	}
}

// nginx does not cut access log lines sent over syslog (the 2048-byte limit
// applies to its error log), so a request with a long URL and long headers
// arrives whole. ngmym caps the stored fields itself.
func TestLongRequestIsLoggedWholeByRealNginx(t *testing.T) {
	e := newEnv(t)
	h1, p1 := backend(t, "one")
	host := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"long.example.com"}, ForwardScheme: "http", Analytics: true,
		Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	path := "/search/" + strings.Repeat("a", 1500) + "?q=" + strings.Repeat("b", 1500) + "&tail=\"quoted\"é"
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", e.p.HTTPPort, path), nil)
	req.Host = "long.example.com"
	req.Header.Set("User-Agent", "walkthrough/"+strings.Repeat("u", 600))
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}

	e.dgram.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 65536)
	var parser fastjson.Parser
	for {
		n, err := e.dgram.Read(buf)
		if err != nil {
			t.Fatalf("no access log datagram for the long request: %v", err)
		}
		if !bytes.Contains(buf[:n], []byte("/search/aaaa")) {
			continue
		}
		line := buf[:n]
		if n < 3500 || line[n-1] != '}' {
			t.Fatalf("expected the whole line; got %d bytes ending %q", n, line[n-10:])
		}
		var row analytics.Row
		salvaged, err := ingest.ParseLine(&parser, line, &row)
		if err != nil || salvaged {
			t.Fatalf("a complete line needed repair or failed: salvaged=%v err=%v", salvaged, err)
		}
		if row.HostID != uint32(host.ID) || row.Status != 200 || row.Method != "GET" || row.Host != "long.example.com" ||
			row.RequestID == "" || !row.HasUpstream || row.BytesSent == 0 || row.TS == 0 {
			t.Errorf("fixed fields: %+v", row)
		}
		// Stored fields are capped by ngmym: path 2 KiB, query 1 KiB, user agent 512 bytes.
		if len(row.Path) != 1508 || len(row.Query) != 1024 || len(row.UserAgent) != 512 || !strings.HasPrefix(row.Query, "q=bbbb") {
			t.Errorf("stored lengths: path %d, query %d, user agent %d", len(row.Path), len(row.Query), len(row.UserAgent))
		}
		return
	}
}

// The admin interface published through nginx: HTTPS only, reachable by its
// name and by address, first with the self-signed certificate and then with
// an assigned one.
func TestAdminSite(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	adminPort := freePort(t)
	if _, err := selfsigned.Ensure(e.p.AdminCertDir(), "ngmym.example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetAdminSite(ctx, store.AdminSite{FQDN: "ngmym.example.com", Port: adminPort}); err != nil {
		t.Fatal(err)
	}
	// A proxied site on the same machine, to show the two do not mix.
	h1, p1 := backend(t, "one")
	e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"shop.example.com"}, ForwardScheme: "http",
		Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}}})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}

	// fetch requests the admin port over TLS, sending serverName as SNI and Host.
	fetch := func(serverName string) (string, *x509.Certificate) {
		t.Helper()
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: serverName}}}
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/hosts", adminPort), nil)
		if net.ParseIP(serverName) == nil {
			req.Host = fmt.Sprintf("%s:%d", serverName, adminPort)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("admin interface as %s: %v", serverName, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.Header.Get("Strict-Transport-Security") == "" {
			t.Errorf("no HSTS header as %s", serverName)
		}
		return string(b), resp.TLS.PeerCertificates[0]
	}

	body, cert := fetch("ngmym.example.com")
	if !strings.HasPrefix(body, fmt.Sprintf("ngmym-ui host=ngmym.example.com:%d proto=https ip=127.0.0.1", adminPort)) {
		t.Errorf("by name: %q", body)
	}
	if cert.Subject.CommonName != "ngmym.example.com" || cert.VerifyHostname("ngmym.example.com") != nil || cert.VerifyHostname("127.0.0.1") != nil {
		t.Errorf("certificate: CN %q, names %v, addresses %v", cert.Subject.CommonName, cert.DNSNames, cert.IPAddresses)
	}
	// By IP address, and under a name nginx has never heard of (it is the
	// default server of its port), the interface still answers.
	if body, _ := fetch("127.0.0.1"); !strings.HasPrefix(body, "ngmym-ui") {
		t.Errorf("by address: %q", body)
	}
	if body, _ := fetch("whatever.invalid"); !strings.HasPrefix(body, "ngmym-ui") {
		t.Errorf("by an unknown name: %q", body)
	}
	// Plain HTTP for the admin name only redirects to HTTPS, port included.
	code, _, hdr := e.get("ngmym.example.com", "/login?x=1")
	if want := fmt.Sprintf("https://ngmym.example.com:%d/login?x=1", adminPort); code != 301 || hdr.Get("Location") != want {
		t.Errorf("plain HTTP: %d %q, want 301 %q", code, hdr.Get("Location"), want)
	}
	// The proxied site is untouched.
	if code, body, _ := e.get("shop.example.com", "/"); code != 200 || !strings.HasPrefix(body, "one") {
		t.Errorf("proxied site: %d %q", code, body)
	}

	// Later, an administrator assigns a real certificate.
	certID := int64(5)
	now := time.Now().Unix()
	if err := e.st.ExecForTest(ctx, `INSERT INTO certificates (id, name, source, status, created_at, updated_at) VALUES (?, 'real', 'custom', 'valid', ?, ?)`, certID, now, now); err != nil {
		t.Fatal(err)
	}
	writeSelfSigned(t, filepath.Join(e.p.ConfDir, "certs", "5"), "assigned.example.com")
	e.st.SetAdminSite(ctx, store.AdminSite{FQDN: "ngmym.example.com", Port: adminPort, CertificateID: &certID})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply with an assigned certificate: %+v", res)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, cert = fetch("ngmym.example.com"); cert.Subject.CommonName == "assigned.example.com" || time.Now().After(deadline) {
			break
		}
	}
	if cert.Subject.CommonName != "assigned.example.com" {
		t.Errorf("the assigned certificate is not served: CN %q", cert.Subject.CommonName)
	}

	// If the assigned certificate's files vanish, the interface falls back
	// to the self-signed one instead of taking nginx down.
	os.RemoveAll(filepath.Join(e.p.ConfDir, "certs", "5"))
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply after the certificate files vanished: %+v", res)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, cert = fetch("ngmym.example.com"); cert.Subject.CommonName == "ngmym.example.com" || time.Now().After(deadline) {
			break
		}
	}
	if cert.Subject.CommonName != "ngmym.example.com" {
		t.Errorf("no fallback to the self-signed certificate: CN %q", cert.Subject.CommonName)
	}
}

// A static ("parked") host serves the files stored with it.
func TestStaticHost(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	parked := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"parked.example.com"}, ForwardScheme: "http", Analytics: true,
		ErrorPages: true, Mode: "static", StaticFallback: true,
		Headers: []store.Header{{Direction: "response", Name: "X-Parked", Value: "yes"}},
		Files: []store.StaticFile{
			{Path: "index.html", Body: "<h1>This domain is parked</h1>"},
			{Path: "css/site.css", Body: "body { color: teal }"},
			{Path: "robots.txt", Body: "User-agent: *\nDisallow: /"},
		}})
	strict := e.addHost(store.ProxyHost{Enabled: true, Domains: []string{"strict.example.com"}, ForwardScheme: "http", Mode: "static",
		Files: []store.StaticFile{{Path: "index.html", Body: "strict home"}}})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}

	code, body, hdr := e.get("parked.example.com", "/")
	if code != 200 || body != "<h1>This domain is parked</h1>" || !strings.Contains(hdr.Get("Content-Type"), "text/html") || hdr.Get("X-Parked") != "yes" {
		t.Errorf("index: %d %q %q %q", code, body, hdr.Get("Content-Type"), hdr.Get("X-Parked"))
	}
	if code, body, _ := e.get("parked.example.com", "/css/site.css"); code != 200 || body != "body { color: teal }" {
		t.Errorf("nested file: %d %q", code, body)
	}
	if code, body, _ := e.get("parked.example.com", "/robots.txt"); code != 200 || !strings.HasPrefix(body, "User-agent") {
		t.Errorf("robots.txt: %d %q", code, body)
	}
	// Any other path shows the page: that is the point of a parked domain.
	if code, body, _ := e.get("parked.example.com", "/any/old/link?x=1"); code != 200 || !strings.Contains(body, "parked") {
		t.Errorf("unknown path with fallback: %d %q", code, body)
	}
	// Without the fallback an unknown path is a plain 404.
	if code, body, _ := e.get("strict.example.com", "/"); code != 200 || body != "strict home" {
		t.Errorf("strict index: %d %q", code, body)
	}
	if code, _, _ := e.get("strict.example.com", "/nope"); code != 404 {
		t.Errorf("unknown path without fallback: %d", code)
	}
	// Nothing outside the host's own files is reachable, not even another
	// host's files or the generation's configuration.
	for _, path := range []string{"/../" + fmt.Sprint(parked.ID) + "/index.html", "/..%2f..%2fhttp.conf", "/../../http.conf", "/%2e%2e/%2e%2e/GENERATION"} {
		if code, body, _ := e.get("strict.example.com", path); strings.Contains(body, "parked") || strings.Contains(body, "log_format") || strings.Contains(body, `"hash"`) {
			t.Errorf("path %q escaped the host directory: %d %q", path, code, body)
		}
	}
	// Requests to a static host are logged like any other host's.
	e.dgram.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8192)
	for {
		n, err := e.dgram.Read(buf)
		if err != nil {
			t.Fatalf("no access log line for the static host: %v", err)
		}
		if strings.Contains(string(buf[:n]), fmt.Sprintf(`"h":"%d"`, parked.ID)) && strings.Contains(string(buf[:n]), `"u":"/robots.txt"`) {
			break
		}
	}
	// Editing a file is a new generation; the old content is gone.
	for i := range parked.Files {
		if parked.Files[i].Path == "index.html" {
			parked.Files[i].Body = "<h1>For sale</h1>"
		}
	}
	if _, err := e.st.UpdateProxyHost(ctx, parked); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply after edit: %+v", res)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, body, _ = e.get("parked.example.com", "/"); body == "<h1>For sale</h1>" || time.Now().After(deadline) {
			break
		}
	}
	if body != "<h1>For sale</h1>" {
		t.Errorf("edited file not served: %q", body)
	}
	_ = strict
}

// The admin interface answers private networks and this machine only, unless
// opened: nginx refuses everyone else before ngmym sees the request.
func TestAdminSiteAccess(t *testing.T) {
	// An address of this machine that is not loopback, to arrive "from the network".
	var lan net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			lan = n.IP
			break
		}
	}
	if lan == nil {
		t.Skip("this machine has no address besides loopback")
	}
	e := newEnv(t)
	ctx := context.Background()
	adminPort := freePort(t)
	if _, err := selfsigned.Ensure(e.p.AdminCertDir(), "ngmym.example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetAdminSite(ctx, store.AdminSite{FQDN: "ngmym.example.com", Port: adminPort}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnsureAdminAccess(ctx); err != nil {
		t.Fatal(err)
	}
	status := func(addr net.IP, path string) int {
		t.Helper()
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		resp, err := client.Get(fmt.Sprintf("https://%s%s", net.JoinHostPort(addr.String(), strconv.Itoa(adminPort)), path))
		if err != nil {
			t.Fatalf("GET %s via %s: %v", path, addr, err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	// want waits for nginx's new workers to answer with the expected status.
	want := func(what string, addr net.IP, path string, code int) {
		t.Helper()
		var got int
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if got = status(addr, path); got == code || time.Now().After(deadline) {
				break
			}
		}
		if got != code {
			t.Errorf("%s: GET %s via %s = %d, want %d", what, path, addr, got, code)
		}
	}
	loopback := net.ParseIP("127.0.0.1")
	a, _ := e.st.AdminSite(ctx)
	lists, _ := e.st.ListAccessLists(ctx)
	private := store.Allowed(store.AdminRules(a, lists), lan)

	// The default: private networks.
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	want("default, from this machine", loopback, "/hosts", 200)
	if private {
		want("default, from a private address", lan, "/hosts", 200)
	} else {
		want("default, from a public address", lan, "/hosts", 403)
	}

	// A list that does not include the network address: refused there, and
	// still answered on the machine itself. Cluster messages get through:
	// they are authenticated by the cluster's key instead.
	elsewhere, err := e.st.SaveAccessList(ctx, store.AccessList{Name: "Elsewhere", Rules: []store.AccessRule{{Action: "allow", CIDR: "203.0.113.0/24"}}})
	if err != nil {
		t.Fatal(err)
	}
	a.AccessListID, a.AccessListName = &elsewhere.ID, elsewhere.Name
	e.st.SetAdminSite(ctx, a)
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply with a list: %+v", res)
	}
	want("restricted, from the network", lan, "/hosts", 403)
	want("restricted, from this machine", loopback, "/hosts", 200)
	want("restricted, cluster messages", lan, "/cluster/v1/rpc", 200)

	// Opened on purpose.
	a.Open, a.AccessListID, a.AccessListName = true, nil, ""
	e.st.SetAdminSite(ctx, a)
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply open: %+v", res)
	}
	want("open, from the network", lan, "/hosts", 200)
}

// TestAdminSiteProtection checks the fixed protection of the admin interface.
func TestAdminSiteProtection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	adminPort := freePort(t)
	if _, err := selfsigned.Ensure(e.p.AdminCertDir(), "ngmym.example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetAdminSite(ctx, store.AdminSite{FQDN: "ngmym.example.com", Port: adminPort, Open: true}); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	do := func(method, path, ua string) (int, http.Header, string, error) {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "ngmym.example.com"}}}
		req, _ := http.NewRequest(method, fmt.Sprintf("https://127.0.0.1:%d%s", adminPort, path), nil)
		req.Host = "ngmym.example.com"
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b), nil
	}
	browser := "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
	if code, hdr, body, _ := do("GET", "/hosts", browser); code != 200 || !strings.HasPrefix(body, "ngmym-ui") ||
		hdr.Get("X-Robots-Tag") != "noindex, nofollow" || hdr.Get("Server") != "nginx" {
		t.Errorf("browser: %d %q, X-Robots-Tag %q, Server %q", code, body, hdr.Get("X-Robots-Tag"), hdr.Get("Server"))
	}
	for name, ua := range map[string]string{"API client": "curl/8.5.0", "Go (cluster nodes)": "Go-http-client/1.1", "Prometheus": "Prometheus/2.53.0"} {
		if code, _, _, _ := do("GET", "/api/v1/auth/me", ua); code != 200 {
			t.Errorf("%s refused: %d", name, code)
		}
	}
	for name, ua := range map[string]string{"AI crawler": "GPTBot/1.2", "search engine": "Googlebot/2.1", "no User-Agent": "", "scanner": "sqlmap/1.8"} {
		if code, _, _, _ := do("GET", "/", ua); code != 403 {
			t.Errorf("%s: %d, want 403", name, code)
		}
	}
	if _, _, _, err := do("GET", "/.env", browser); err == nil {
		t.Error("probe path answered")
	}
	if code, _, _, _ := do("TRACE", "/", browser); code != 405 {
		t.Errorf("TRACE: %d, want 405", code)
	}
	if code, _, body, _ := do("GET", "/robots.txt", browser); code != 200 || body != "User-agent: *\nDisallow: /\n" {
		t.Errorf("robots.txt: %d %q", code, body)
	}
	// Sign-in attempts: the burst passes, then 429.
	limited := 0
	for range 25 {
		if code, _, _, _ := do("POST", "/api/v1/auth/login", browser); code == 429 {
			limited++
		}
	}
	if limited == 0 {
		t.Error("sign-in attempts were not rate limited")
	}
	// Other pages still answer for the same address.
	if code, _, _, _ := do("GET", "/hosts", browser); code != 200 {
		t.Errorf("after the sign-in limit, pages: %d", code)
	}
}

// TestMCPSite checks how nginx publishes the MCP service at its own name.
func TestMCPSite(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	certID := int64(7)
	if _, err := selfsigned.Ensure(filepath.Join(e.p.ConfDir, "certs", "7"), "mcp.example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	// The MCP service stands in on its socket.
	sock := filepath.Join(e.p.RunDir, "mcp.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(sock, 0o666)
	mcpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "mcp-service %s %s ip=%s", r.Method, r.URL.Path, r.Header.Get("X-Real-IP"))
	})}
	go mcpSrv.Serve(ln)
	t.Cleanup(func() { mcpSrv.Close() })
	if err := e.st.SetMCPSite(ctx, store.MCPSite{Enabled: true, FQDN: "mcp.example.com", Port: e.p.HTTPSPort, CertificateID: &certID}); err != nil {
		t.Fatal(err)
	}
	if res := e.apply(); !res.OK() {
		b, _ := os.ReadFile(filepath.Join(e.p.ConfDir, "live", "hosts", "001-mcp.conf"))
		t.Fatalf("apply: %+v\n%s", res, b)
	}
	do := func(method, path, ua string) (int, string) {
		t.Helper()
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "mcp.example.com"}}}
		req, _ := http.NewRequest(method, fmt.Sprintf("https://127.0.0.1:%d%s", e.p.HTTPSPort, path), nil)
		req.Host = "mcp.example.com"
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	claude := "Claude-User (claude-code/2.0; +https://support.anthropic.com/)"
	for _, x := range []struct{ method, path, want string }{
		{"POST", "/mcp", "mcp-service POST /mcp ip=127.0.0.1"},
		{"GET", "/.well-known/oauth-protected-resource", "mcp-service GET /.well-known/oauth-protected-resource"},
		{"GET", "/dl/abc/top.csv", "mcp-service GET /dl/abc/top.csv"},
		{"GET", "/.well-known/oauth-authorization-server", "ngmym-ui"},
		{"POST", "/oauth/token", "ngmym-ui"},
		{"POST", "/oauth/register", "ngmym-ui"},
		{"GET", "/oauth/authorize", "ngmym-ui"},
		{"POST", "/api/v1/auth/login", "ngmym-ui"},
		{"GET", "/api/v1/oauth/authorize", "ngmym-ui"},
		{"GET", "/", "ngmym-ui"},
		{"GET", "/assets/index.js", "ngmym-ui"},
	} {
		if code, body := do(x.method, x.path, claude); code != 200 || !strings.HasPrefix(body, x.want) {
			t.Errorf("%s %s: %d %q, want %q", x.method, x.path, code, body, x.want)
		}
	}
	// The rest of the admin interface is not reachable at this name.
	for _, p := range []string{"/api/v1/users", "/api/v1/proxy-hosts", "/api/graphql", "/metrics", "/cluster/v1/rpc", "/api/v1/setup"} {
		if code, _ := do("GET", p, claude); code != 404 {
			t.Errorf("GET %s at the MCP name: %d, want 404", p, code)
		}
	}
	if code, _ := do("GET", "/mcp", "sqlmap/1.8"); code != 403 {
		t.Errorf("scanner: %d", code)
	}
	if code, _ := do("POST", "/mcp", ""); code != 403 {
		t.Errorf("no User-Agent: %d", code)
	}

	// Only single sign-on: password sign-in is refused at this name.
	e.st.SetMCPSite(ctx, store.MCPSite{Enabled: true, FQDN: "mcp.example.com", Port: e.p.HTTPSPort, CertificateID: &certID, NoPasswordLogin: true})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	if code, body := do("POST", "/api/v1/auth/login", claude); code != 403 || !strings.Contains(body, "single sign-on") {
		t.Errorf("password sign-in with no_password_login: %d %q", code, body)
	}
	if code, body := do("GET", "/api/v1/auth/signin-error", claude); code != 200 || !strings.HasPrefix(body, "ngmym-ui") {
		t.Errorf("sign-in messages at the MCP name: %d %q", code, body)
	}

	// An access list that no longer exists closes the site (except to this machine).
	gone := int64(999)
	e.st.SetMCPSite(ctx, store.MCPSite{Enabled: true, FQDN: "mcp.example.com", Port: e.p.HTTPSPort, CertificateID: &certID, AccessListID: &gone})
	if res := e.apply(); !res.OK() {
		t.Fatalf("apply: %+v", res)
	}
	b, _ := os.ReadFile(filepath.Join(e.p.ConfDir, "live", "hosts", "001-mcp.conf"))
	if !strings.Contains(string(b), "deny all;") {
		t.Errorf("a missing access list did not close the site:\n%s", b)
	}
}
