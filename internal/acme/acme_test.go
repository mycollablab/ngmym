package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"

	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

var (
	portMu    sync.Mutex
	portsUsed = map[int]bool{}
)

// freePort returns a port nothing listens on and that this test binary has
// not handed out before: the kernel can return the same port twice in a row.
func freePort(t *testing.T) int {
	t.Helper()
	portMu.Lock()
	defer portMu.Unlock()
	for {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		if !portsUsed[port] {
			portsUsed[port] = true
			return port
		}
	}
}

// start runs a helper process for the duration of the test.
func start(t *testing.T, env []string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			b := out.Bytes()
			if len(b) > 3000 {
				b = b[len(b)-3000:]
			}
			t.Logf("%s output:\n%s", filepath.Base(name), b)
		}
	})
}

func waitTCP(t *testing.T, addr string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			return
		}
	}
	t.Fatalf("nothing listens on %s", addr)
}

// testPlugin is a user-supplied DNS plugin as an administrator would install
// it: a script and its manifest. It publishes the TXT record on Pebble's DNS
// test server and logs what it was given.
const testPluginScript = `#!/bin/sh
echo "$1 $2 token=$NGMYM_TOKEN domain=$NGMYM_DOMAIN home=$HOME" >> "$NGMYM_LOG"
if [ -e "$NGMYM_FAIL_FLAG" ]; then
    echo "simulated provider failure"
    exit 3
fi
case "$1" in
    present) curl -sf -X POST "$NGMYM_API/set-txt" -d "{\"host\":\"$2\",\"value\":\"$3\"}" ;;
    cleanup) curl -sf -X POST "$NGMYM_API/clear-txt" -d "{\"host\":\"$2\"}" ;;
    *) echo "unknown action $1"; exit 2 ;;
esac
`

const testPluginManifest = `{
  "type": "challtest",
  "label": "Pebble challenge test server",
  "command": "challtest.sh",
  "timeout_seconds": 30,
  "fields": [
    {"name": "api", "label": "Management API", "required": true},
    {"name": "token", "label": "Token", "secret": true},
    {"name": "log", "label": "Log file"},
    {"name": "fail_flag", "label": "Fail while this file exists"}
  ]
}`

// env is the whole stack: Pebble (Let's Encrypt's test CA) with its DNS
// test server, a private nginx managed by a real Applier, and the Manager.
// Pebble is added the way a user adds any other certificate authority.
type env struct {
	t        *testing.T
	dir      string
	p        nginx.Params
	st       *store.Store
	applier  *nginx.Applier
	m        *Manager
	dnsMgmt  string
	acmeURL  string
	pebbleCA string // PEM
}

const (
	eabKid  = "kid-1"
	eabHMAC = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"
)

func newEnv(t *testing.T, requireEAB bool) *env {
	t.Helper()
	bins := map[string]string{}
	for _, b := range []string{"nginx", "pebble", "pebble-challtestsrv", "curl"} {
		p, err := exec.LookPath(b)
		if err != nil && b == "nginx" {
			p, err = "/usr/sbin/nginx", nil
			if _, serr := os.Stat(p); serr != nil {
				err = serr
			}
		}
		if err != nil {
			t.Skipf("%s is not installed (go install github.com/letsencrypt/pebble/v2/cmd/...@latest)", b)
		}
		bins[b] = p
	}
	dir, err := os.MkdirTemp("", "ngmyma") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e := &env{t: t, dir: dir}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// Pebble's HTTPS endpoint gets its own certificate, like a private CA.
	certPEM, keyPEM := selfSigned(t, "localhost")
	e.pebbleCA = string(certPEM)
	os.WriteFile(filepath.Join(dir, "pebble-cert.pem"), certPEM, 0o600)
	os.WriteFile(filepath.Join(dir, "pebble-key.pem"), keyPEM, 0o600)

	acmePort, mgmtPort, dnsPort, dnsMgmt := freePort(t), freePort(t), freePort(t), freePort(t)
	e.p = nginx.Params{
		ConfDir: filepath.Join(dir, "ngmym"), RunDir: filepath.Join(dir, "run"), LogDir: dir, CacheDir: filepath.Join(dir, "cache"),
		ProbeAddr: "127.0.0.1:" + strconv.Itoa(freePort(t)), HTTPPort: freePort(t), HTTPSPort: freePort(t),
	}
	e.dnsMgmt = "127.0.0.1:" + strconv.Itoa(dnsMgmt)
	e.acmeURL = fmt.Sprintf("https://localhost:%d/dir", acmePort)
	dnsAddr := "127.0.0.1:" + strconv.Itoa(dnsPort)

	// Every name resolves to 127.0.0.1, so Pebble validates against our nginx.
	start(t, nil, bins["pebble-challtestsrv"], "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dnsserver", dnsAddr,
		"-management", e.dnsMgmt, "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "")
	pebble := map[string]any{
		"listenAddress": "127.0.0.1:" + strconv.Itoa(acmePort), "managementListenAddress": "127.0.0.1:" + strconv.Itoa(mgmtPort),
		"certificate": filepath.Join(dir, "pebble-cert.pem"), "privateKey": filepath.Join(dir, "pebble-key.pem"),
		"httpPort": e.p.HTTPPort, "tlsPort": e.p.HTTPSPort, "keyAlgorithm": "ecdsa",
		"profiles": map[string]any{"default": map[string]any{"description": "test", "validityPeriod": 7776000}},
	}
	if requireEAB {
		pebble["externalAccountBindingRequired"] = true
		pebble["externalAccountMACKeys"] = map[string]string{eabKid: eabHMAC}
	}
	pebbleCfg, _ := json.Marshal(map[string]any{"pebble": pebble})
	os.WriteFile(filepath.Join(dir, "pebble.json"), pebbleCfg, 0o600)
	start(t, []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0"},
		bins["pebble"], "-config", filepath.Join(dir, "pebble.json"), "-dnsserver", dnsAddr)
	waitTCP(t, "127.0.0.1:"+strconv.Itoa(acmePort))
	waitTCP(t, e.dnsMgmt)

	// A private nginx with the ngmym include, as in the applier tests.
	os.MkdirAll(e.p.RunDir, 0o755)
	if err := nginx.PrepareDirs(e.p.ConfDir); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "nginx.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf(`pid %[1]s/nginx.pid;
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
`, dir, e.p.ConfDir)), 0o644)
	base := []string{bins["nginx"], "-c", conf, "-p", dir, "-e", filepath.Join(dir, "error.log")}
	with := func(extra ...string) []string { return append(base[:len(base):len(base)], extra...) }

	e.st, err = store.Open(ctx, filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.st.Close() })
	e.applier = nginx.NewApplier(e.st, nginx.ApplierOptions{Params: e.p,
		Runner:   nginx.Runner{TestCmd: with("-t"), ReloadCmd: with("-s", "reload")},
		ErrorLog: filepath.Join(dir, "error.log"), Debounce: 20 * time.Millisecond, ProbeTimeout: 5 * time.Second}, quiet)
	if err := e.applier.EnsureLive(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(base[0], base[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("start nginx: %v\n%s", err, out)
	}
	t.Cleanup(func() { cancel(); stopNginx(dir) })
	go e.applier.Run(ctx)

	// The administrator installs the plugin: root-only directory, script, manifest.
	pluginDir := filepath.Join(dir, "plugins", "dns")
	os.MkdirAll(pluginDir, 0o755)
	os.WriteFile(filepath.Join(pluginDir, "challtest.sh"), []byte(testPluginScript), 0o755)
	os.WriteFile(filepath.Join(pluginDir, "challtest.json"), []byte(testPluginManifest), 0o644)

	box, err := secrets.Load(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	e.m = New(e.st, box, e.applier, Options{
		CertsDir: filepath.Join(e.p.ConfDir, "certs"), SocketPath: filepath.Join(e.p.RunDir, "acme.sock"),
		PluginsDir: filepath.Join(dir, "plugins"),
		// The record lives on Pebble's DNS test server, not in public DNS.
		DNSOptions: []dns01.ChallengeOption{dns01.AddRecursiveNameservers([]string{dnsAddr}), dns01.DisableAuthoritativeNssPropagationRequirement()},
	}, quiet)
	if p := e.m.Plugins.Problems(); len(p) > 0 {
		t.Fatalf("plugin problems: %v", p)
	}
	go e.m.Run(ctx)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(e.p.RunDir, "acme.sock")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("acme.sock was not created")
		}
	}
	return e
}

// stopNginx shuts the private nginx down and makes sure it is gone. A reload
// that the manager triggered right after the last issuance can still be in
// flight when a test ends, and a quit sent in that moment can be missed.
func stopNginx(dir string) {
	raw, err := os.ReadFile(filepath.Join(dir, "nginx.pid"))
	pid, _ := strconv.Atoi(string(bytes.TrimSpace(raw)))
	if err != nil || pid <= 1 {
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGKILL} {
		syscall.Kill(pid, sig)
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if syscall.Kill(pid, 0) != nil {
				return
			}
		}
	}
}

func selfSigned(t *testing.T, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// addCA registers Pebble as a user-defined certificate authority.
func (e *env) addCA(name string, eab bool) store.ACMECA {
	e.t.Helper()
	in := CAInput{Name: name, Label: "Pebble " + name, DirectoryURL: e.acmeURL, CACert: e.pebbleCA}
	if eab {
		in.EABKid, in.EABHMAC = eabKid, eabHMAC
	}
	ca, err := e.m.CreateCA(context.Background(), in)
	if err != nil {
		e.t.Fatalf("create CA: %v", err)
	}
	return ca
}

// addCredential creates a credential for the test plugin.
func (e *env) addCredential(name string) (store.DNSCredential, string, string) {
	e.t.Helper()
	logFile, failFlag := filepath.Join(e.dir, name+".log"), filepath.Join(e.dir, name+".fail")
	cred, err := e.m.CreateDNSCredential(context.Background(), name, "challtest", map[string]string{
		"api": "http://" + e.dnsMgmt, "token": "s3cr3t-value", "log": logFile, "fail_flag": failFlag})
	if err != nil {
		e.t.Fatalf("create credential: %v", err)
	}
	return cred, logFile, failFlag
}

// wait polls the certificate until cond holds.
func (e *env) wait(id int64, what string, cond func(store.Certificate) bool) store.Certificate {
	e.t.Helper()
	var c store.Certificate
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		var err error
		if c, err = e.st.Certificate(context.Background(), id); err != nil {
			e.t.Fatal(err)
		}
		if cond(c) {
			return c
		}
	}
	msg := ""
	if c.LastError != nil {
		msg = *c.LastError
	}
	e.t.Fatalf("certificate %d never became %s: status %s, error %q", id, what, c.Status, msg)
	return c
}

// served returns the leaf certificate nginx presents for name.
func (e *env) served(name string) *x509.Certificate {
	e.t.Helper()
	conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(e.p.HTTPSPort), &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		e.t.Fatalf("TLS to nginx for %s: %v", name, err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0]
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func (e *env) certFile(id int64, name string) string {
	return filepath.Join(e.p.ConfDir, "certs", strconv.FormatInt(id, 10), name)
}

func TestIssueAndRenewHTTP01(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	e.addCA("pebble", false)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "backend") }))
	defer backend.Close()
	addr := backend.Listener.Addr().(*net.TCPAddr)

	// The domain must be an ngmym host: its server block forwards challenges.
	host, err := e.st.CreateProxyHost(ctx, store.ProxyHost{Enabled: true, Domains: []string{"site.example.com", "www.example.com"},
		ForwardScheme: "http", HTTP2: true, Upstreams: []store.Upstream{{Host: "127.0.0.1", Port: addr.Port, Weight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := e.applier.Apply(ctx, 0); err != nil || !res.OK() {
		t.Fatalf("apply: %+v %v", res, err)
	}

	req := Request{Name: "site", Domains: []string{"site.example.com", "www.example.com"}, Email: "admin@example.com",
		Directory: "pebble", Challenge: "http-01", KeyType: "ec256"}
	c, err := e.m.Create(ctx, req)
	if err != nil || c.Status != "pending" {
		t.Fatalf("create: %+v %v", c, err)
	}
	c = e.wait(c.ID, "valid", func(c store.Certificate) bool { return c.Status == "valid" })

	// Metadata: about 90 days, renewal after two thirds of it.
	life := time.Duration(*c.NotAfter-*c.NotBefore) * time.Second
	renewIn := time.Duration(*c.RenewAfter-*c.NotBefore) * time.Second
	if life < 89*24*time.Hour || renewIn < 59*24*time.Hour || renewIn > 61*24*time.Hour || c.Fingerprint == nil || c.Failures != 0 || c.Directory != "pebble" {
		t.Errorf("metadata: lifetime %v, renew after %v, %+v", life, renewIn, c)
	}
	if fi, err := os.Stat(e.certFile(c.ID, "privkey.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("private key file: %v %v", fi, err)
	}
	// The account was registered once and its key is stored encrypted.
	acct, _ := e.st.ACMEAccount(ctx, "admin@example.com", "pebble")
	if bytes.Contains(acct.KeyEnc, []byte("PRIVATE KEY")) || len(acct.Registration) < 10 {
		t.Errorf("account: key stored in clear or not registered: %q", acct.Registration)
	}

	// Attach the certificate to the host: nginx must now serve it.
	host.CertificateID, host.SSLForced = &c.ID, true
	if _, err := e.st.UpdateProxyHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	if res, err := e.applier.Apply(ctx, 0); err != nil || !res.OK() {
		t.Fatalf("apply with certificate: %+v %v", res, err)
	}
	leaf := e.served("site.example.com")
	if fingerprint(leaf) != *c.Fingerprint || leaf.VerifyHostname("www.example.com") != nil {
		t.Errorf("nginx serves %v (fingerprint %s), want the issued certificate %s", leaf.DNSNames, fingerprint(leaf), *c.Fingerprint)
	}

	// Renewal: with ssl_forced the plain-HTTP server still answers the
	// challenge, a new certificate replaces the files, and a reload (the
	// rendered configuration is unchanged) makes nginx serve it.
	if err := e.m.Renew(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	old := *c.Fingerprint
	c = e.wait(c.ID, "renewed", func(c store.Certificate) bool { return c.Status == "valid" && *c.Fingerprint != old })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if fingerprint(e.served("site.example.com")) == *c.Fingerprint {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("nginx still serves the old certificate after a renewal")
		}
	}
	if again, _ := e.st.ACMEAccount(ctx, "admin@example.com", "pebble"); again.ID != acct.ID {
		t.Error("a second ACME account was created")
	}

	// In use: neither the certificate nor its CA can be deleted.
	ca, _ := e.st.ACMECAByName(ctx, "pebble")
	if err := e.m.Delete(ctx, c.ID); !errors.Is(err, store.ErrInUse) {
		t.Errorf("delete of a certificate in use: %v", err)
	}
	if err := e.st.DeleteACMECA(ctx, ca.ID); !errors.Is(err, store.ErrInUse) {
		t.Errorf("delete of a CA with certificates: %v", err)
	}
	host.CertificateID, host.SSLForced = nil, false
	e.st.UpdateProxyHost(ctx, host)
	if err := e.m.Delete(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(e.certFile(c.ID, "x"))); !os.IsNotExist(err) {
		t.Error("certificate files survived the delete")
	}
	if err := e.st.DeleteACMECA(ctx, ca.ID); err != nil {
		t.Errorf("delete of an unused user-defined CA: %v", err)
	}
}

func TestIssueDNS01WithExecPlugin(t *testing.T) {
	e := newEnv(t, false)
	ctx := context.Background()
	e.addCA("pebble", false)
	cred, logFile, failFlag := e.addCredential("hook")
	stored, _ := e.st.DNSCredential(ctx, cred.ID)
	if bytes.Contains(stored.ConfigEnc, []byte("s3cr3t-value")) || len(stored.ConfigEnc) == 0 {
		t.Fatal("the credential is stored in clear")
	}

	// Request validation.
	base := Request{Name: "w", Domains: []string{"*.wild.example.com", "wild.example.com"}, Email: "admin@example.com",
		Directory: "pebble", Challenge: "dns-01", DNSCredentialID: &cred.ID, KeyType: "rsa2048"}
	for name, mutate := range map[string]func(*Request){
		"wildcard over http-01": func(r *Request) { r.Challenge = "http-01" },
		"dns-01 no credential":  func(r *Request) { r.DNSCredentialID = nil },
		"unknown credential":    func(r *Request) { n := int64(99); r.DNSCredentialID = &n },
		"unknown CA":            func(r *Request) { r.Directory = "some-other-ca" },
		"unknown key type":      func(r *Request) { r.KeyType = "dsa" },
	} {
		r := base
		mutate(&r)
		if _, err := e.m.Create(ctx, r); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: expected ErrBadRequest, got %v", name, err)
		}
	}

	c, err := e.m.Create(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	c = e.wait(c.ID, "valid", func(c store.Certificate) bool { return c.Status == "valid" })

	// The plugin was called for both names with the decrypted secret, got
	// the record name with a trailing dot, cleaned up, and did not inherit
	// ngmym's environment.
	calls, _ := os.ReadFile(logFile)
	log := string(calls)
	for _, want := range []string{"present _acme-challenge.wild.example.com. token=s3cr3t-value", "cleanup _acme-challenge.wild.example.com.", "domain=wild.example.com"} {
		if !strings.Contains(log, want) {
			t.Errorf("plugin log lacks %q:\n%s", want, log)
		}
	}
	if strings.Count(log, "present ") != 2 || strings.Count(log, "cleanup ") != 2 {
		t.Errorf("expected two present and two cleanup calls:\n%s", log)
	}
	if home := os.Getenv("HOME"); home != "" && strings.Contains(log, "home="+home) {
		t.Error("the plugin inherited ngmym's environment")
	}

	chainPEM, _ := os.ReadFile(e.certFile(c.ID, "fullchain.pem"))
	block, rest := pem.Decode(chainPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.VerifyHostname("anything.wild.example.com") != nil || leaf.PublicKeyAlgorithm != x509.RSA {
		t.Errorf("wildcard certificate: %v, names %v, key %v", err, leaf.DNSNames, leaf.PublicKeyAlgorithm)
	}
	if next, _ := pem.Decode(rest); next == nil {
		t.Error("fullchain.pem holds no intermediate certificate")
	}
	if err := e.st.DeleteDNSCredential(ctx, cred.ID); !errors.Is(err, store.ErrInUse) {
		t.Errorf("delete of a credential in use: %v", err)
	}

	// A failing renewal keeps the certificate files, records the plugin's
	// output and schedules a retry about an hour out; the next failure
	// doubles it.
	os.WriteFile(failFlag, nil, 0o600)
	before := *c.Fingerprint
	for attempt, wantBackoff := range []time.Duration{time.Hour, 2 * time.Hour} {
		if err := e.m.Renew(ctx, c.ID); err != nil {
			t.Fatal(err)
		}
		c = e.wait(c.ID, "failed", func(c store.Certificate) bool { return c.Status == "error" && c.Failures == attempt+1 })
		retryIn := time.Until(time.Unix(*c.RenewAfter, 0))
		if c.LastError == nil || !strings.Contains(*c.LastError, "simulated provider failure") || *c.Fingerprint != before ||
			retryIn < wantBackoff-time.Minute || retryIn > wantBackoff+time.Minute {
			t.Errorf("attempt %d: error %v, retry in %v (want about %v)", attempt+1, c.LastError, retryIn, wantBackoff)
		}
	}
	if now, _ := os.ReadFile(e.certFile(c.ID, "fullchain.pem")); !bytes.Equal(chainPEM, now) {
		t.Error("a failed renewal changed the certificate on disk")
	}
	// Recovery clears the failure state.
	os.Remove(failFlag)
	e.m.Renew(ctx, c.ID)
	c = e.wait(c.ID, "valid again", func(c store.Certificate) bool { return c.Status == "valid" && *c.Fingerprint != before })
	if c.Failures != 0 || c.LastError != nil {
		t.Errorf("failure state not cleared: %+v", c)
	}
}

// A CA that requires external account binding (as ZeroSSL and most
// commercial CAs do) only accepts accounts that present the key.
func TestUserDefinedCAWithExternalAccountBinding(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	cred, _, _ := e.addCredential("hook")
	e.addCA("no-eab", false)
	e.addCA("with-eab", true)
	if ca, _ := e.st.ACMECAByName(ctx, "with-eab"); bytes.Contains(ca.EABHMACEnc, []byte(eabHMAC)) || !ca.HasEAB {
		t.Fatalf("EAB key stored in clear or missing: %+v", ca)
	}

	req := Request{Name: "a", Domains: []string{"eab.example.com"}, Email: "admin@example.com", Challenge: "dns-01",
		DNSCredentialID: &cred.ID, KeyType: "ec256", Directory: "no-eab"}
	c, err := e.m.Create(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	c = e.wait(c.ID, "failed", func(c store.Certificate) bool { return c.Status == "error" })
	if !strings.Contains(strings.ToLower(*c.LastError), "external") {
		t.Errorf("expected the CA to demand external account binding, got: %s", *c.LastError)
	}

	req.Directory = "with-eab"
	c, err = e.m.Create(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	c = e.wait(c.ID, "valid", func(c store.Certificate) bool { return c.Status == "valid" })
	if c.Directory != "with-eab" {
		t.Errorf("certificate CA: %q", c.Directory)
	}
}

func TestCAValidationAndBuiltins(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, _ := secrets.Load(filepath.Join(t.TempDir(), "master.key"))
	m := New(st, box, nil, Options{}, quiet)

	cas, _ := st.ListACMECAs(ctx)
	if len(cas) != 2 || cas[0].Name != "letsencrypt" || !cas[0].Builtin || !strings.Contains(cas[1].DirectoryURL, "staging") {
		t.Fatalf("built-in CAs: %+v", cas)
	}
	if err := st.DeleteACMECA(ctx, cas[0].ID); !errors.Is(err, store.ErrInUse) {
		t.Errorf("a built-in CA was deletable: %v", err)
	}
	good := CAInput{Name: "zerossl", Label: "ZeroSSL", DirectoryURL: "https://acme.zerossl.com/v2/DV90", EABKid: "k", EABHMAC: "aGVsbG8"}
	if _, err := m.CreateCA(ctx, good); err != nil {
		t.Fatalf("create CA: %v", err)
	}
	if _, err := m.CreateCA(ctx, good); !errors.Is(err, store.ErrConflict) {
		t.Errorf("duplicate CA name: %v", err)
	}
	for name, mutate := range map[string]func(*CAInput){
		"bad name":     func(c *CAInput) { c.Name = "Zero SSL" },
		"http url":     func(c *CAInput) { c.DirectoryURL = "http://acme.example/dir" },
		"not a url":    func(c *CAInput) { c.DirectoryURL = "acme.example" },
		"half an EAB":  func(c *CAInput) { c.EABHMAC = "" },
		"bad ca_cert":  func(c *CAInput) { c.CACert = "not pem" },
		"empty label":  func(c *CAInput) { c.Label = "" },
		"name is path": func(c *CAInput) { c.Name = "../x" },
	} {
		c := good
		c.Name = "other"
		mutate(&c)
		if _, err := m.CreateCA(ctx, c); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: expected ErrBadRequest, got %v", name, err)
		}
	}
}
