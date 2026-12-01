package npmimport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mycollablab/ngmym/internal/acme"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
)

// npmSchema follows NPM's own migrations (backend/migrations): the column
// set of a current 2.x database. The stream table uses the column name of
// the newest version; the importer also accepts the older "forward_ip".
const npmSchema = `
CREATE TABLE proxy_host (id INTEGER PRIMARY KEY, created_on TEXT, modified_on TEXT, owner_user_id INTEGER, is_deleted INTEGER DEFAULT 0,
  domain_names TEXT, forward_host TEXT, forward_port INTEGER, access_list_id INTEGER DEFAULT 0, certificate_id INTEGER DEFAULT 0,
  ssl_forced INTEGER DEFAULT 0, caching_enabled INTEGER DEFAULT 0, block_exploits INTEGER DEFAULT 0, advanced_config TEXT DEFAULT '',
  meta TEXT, allow_websocket_upgrade INTEGER DEFAULT 0, http2_support INTEGER DEFAULT 0, forward_scheme TEXT DEFAULT 'http',
  enabled INTEGER DEFAULT 1, locations TEXT, hsts_enabled INTEGER DEFAULT 0, hsts_subdomains INTEGER DEFAULT 0);
CREATE TABLE redirection_host (id INTEGER PRIMARY KEY, is_deleted INTEGER DEFAULT 0, domain_names TEXT, forward_domain_name TEXT,
  preserve_path INTEGER DEFAULT 0, certificate_id INTEGER DEFAULT 0, ssl_forced INTEGER DEFAULT 0, block_exploits INTEGER DEFAULT 0,
  advanced_config TEXT DEFAULT '', meta TEXT, http2_support INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1,
  hsts_enabled INTEGER DEFAULT 0, hsts_subdomains INTEGER DEFAULT 0, forward_scheme TEXT DEFAULT '$scheme', forward_http_code INTEGER DEFAULT 302);
CREATE TABLE dead_host (id INTEGER PRIMARY KEY, is_deleted INTEGER DEFAULT 0, domain_names TEXT, certificate_id INTEGER DEFAULT 0,
  ssl_forced INTEGER DEFAULT 0, advanced_config TEXT DEFAULT '', meta TEXT, http2_support INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1);
CREATE TABLE stream (id INTEGER PRIMARY KEY, is_deleted INTEGER DEFAULT 0, incoming_port INTEGER, forwarding_host TEXT, forwarding_port INTEGER,
  tcp_forwarding INTEGER DEFAULT 0, udp_forwarding INTEGER DEFAULT 0, meta TEXT, enabled INTEGER DEFAULT 1, certificate_id INTEGER DEFAULT 0);
CREATE TABLE access_list (id INTEGER PRIMARY KEY, is_deleted INTEGER DEFAULT 0, name TEXT, meta TEXT, satisfy_any INTEGER DEFAULT 0, pass_auth INTEGER DEFAULT 1);
CREATE TABLE access_list_auth (id INTEGER PRIMARY KEY, access_list_id INTEGER, username TEXT, password TEXT, meta TEXT);
CREATE TABLE access_list_client (id INTEGER PRIMARY KEY, access_list_id INTEGER, address TEXT, directive TEXT, meta TEXT);
CREATE TABLE certificate (id INTEGER PRIMARY KEY, is_deleted INTEGER DEFAULT 0, provider TEXT, nice_name TEXT DEFAULT '', domain_names TEXT, expires_on TEXT, meta TEXT);
`

const npmData = `
INSERT INTO access_list (id, name, satisfy_any, pass_auth) VALUES (1, 'Staff', 1, 0), (2, 'Deleted list', 0, 1), (3, 'Broken', 0, 1);
UPDATE access_list SET is_deleted = 1 WHERE id = 2;
INSERT INTO access_list_auth (access_list_id, username, password) VALUES (1, 'alice', 'plain-text-in-npm'), (3, 'bad:name', 'x');
INSERT INTO access_list_client (access_list_id, address, directive) VALUES (1, '192.168.1.0/24', 'allow'), (1, 'all', 'deny');

INSERT INTO certificate (id, provider, nice_name, domain_names) VALUES
  (1, 'letsencrypt', 'app.example.com', '["app.example.com"]'),
  (2, 'other', 'Wildcard', '["*.corp.example.com"]'),
  (3, 'letsencrypt', 'files-missing.example.com', '["files-missing.example.com"]');

INSERT INTO proxy_host (id, domain_names, forward_scheme, forward_host, forward_port, access_list_id, certificate_id, ssl_forced, hsts_enabled,
    http2_support, allow_websocket_upgrade, block_exploits, caching_enabled, advanced_config, locations, enabled) VALUES
  (1, '["app.example.com","www.app.example.com"]', 'http', '10.0.0.5', 8080, 1, 1, 1, 1, 1, 1, 1, 0, 'client_max_body_size 50m;',
      '[{"path":"/api","forward_scheme":"http","forward_host":"10.0.0.6","forward_port":9000,"advanced_config":""},{"path":"/legacy","forward_scheme":"http","forward_host":"10.0.0.7/app","forward_port":80}]', 1),
  (2, '["plain.example.com"]', 'https', 'backend.internal', 8443, 0, 0, 0, 0, 0, 0, 0, 1, '', NULL, 0),
  (3, '["nocert.example.com"]', 'http', '10.0.0.8', 80, 0, 3, 1, 1, 1, 0, 0, 0, '', '[]', 1),
  (4, '["evil.example.com; } server {"]', 'http', '10.0.0.9', 80, 0, 0, 0, 0, 0, 0, 0, 0, '', '[]', 1),
  (5, '["protected-by-broken.example.com"]', 'http', '10.0.0.9', 80, 3, 0, 0, 0, 0, 0, 0, 0, '', '[]', 1),
  (6, '["deleted.example.com"]', 'http', '10.0.0.9', 80, 0, 0, 0, 0, 0, 0, 0, 0, '', '[]', 1),
  (7, '["app.example.com"]', 'http', '10.0.0.10', 80, 0, 0, 0, 0, 0, 0, 0, 0, '', '[]', 1);
UPDATE proxy_host SET is_deleted = 1 WHERE id = 6;

INSERT INTO redirection_host (id, domain_names, forward_domain_name, preserve_path, forward_scheme, forward_http_code) VALUES
  (1, '["old.example.com"]', 'new.example.com', 1, '$scheme', 301),
  (2, '["multi.example.com"]', 'new.example.com', 0, 'https', 300);
INSERT INTO dead_host (id, domain_names, certificate_id) VALUES (1, '["gone.example.com"]', 2);
INSERT INTO stream (id, incoming_port, forwarding_host, forwarding_port, tcp_forwarding, udp_forwarding) VALUES
  (1, 5432, 'db.internal', 5432, 1, 0), (2, 443, '10.0.0.1', 443, 1, 0), (3, 5353, '10.0.0.53', 53, 1, 1);
`

func writeCert(t *testing.T, dir string, names ...string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(filepath.Join(dir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func TestImport(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	npmDB := filepath.Join(dir, "database.sqlite")
	db, err := sql.Open("sqlite", npmDB)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{npmSchema, npmData} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	before, _ := os.ReadFile(npmDB)
	writeCert(t, filepath.Join(dir, "letsencrypt", "live", "npm-1"), "app.example.com")
	writeCert(t, filepath.Join(dir, "custom_ssl", "npm-2"), "*.corp.example.com")

	st, err := store.Open(ctx, filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// A host that already exists in ngmym: the importer must not take its domain.
	if _, err := st.SaveDeadHost(ctx, store.DeadHost{Enabled: true, Domains: []string{"plain.example.com"}}); err != nil {
		t.Fatal(err)
	}
	certsDir := filepath.Join(dir, "ngmym", "certs")
	os.MkdirAll(certsDir, 0o750)

	rep, err := Run(ctx, st, Options{NPMDatabase: npmDB, LetsEncryptDir: filepath.Join(dir, "letsencrypt"),
		CustomSSLDir: filepath.Join(dir, "custom_ssl"), CertsDir: certsDir, ReservedPorts: []int{80, 443}})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	rep.Print(&out)
	t.Log("\n" + out.String())

	want := map[string]int{"access lists": 1, "certificates": 2, "proxy hosts": 2, "redirection hosts": 2, "404 hosts": 1, "streams": 2}
	for k, n := range want {
		if rep.Imported[k] != n {
			t.Errorf("imported %s: %d, want %d", k, rep.Imported[k], n)
		}
	}
	if after, _ := os.ReadFile(npmDB); string(after) != string(before) {
		t.Error("the NPM database was modified")
	}

	cfg, err := st.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Access list: NPM's clear-text password became a hash.
	a := cfg.AccessLists[0]
	if a.Name != "Staff" || !a.SatisfyAny || a.PassAuthUpstream || len(a.Rules) != 2 || a.Rules[0].CIDR != "192.168.1.0/24" ||
		len(a.Users) != 1 || !strings.HasPrefix(a.Users[0].PasswordCrypt, "$6$") || strings.Contains(a.Users[0].PasswordCrypt, "plain-text") {
		t.Errorf("access list: %+v", a)
	}
	certs, _ := st.ListCertificates(ctx)
	if len(certs) != 2 || certs[0].Source != "custom" || certs[0].Status != "valid" || certs[0].RenewAfter != nil {
		t.Errorf("certificates: %+v", certs)
	}
	if fi, err := os.Stat(filepath.Join(certsDir, fmt.Sprint(certs[0].ID), "privkey.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("imported key file: %v %v", fi, err)
	}

	byDomain := map[string]store.ProxyHost{}
	for _, h := range cfg.ProxyHosts {
		byDomain[h.Domains[0]] = h
	}
	app := byDomain["app.example.com"]
	if len(app.Domains) != 2 || app.Upstreams[0].Host != "10.0.0.5" || app.Upstreams[0].Port != 8080 || app.CertificateID == nil || *app.CertificateID != certs[0].ID ||
		!app.SSLForced || !app.HSTS || !app.HTTP2 || !app.Websockets || !app.BlockExploits || app.AccessListID == nil || *app.AccessListID != a.ID ||
		app.AdvancedConfig != "client_max_body_size 50m;" || len(app.Locations) != 1 || app.Locations[0].Match != "/api" || app.Locations[0].ForwardPort != 9000 {
		t.Errorf("proxy host app.example.com: %+v", app)
	}
	// The host whose certificate files were missing is imported, without TLS options.
	nocert := byDomain["nocert.example.com"]
	if nocert.ID == 0 || nocert.CertificateID != nil || nocert.SSLForced || nocert.HSTS {
		t.Errorf("host with a missing certificate: %+v", nocert)
	}
	for _, d := range []string{"plain.example.com", "protected-by-broken.example.com", "deleted.example.com"} {
		if _, ok := byDomain[d]; ok {
			t.Errorf("%s should not have been imported as a proxy host", d)
		}
	}
	if len(cfg.ProxyHosts) != 2 {
		t.Errorf("%d proxy hosts imported, want 2", len(cfg.ProxyHosts))
	}

	red := map[string]store.RedirectionHost{}
	for _, r := range cfg.Redirections {
		red[r.Domains[0]] = r
	}
	if r := red["old.example.com"]; r.ForwardScheme != "auto" || r.ForwardDomain != "new.example.com" || r.HTTPCode != 301 || !r.PreservePath {
		t.Errorf("redirection: %+v", r)
	}
	if r := red["multi.example.com"]; r.HTTPCode != 302 || r.ForwardScheme != "https" {
		t.Errorf("redirection with an unsupported code: %+v", r)
	}
	var gone store.DeadHost
	for _, d := range cfg.DeadHosts {
		if d.Domains[0] == "gone.example.com" {
			gone = d
		}
	}
	if gone.CertificateID == nil || *gone.CertificateID != certs[1].ID {
		t.Errorf("404 host: %+v", gone)
	}
	if len(cfg.Streams) != 2 || cfg.Streams[0].ListenPort != 5353 || !cfg.Streams[0].UDP || cfg.Streams[1].ForwardHost != "db.internal" {
		t.Errorf("streams: %+v", cfg.Streams)
	}

	// Everything left out is explained.
	report := out.String()
	for _, want := range []string{
		`access list "Broken"`,                   // invalid username
		"files-missing.example.com",              // certificate files not found
		"evil.example.com",                       // injection attempt in a domain
		"protected-by-broken.example.com",        // would have been imported open
		"plain.example.com",                      // domain already in use in ngmym
		"stream on port 443",                     // reserved port
		`custom location "/legacy" was left out`, // forward host with a path
		"will not renew it",                      // Let's Encrypt certificate
		"has custom nginx configuration",         // advanced config
		"imported as 302",                        // unsupported redirect code
	} {
		if !strings.Contains(report, want) {
			t.Errorf("the report does not mention %q", want)
		}
	}
	// The second app.example.com (NPM id 7) clashes with the first.
	if n := strings.Count(report, "proxy host app.example.com:"); n != 1 {
		t.Errorf("duplicate domain inside the NPM data reported %d times, want 1", n)
	}

	// What was imported renders to an nginx configuration.
	files, err := nginx.Render(nginx.Params{ConfDir: filepath.Join(dir, "ngmym"), RunDir: "/run/ngmym", LogDir: "/var/log/nginx",
		ProbeAddr: "127.0.0.1:8182", HTTPPort: 80, HTTPSPort: 443}, cfg)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	host := string(files[fmt.Sprintf("hosts/proxy_%d.conf", app.ID)])
	for _, want := range []string{"listen 443 ssl http2;", "satisfy any;", "allow 192.168.1.0/24;", "deny all;", "auth_basic_user_file", "client_max_body_size 50m;", "location /api {"} {
		if !strings.Contains(host, want) {
			t.Errorf("rendered host lacks %q", want)
		}
	}

	// Importing twice does not duplicate anything: every domain and port is taken.
	rep2, err := Run(ctx, st, Options{NPMDatabase: npmDB, CertsDir: certsDir, ReservedPorts: []int{80, 443}})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Imported["proxy hosts"]+rep2.Imported["redirection hosts"]+rep2.Imported["404 hosts"]+rep2.Imported["streams"] != 0 {
		t.Errorf("a second import created hosts again: %v", rep2.Imported)
	}
}

func TestNotAnNPMDatabase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, _ := store.Open(ctx, filepath.Join(dir, "config.db"))
	defer st.Close()
	other := filepath.Join(dir, "other.sqlite")
	db, _ := sql.Open("sqlite", other)
	db.Exec("CREATE TABLE something (id INTEGER)")
	db.Close()
	if _, err := Run(ctx, st, Options{NPMDatabase: other}); err == nil || !strings.Contains(err.Error(), "does not look like") {
		t.Errorf("a foreign database was accepted: %v", err)
	}
	if _, err := Run(ctx, st, Options{NPMDatabase: filepath.Join(dir, "missing.sqlite")}); err == nil {
		t.Error("a missing file was accepted")
	}
}

// writeCertValid writes a certificate with the given validity, of the kind
// certbot leaves in live/npm-N.
func writeCertValid(t *testing.T, dir string, notBefore, notAfter time.Time, names ...string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(filepath.Join(dir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// Let's Encrypt certificates and the AWS credentials for DNS validation are
// taken over so that ngmym renews them, expired or not.
func TestImportTakesOverLetsEncrypt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	npmDB := filepath.Join(dir, "database.sqlite")
	db, err := sql.Open("sqlite", npmDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(npmSchema); err != nil {
		t.Fatal(err)
	}
	ini := func(id, secret string) string {
		return fmt.Sprintf("[default]\naws_access_key_id=%s\naws_secret_access_key=%s", id, secret)
	}
	meta := func(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }
	email := "ops@example.com"
	rows := []struct {
		id      int
		domains string
		meta    string
	}{
		// 1: HTTP validation, still valid.
		{1, `["app.example.com"]`, meta(map[string]any{"letsencrypt_email": email, "dns_challenge": false})},
		// 2 and 3: wildcard through Route 53 with the same AWS key; 2 has expired.
		{2, `["*.example.com"]`, meta(map[string]any{"letsencrypt_email": email, "dns_challenge": true, "dns_provider": "route53", "dns_provider_credentials": ini("AKIAEXAMPLEKEY000001", "secret-one")})},
		{3, `["*.lab.example.com","lab.example.com"]`, meta(map[string]any{"letsencrypt_email": email, "dns_challenge": true, "dns_provider": "route53", "dns_provider_credentials": " [default]\r\n aws_access_key_id = AKIAEXAMPLEKEY000001 \r\n aws_secret_access_key = \"secret-one\"\r\n"})},
		// 4: another AWS key, credentials only in certbot's file, and no certificate files at all.
		{4, `["*.other.example.com"]`, meta(map[string]any{"letsencrypt_email": email, "dns_challenge": true, "dns_provider": "route53"})},
		// 5: a DNS provider ngmym has no plugin for.
		{5, `["*.cf.example.com"]`, meta(map[string]any{"letsencrypt_email": email, "dns_challenge": true, "dns_provider": "cloudflare", "dns_provider_credentials": "dns_cloudflare_api_token=x"})},
		// 6: deleted in NPM.
		{6, `["gone.example.com"]`, meta(map[string]any{"letsencrypt_email": email})},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO certificate (id, provider, domain_names, meta, is_deleted) VALUES (?, 'letsencrypt', ?, ?, ?)`, r.id, r.domains, r.meta, r.id == 6); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO proxy_host (id, domain_names, forward_host, forward_port, certificate_id, ssl_forced) VALUES
		(1, '["www.example.com"]', '10.0.0.5', 80, 2, 1), (2, '["x.cf.example.com"]', '10.0.0.5', 80, 5, 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	le := filepath.Join(dir, "letsencrypt")
	now := time.Now()
	writeCertValid(t, filepath.Join(le, "live", "npm-1"), now.Add(-30*24*time.Hour), now.Add(60*24*time.Hour), "app.example.com")
	writeCertValid(t, filepath.Join(le, "live", "npm-2"), now.Add(-300*24*time.Hour), now.Add(-210*24*time.Hour), "*.example.com")
	writeCertValid(t, filepath.Join(le, "live", "npm-3"), now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour), "*.lab.example.com", "lab.example.com")
	writeCertValid(t, filepath.Join(le, "live", "npm-5"), now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour), "*.cf.example.com")
	os.MkdirAll(filepath.Join(le, "credentials"), 0o700)
	os.WriteFile(filepath.Join(le, "credentials", "credentials-4"), []byte(ini("AKIAEXAMPLEKEY000002", "secret-two")), 0o600)

	st, err := store.Open(ctx, filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	certsDir := filepath.Join(dir, "ngmym", "certs")
	os.MkdirAll(certsDir, 0o750)
	box, err := secrets.Load(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	mgr := acme.New(st, box, nil, acme.Options{CertsDir: certsDir}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	opt := Options{NPMDatabase: npmDB, LetsEncryptDir: le, CertsDir: certsDir, ACME: mgr, ReservedPorts: []int{80, 443}}
	rep, err := Run(ctx, st, opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Imported["certificates"] != 5 || rep.Imported["DNS credentials"] != 2 {
		t.Fatalf("imported: %v\nskipped: %v\nnotes: %v", rep.Imported, rep.Skipped, rep.Notes)
	}
	certs, _ := st.ListCertificates(ctx)
	by := map[string]store.Certificate{}
	for _, c := range certs {
		by[c.Domains[0]] = c
	}
	if len(certs) != 5 || by["gone.example.com"].ID != 0 {
		t.Fatalf("certificates: %d (a certificate deleted in NPM must not come over)", len(certs))
	}
	// Managed by ngmym, with the right kind of validation.
	app, wild, lab, other, cf := by["app.example.com"], by["*.example.com"], by["*.lab.example.com"], by["*.other.example.com"], by["*.cf.example.com"]
	if app.Source != "acme" || app.Challenge != "http-01" || app.DNSCredentialID != nil || app.Status != "valid" {
		t.Errorf("HTTP-validated certificate: %+v", app)
	}
	for _, c := range []store.Certificate{wild, lab, other} {
		if c.Source != "acme" || c.Challenge != "dns-01" || c.DNSCredentialID == nil || c.KeyType != "ec256" {
			t.Errorf("DNS-validated certificate %v: source=%s challenge=%s credential=%v key=%s", c.Domains, c.Source, c.Challenge, c.DNSCredentialID, c.KeyType)
		}
	}
	if *wild.DNSCredentialID != *lab.DNSCredentialID || *wild.DNSCredentialID == *other.DNSCredentialID {
		t.Errorf("one credential per AWS key: wild=%d lab=%d other=%d", *wild.DNSCredentialID, *lab.DNSCredentialID, *other.DNSCredentialID)
	}
	// The secrets arrived, and this installation's key opens them.
	for id, want := range map[int64][2]string{*wild.DNSCredentialID: {"AKIAEXAMPLEKEY000001", "secret-one"}, *other.DNSCredentialID: {"AKIAEXAMPLEKEY000002", "secret-two"}} {
		got, err := mgr.DNSCredentialConfig(ctx, id)
		if err != nil || got["access_key_id"] != want[0] || got["secret_access_key"] != want[1] {
			t.Errorf("credential %d: %v (key id %q)", id, err, got["access_key_id"])
		}
	}
	creds, _ := st.ListDNSCredentials(ctx)
	for _, c := range creds {
		if c.Provider != "route53" || strings.Contains(c.Name, "secret") || !strings.Contains(c.Name, "0001") && !strings.Contains(c.Name, "0002") {
			t.Errorf("credential name %q, provider %s", c.Name, c.Provider)
		}
	}
	// Renewal: an expired certificate is due at once, a fresh one later, one without files is requested anew.
	due, _ := st.CertificatesDue(ctx)
	pending, _ := st.CertificatesInterrupted(ctx)
	if len(due) != 1 || due[0].ID != wild.ID {
		t.Errorf("due for renewal now: %d certificates, want only the expired wildcard", len(due))
	}
	if len(pending) != 1 || pending[0].ID != other.ID || other.Status != "pending" {
		t.Errorf("to be requested anew: %d, want the one whose files were missing (status %s)", len(pending), other.Status)
	}
	if lab.RenewAfter == nil || *lab.RenewAfter <= now.Unix() || *lab.RenewAfter >= *lab.NotAfter {
		t.Errorf("a fresh certificate is renewed later, before it expires: %v", lab.RenewAfter)
	}
	// The files are where nginx reads them; the expired one too, so its hosts keep answering on HTTPS.
	for _, c := range []store.Certificate{app, wild, lab} {
		for _, f := range []string{"fullchain.pem", "privkey.pem"} {
			if _, err := os.Stat(filepath.Join(certsDir, fmt.Sprint(c.ID), f)); err != nil {
				t.Errorf("certificate %v: %v", c.Domains, err)
			}
		}
	}
	if fi, err := os.Stat(filepath.Join(certsDir, fmt.Sprint(wild.ID), "privkey.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("private key mode: %v %v", fi, err)
	}
	// A provider without a plugin: carried over as an uploaded certificate, and said so.
	if cf.Source != "custom" {
		t.Errorf("certificate of an unsupported DNS provider: source %s", cf.Source)
	}
	notes := strings.Join(rep.Notes, "\n")
	for _, want := range []string{`"cloudflare"`, "expired on", "requests it anew", "Route 53"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the report does not mention %q:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "secret-one") || strings.Contains(notes, "AKIAEXAMPLEKEY000001") {
		t.Error("the report shows credentials")
	}
	// Hosts use the certificates they had.
	hosts, _ := st.ListProxyHosts(ctx)
	for _, h := range hosts {
		want := map[string]int64{"www.example.com": wild.ID, "x.cf.example.com": cf.ID}[h.Domains[0]]
		if h.CertificateID == nil || *h.CertificateID != want || !h.SSLForced {
			t.Errorf("host %v: certificate %v, want %d", h.Domains, h.CertificateID, want)
		}
	}
	// A second run adds nothing.
	rep2, err := Run(ctx, st, opt)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := st.ListCertificates(ctx)
	creds2, _ := st.ListDNSCredentials(ctx)
	if len(after) != 5 || len(creds2) != 2 || rep2.Imported["certificates"] != 0 || rep2.Imported["DNS credentials"] != 0 {
		t.Errorf("second run: %d certificates, %d credentials, imported %v", len(after), len(creds2), rep2.Imported)
	}
}
