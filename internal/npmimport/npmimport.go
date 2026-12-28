// Package npmimport copies the configuration of an Nginx Proxy Manager
// instance into ngmym: access lists, certificates, proxy hosts, redirection
// hosts, 404 hosts and streams. It reads NPM's SQLite database and, for
// certificates, the files NPM keeps on disk.
//
// Every item goes through the same validation as the API, so nothing reaches
// the nginx configuration that a user could not have entered by hand. An item
// that cannot be imported is reported and skipped; the rest still import.
package npmimport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mycollablab/ngmym/internal/acme"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

type Options struct {
	NPMDatabase    string // NPM's database.sqlite
	LetsEncryptDir string // NPM's /etc/letsencrypt, holding live/npm-<id>/
	CustomSSLDir   string // NPM's /data/custom_ssl, holding npm-<id>/
	CertsDir       string // ngmym's <conf dir>/certs
	// ACME takes over Let's Encrypt certificates and DNS credentials so ngmym
	// renews them. Without it they come over as files ngmym will not renew.
	ACME          *acme.Manager
	ReservedPorts []int // ports a stream may not take
	Out           io.Writer
}

// Report is what happened, for printing.
type Report struct {
	Imported map[string]int // kind -> count
	Skipped  []string       // one line per item left out, with the reason
	Notes    []string       // things the administrator should know or do
}

func (r *Report) skip(format string, a ...any) {
	r.Skipped = append(r.Skipped, fmt.Sprintf(format, a...))
}
func (r *Report) note(format string, a ...any) { r.Notes = append(r.Notes, fmt.Sprintf(format, a...)) }

// row is one database row by column name. NPM renamed columns over time, so
// values are looked up under every name they have had.
type row map[string]any

func (r row) str(names ...string) string {
	for _, n := range names {
		switch v := r[n].(type) {
		case string:
			return v
		case []byte:
			return string(v)
		case int64:
			return strconv.FormatInt(v, 10)
		}
	}
	return ""
}

func (r row) num(names ...string) int64 {
	for _, n := range names {
		switch v := r[n].(type) {
		case int64:
			return v
		case float64:
			return int64(v)
		case bool:
			if v {
				return 1
			}
			return 0
		case string:
			if i, err := strconv.ParseInt(v, 10, 64); err == nil {
				return i
			}
		case []byte:
			if i, err := strconv.ParseInt(string(v), 10, 64); err == nil {
				return i
			}
		}
	}
	return 0
}

func (r row) flag(names ...string) bool { return r.num(names...) != 0 }

// has reports whether the column exists at all (older NPM versions lack some).
func (r row) has(name string) bool { _, ok := r[name]; return ok }

// list decodes a JSON array of strings, which is how NPM stores domain names.
func (r row) list(name string) []string {
	var out []string
	json.Unmarshal([]byte(r.str(name)), &out)
	return out
}

func query(ctx context.Context, db *sql.DB, table string) ([]row, error) {
	rows, err := db.QueryContext(ctx, "SELECT * FROM "+table+" WHERE is_deleted = 0 ORDER BY id")
	if err != nil {
		// A table that does not exist in this NPM version is simply empty.
		if strings.Contains(err.Error(), "no such table") {
			return nil, nil
		}
		// access_list_auth and access_list_client have no is_deleted column.
		if strings.Contains(err.Error(), "no such column") {
			rows, err = db.QueryContext(ctx, "SELECT * FROM "+table+" ORDER BY id")
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", table, err)
		}
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []row
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		r := row{}
		for i, c := range cols {
			r[c] = vals[i]
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Run imports into st. It does not touch nginx: apply the configuration
// afterwards (the server does so when it starts, or on request).
func Run(ctx context.Context, st *store.Store, opt Options) (*Report, error) {
	rep := &Report{Imported: map[string]int{}}
	if _, err := os.Stat(opt.NPMDatabase); err != nil {
		return nil, fmt.Errorf("NPM database: %w", err)
	}
	// Read-only and immutable: the file is never written, even if NPM is
	// still running next to it.
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(opt.NPMDatabase)+"?mode=ro&immutable=1")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM proxy_host").Scan(&n); err != nil {
		return nil, fmt.Errorf("%s does not look like an Nginx Proxy Manager database: %w", opt.NPMDatabase, err)
	}

	im := &importer{ctx: ctx, st: st, opt: opt, rep: rep, db: db, lists: map[int64]int64{}, certs: map[int64]int64{}, creds: map[string]int64{}}
	for _, step := range []func() error{im.accessLists, im.certificates, im.proxyHosts, im.redirections, im.deadHosts, im.streams} {
		if err := step(); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

type importer struct {
	ctx   context.Context
	st    *store.Store
	opt   Options
	rep   *Report
	db    *sql.DB
	lists map[int64]int64  // NPM access list id -> ngmym id
	certs map[int64]int64  // NPM certificate id -> ngmym id
	creds map[string]int64 // AWS access key id -> ngmym DNS credential id
}

func (im *importer) accessLists() error {
	lists, err := query(im.ctx, im.db, "access_list")
	if err != nil {
		return err
	}
	users, err := query(im.ctx, im.db, "access_list_auth")
	if err != nil {
		return err
	}
	clients, err := query(im.ctx, im.db, "access_list_client")
	if err != nil {
		return err
	}
	existing, err := im.st.ListAccessLists(im.ctx)
	if err != nil {
		return err
	}
	taken := map[string]bool{}
	for _, a := range existing {
		taken[a.Name] = true
	}
	for _, l := range lists {
		id := l.num("id")
		a := store.AccessList{
			Name:       l.str("name"),
			SatisfyAny: l.flag("satisfy_any", "satify_any"), // NPM's column was misspelled until 2.2
			// NPM's default is to pass the login on; older versions always did.
			PassAuthUpstream: !l.has("pass_auth") || l.flag("pass_auth"),
		}
		for _, c := range clients {
			if c.num("access_list_id") == id {
				a.Rules = append(a.Rules, store.AccessRule{Action: c.str("directive"), CIDR: c.str("address")})
			}
		}
		for _, u := range users {
			if u.num("access_list_id") != id {
				continue
			}
			// NPM keeps these passwords in clear text; ngmym stores a hash.
			pw := u.str("password")
			hash, err := auth.CryptSHA512(pw)
			if err != nil {
				return err
			}
			a.Users = append(a.Users, store.AccessUser{Username: u.str("username"), PasswordCrypt: hash})
		}
		for base, n := a.Name, 2; taken[a.Name]; n++ {
			a.Name = fmt.Sprintf("%s (imported %d)", base, n)
		}
		if err := validate.AccessList(&a); err != nil {
			im.rep.skip("access list %q: %v", l.str("name"), err)
			continue
		}
		saved, err := im.st.SaveAccessList(im.ctx, a)
		if err != nil {
			im.rep.skip("access list %q: %v", l.str("name"), err)
			continue
		}
		taken[a.Name] = true
		im.lists[id] = saved.ID
		im.rep.Imported["access lists"]++
	}
	return nil
}

// certificates brings NPM's certificates over.
//
// A Let's Encrypt certificate becomes a certificate ngmym manages: same
// domains, same kind of validation, and for DNS validation through Route 53
// the AWS credentials NPM held. Its current files are taken over so hosts
// keep serving it, and ngmym renews it when due; one that has already expired
// is renewed as soon as ngmym runs. NPM's own Let's Encrypt account is not
// needed for that: ngmym registers its own with the same email address.
//
// An uploaded ("other") certificate, and a Let's Encrypt certificate ngmym
// cannot renew itself (a DNS provider it has no plugin for), come over as
// uploaded certificates: served as they are, not renewed.
func (im *importer) certificates() error {
	certs, err := query(im.ctx, im.db, "certificate")
	if err != nil {
		return err
	}
	existing, err := im.st.ListCertificates(im.ctx)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if c.flag("is_deleted") {
			continue
		}
		id := c.num("id")
		domains, derr := validate.Domains(c.list("domain_names"))
		name := c.str("nice_name")
		if name == "" {
			name = strings.Join(c.list("domain_names"), ", ")
		}
		// A second run of the importer must not make everything twice.
		if derr == nil {
			if have := sameDomains(existing, domains); have != 0 {
				im.certs[id] = have
				im.rep.skip("certificate %q: ngmym already has a certificate for these names; it is used", name)
				continue
			}
		}
		letsEncrypt := c.str("provider") == "letsencrypt"
		var dir, base, rel string
		switch {
		case letsEncrypt && im.opt.LetsEncryptDir != "":
			base, rel = im.opt.LetsEncryptDir, filepath.Join("live", fmt.Sprintf("npm-%d", id))
		case !letsEncrypt && im.opt.CustomSSLDir != "":
			base, rel = im.opt.CustomSSLDir, fmt.Sprintf("npm-%d", id)
		}
		var chain, key []byte
		if base != "" {
			dir = filepath.Join(base, rel)
			// Inside the given directory only: certbot's live/ files are
			// symlinks into archive/, which is fine, but a link out of the
			// folder (to a host key, say) is not followed.
			chain, _ = readInside(base, filepath.Join(rel, "fullchain.pem"))
			key, _ = readInside(base, filepath.Join(rel, "privkey.pem"))
		}
		haveFiles := len(chain) > 0 && len(key) > 0

		if letsEncrypt && im.opt.ACME != nil && derr == nil {
			if im.adopt(c, id, name, domains, chain, key) {
				continue
			}
		}
		// As an uploaded certificate.
		if !haveFiles {
			if dir == "" {
				im.rep.skip("certificate %q: no directory given to read its files from; hosts using it are imported without TLS", name)
			} else {
				im.rep.skip("certificate %q: fullchain.pem and privkey.pem were not found in %s; hosts using it are imported without TLS", name, dir)
			}
			continue
		}
		saved, err := acme.StoreCustomCertificate(im.ctx, im.st, im.opt.CertsDir, name, chain, key)
		if err != nil {
			im.rep.skip("certificate %q: %v; hosts using it are imported without TLS", name, strings.TrimPrefix(err.Error(), acme.ErrBadRequest.Error()+": "))
			continue
		}
		im.certs[id] = saved.ID
		im.rep.Imported["certificates"]++
		if letsEncrypt && saved.NotAfter != nil {
			im.rep.note("certificate %q was issued by Let's Encrypt through NPM and expires on %s. ngmym serves it as is but will not renew it: request a new one in ngmym before then and switch its hosts over.",
				name, time.Unix(*saved.NotAfter, 0).UTC().Format("2006-01-02"))
		}
	}
	return nil
}

// sameDomains returns the id of a certificate for exactly these names, or 0.
func sameDomains(certs []store.Certificate, domains []string) int64 {
	want := append([]string(nil), domains...)
	sort.Strings(want)
	for _, c := range certs {
		have := append([]string(nil), c.Domains...)
		sort.Strings(have)
		if strings.Join(have, " ") == strings.Join(want, " ") {
			return c.ID
		}
	}
	return 0
}

// adopt makes a Let's Encrypt certificate one that ngmym manages and renews.
// It reports false when that is not possible, so the caller can fall back to
// carrying the files over as they are.
func (im *importer) adopt(c row, npmID int64, name string, domains []string, chain, key []byte) bool {
	var meta struct {
		Email       string `json:"letsencrypt_email"`
		DNS         bool   `json:"dns_challenge"`
		Provider    string `json:"dns_provider"`
		Credentials string `json:"dns_provider_credentials"`
	}
	json.Unmarshal([]byte(c.str("meta")), &meta)
	email, err := validate.Email(strings.TrimSpace(meta.Email))
	if err != nil {
		im.rep.note("certificate %q: NPM holds no usable email address for Let's Encrypt, so ngmym cannot renew it; it is carried over as it is", name)
		return false
	}
	req := acme.AdoptRequest{Request: acme.Request{Name: name, Domains: domains, Email: email, Directory: "letsencrypt", Challenge: "http-01"}, Chain: chain, Key: key}
	if meta.DNS {
		if meta.Provider != "route53" {
			im.rep.note("certificate %q is validated through the DNS provider %q, for which ngmym has no built-in plugin. It is carried over as it is and not renewed: add a DNS plugin for that provider (see deploy/plugins/README.md) and request it anew.", name, meta.Provider)
			return false
		}
		text := meta.Credentials
		if strings.TrimSpace(text) == "" && im.opt.LetsEncryptDir != "" {
			// certbot's copy of the same credentials.
			if b, err := os.ReadFile(filepath.Join(im.opt.LetsEncryptDir, "credentials", fmt.Sprintf("credentials-%d", npmID))); err == nil {
				text = string(b)
			}
		}
		credID, err := im.route53(text)
		if err != nil {
			im.rep.note("certificate %q: its AWS credentials could not be taken over (%v), so ngmym cannot renew it; it is carried over as it is", name, err)
			return false
		}
		req.Challenge, req.DNSCredentialID = "dns-01", &credID
	}
	saved, withFiles, err := im.opt.ACME.Adopt(im.ctx, req)
	if err != nil {
		im.rep.note("certificate %q could not be taken over for renewal (%s); it is carried over as it is", name, oneLine(err))
		return false
	}
	im.certs[npmID] = saved.ID
	im.rep.Imported["certificates"]++
	how := "by HTTP validation, which needs these names to point at this server"
	if meta.DNS {
		how = "by DNS validation through Route 53, which works from any server"
	}
	switch {
	case !withFiles:
		im.rep.note("certificate %q: its files were not available, so ngmym requests it anew when it starts, %s.", name, how)
	case saved.NotAfter != nil && time.Unix(*saved.NotAfter, 0).Before(time.Now()):
		im.rep.note("certificate %q expired on %s. Its hosts serve the expired certificate until ngmym has renewed it, which it tries as soon as it starts, %s.",
			name, time.Unix(*saved.NotAfter, 0).UTC().Format("2006-01-02"), how)
	case saved.NotAfter != nil:
		im.rep.note("certificate %q is valid until %s; ngmym renews it before then, %s.", name, time.Unix(*saved.NotAfter, 0).UTC().Format("2006-01-02"), how)
	}
	return true
}

// route53 stores the AWS credentials NPM kept for certbot's Route 53 plugin
// (an INI file with aws_access_key_id and aws_secret_access_key) as an ngmym
// DNS credential, once per access key, and returns its id.
func (im *importer) route53(ini string) (int64, error) {
	values := map[string]string{}
	for _, line := range strings.Split(ini, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' || line[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	keyID, secret := values["aws_access_key_id"], values["aws_secret_access_key"]
	if keyID == "" || secret == "" {
		return 0, errors.New("no aws_access_key_id and aws_secret_access_key found")
	}
	if values["aws_session_token"] != "" {
		return 0, errors.New("they are temporary credentials with a session token, which expire")
	}
	if id, ok := im.creds[keyID]; ok {
		return id, nil
	}
	// The name shows which key it is without showing the key.
	tail := keyID
	if len(tail) > 4 {
		tail = tail[len(tail)-4:]
	}
	name := "AWS Route 53 (from NPM, key ending " + tail + ")"
	if have, err := im.st.ListDNSCredentials(im.ctx); err == nil {
		for _, c := range have {
			if c.Name == name && c.Provider == "route53" {
				im.creds[keyID] = c.ID
				return c.ID, nil
			}
		}
	}
	cred, err := im.opt.ACME.CreateDNSCredential(im.ctx, name, "route53", map[string]string{"access_key_id": keyID, "secret_access_key": secret})
	if err != nil {
		return 0, err
	}
	im.creds[keyID] = cred.ID
	im.rep.Imported["DNS credentials"]++
	return cred.ID, nil
}

// cert maps an NPM certificate id; TLS-only options are dropped with it.
func (im *importer) cert(r row, what string) *int64 {
	id := r.num("certificate_id")
	if id == 0 {
		return nil
	}
	if mapped, ok := im.certs[id]; ok {
		return &mapped
	}
	im.rep.note("%s: its certificate was not imported, so it answers on HTTP only until you assign one", what)
	return nil
}

func (im *importer) advanced(r row, what string) string {
	cfg := strings.TrimSpace(r.str("advanced_config"))
	if cfg != "" {
		im.rep.note("%s has custom nginx configuration, copied as is. Check it: paths and includes that existed inside NPM's container may not exist here.", what)
	}
	return cfg
}

func (im *importer) proxyHosts() error {
	hosts, err := query(im.ctx, im.db, "proxy_host")
	if err != nil {
		return err
	}
	for _, r := range hosts {
		domains := r.list("domain_names")
		what := "proxy host " + strings.Join(domains, ", ")
		h := store.ProxyHost{
			Enabled:       !r.has("enabled") || r.flag("enabled"),
			Domains:       domains,
			ForwardScheme: r.str("forward_scheme"),
			Upstreams:     []store.Upstream{{Host: r.str("forward_host", "forward_ip"), Port: int(r.num("forward_port")), Weight: 1}},
			Websockets:    r.flag("allow_websocket_upgrade"),
			BlockExploits: r.flag("block_exploits"),
			Caching:       r.flag("caching_enabled"),
			HTTP2:         r.flag("http2_support"),
			Analytics:     true,
			ErrorPages:    true,
		}
		if h.ForwardScheme == "" {
			h.ForwardScheme = "http"
		}
		if h.CertificateID = im.cert(r, what); h.CertificateID != nil {
			h.SSLForced, h.HSTS, h.HSTSSubdomains = r.flag("ssl_forced"), r.flag("hsts_enabled"), r.flag("hsts_subdomains")
		}
		if id := r.num("access_list_id"); id != 0 {
			if mapped, ok := im.lists[id]; ok {
				h.AccessListID = &mapped
			} else {
				// Importing it open would expose what NPM protected.
				im.rep.skip("%s: its access list could not be imported, and importing the host without it would leave it open", what)
				continue
			}
		}
		h.AdvancedConfig = im.advanced(r, what)

		var locs []struct {
			Path           string `json:"path"`
			ForwardScheme  string `json:"forward_scheme"`
			ForwardHost    string `json:"forward_host"`
			ForwardPort    any    `json:"forward_port"`
			AdvancedConfig string `json:"advanced_config"`
		}
		json.Unmarshal([]byte(r.str("locations")), &locs)
		for _, l := range locs {
			port, _ := strconv.Atoi(fmt.Sprint(l.ForwardPort))
			loc := store.Location{Match: l.Path, ForwardScheme: l.ForwardScheme, ForwardHost: l.ForwardHost, ForwardPort: port,
				AdvancedConfig: strings.TrimSpace(l.AdvancedConfig), Headers: []store.Header{}}
			// NPM lets the forward host carry a path ("backend/app"); ngmym
			// forwards to a host and port only.
			if strings.Contains(loc.ForwardHost, "/") || l.Path == "/" {
				im.rep.note("%s: custom location %q was left out (%s); add it by hand if still needed", what, l.Path,
					map[bool]string{true: "it overrides the root, which is the host itself", false: "its target includes a path"}[l.Path == "/"])
				continue
			}
			h.Locations = append(h.Locations, loc)
		}
		if err := validate.ProxyHost(&h); err != nil {
			im.rep.skip("%s: %v", what, err)
			continue
		}
		if _, err := im.st.CreateProxyHost(im.ctx, h); err != nil {
			im.rep.skip("%s: %v", what, oneLine(err))
			continue
		}
		im.rep.Imported["proxy hosts"]++
	}
	return nil
}

func (im *importer) redirections() error {
	hosts, err := query(im.ctx, im.db, "redirection_host")
	if err != nil {
		return err
	}
	for _, r := range hosts {
		domains := r.list("domain_names")
		what := "redirection " + strings.Join(domains, ", ")
		h := store.RedirectionHost{
			Enabled:       !r.has("enabled") || r.flag("enabled"),
			Domains:       domains,
			ForwardScheme: r.str("forward_scheme"),
			ForwardDomain: r.str("forward_domain_name"),
			HTTPCode:      int(r.num("forward_http_code")),
			PreservePath:  r.flag("preserve_path"),
		}
		if h.ForwardScheme == "" || h.ForwardScheme == "$scheme" {
			h.ForwardScheme = "auto"
		}
		switch h.HTTPCode {
		case 301, 302, 307, 308:
		case 0:
			h.HTTPCode = 302 // NPM's default before the column existed
		default:
			im.rep.note("%s used status %d, which is not a redirect ngmym offers; imported as 302", what, h.HTTPCode)
			h.HTTPCode = 302
		}
		h.CertificateID = im.cert(r, what)
		h.AdvancedConfig = im.advanced(r, what)
		if err := validate.RedirectionHost(&h); err != nil {
			im.rep.skip("%s: %v", what, err)
			continue
		}
		if _, err := im.st.SaveRedirectionHost(im.ctx, h); err != nil {
			im.rep.skip("%s: %v", what, oneLine(err))
			continue
		}
		im.rep.Imported["redirection hosts"]++
	}
	return nil
}

func (im *importer) deadHosts() error {
	hosts, err := query(im.ctx, im.db, "dead_host")
	if err != nil {
		return err
	}
	for _, r := range hosts {
		domains := r.list("domain_names")
		what := "404 host " + strings.Join(domains, ", ")
		h := store.DeadHost{Enabled: !r.has("enabled") || r.flag("enabled"), Domains: domains, CertificateID: im.cert(r, what)}
		if strings.TrimSpace(r.str("advanced_config")) != "" {
			im.rep.note("%s had custom nginx configuration, which ngmym's 404 hosts do not take; it was left out", what)
		}
		if err := validate.DeadHost(&h); err != nil {
			im.rep.skip("%s: %v", what, err)
			continue
		}
		if _, err := im.st.SaveDeadHost(im.ctx, h); err != nil {
			im.rep.skip("%s: %v", what, oneLine(err))
			continue
		}
		im.rep.Imported["404 hosts"]++
	}
	return nil
}

func (im *importer) streams() error {
	streams, err := query(im.ctx, im.db, "stream")
	if err != nil {
		return err
	}
	for _, r := range streams {
		s := store.Stream{
			Enabled:     !r.has("enabled") || r.flag("enabled"),
			ListenPort:  int(r.num("incoming_port")),
			TCP:         r.flag("tcp_forwarding"),
			UDP:         r.flag("udp_forwarding"),
			ForwardHost: r.str("forwarding_host", "forward_ip"),
			ForwardPort: int(r.num("forwarding_port")),
		}
		what := fmt.Sprintf("stream on port %d", s.ListenPort)
		if r.num("certificate_id") != 0 {
			im.rep.note("%s terminated TLS in NPM; ngmym forwards it as plain TCP, so the backend must speak TLS itself", what)
		}
		if err := validate.Stream(&s, im.opt.ReservedPorts...); err != nil {
			im.rep.skip("%s: %v", what, err)
			continue
		}
		if _, err := im.st.SaveStream(im.ctx, s); err != nil {
			if errors.Is(err, store.ErrConflict) {
				err = errors.New("the port is already taken by another stream")
			}
			im.rep.skip("%s: %v", what, err)
			continue
		}
		im.rep.Imported["streams"]++
	}
	return nil
}

func oneLine(err error) string { return strings.ReplaceAll(err.Error(), "\n", ": ") }

// Print writes the report in a fixed order.
func (r *Report) Print(w io.Writer) {
	kinds := make([]string, 0, len(r.Imported))
	for k := range r.Imported {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	fmt.Fprintln(w, "Imported:")
	if len(kinds) == 0 {
		fmt.Fprintln(w, "  nothing")
	}
	for _, k := range kinds {
		fmt.Fprintf(w, "  %-18s %d\n", k, r.Imported[k])
	}
	if len(r.Skipped) > 0 {
		fmt.Fprintf(w, "\nNot imported (%d):\n", len(r.Skipped))
		for _, s := range r.Skipped {
			fmt.Fprintln(w, "  - "+s)
		}
	}
	if len(r.Notes) > 0 {
		fmt.Fprintf(w, "\nTo check (%d):\n", len(r.Notes))
		for _, s := range r.Notes {
			fmt.Fprintln(w, "  - "+s)
		}
	}
}

// readInside reads a file below base without leaving it, symlinks included.
func readInside(base, rel string) ([]byte, error) {
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}
