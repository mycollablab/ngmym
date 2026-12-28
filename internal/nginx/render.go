// Package nginx renders the managed configuration and applies it safely:
// render a generation, test, swap, reload, verify, and roll back on failure.
package nginx

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/mycollablab/ngmym/internal/nginx/conftok"
	"github.com/mycollablab/ngmym/internal/store"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"join":     strings.Join,
	"quote":    quote,
	"indent":   indent,
	"hostport": hostport,
	"loc":      func(h hostData, target string, headers []store.Header) locData { return locData{h, target, headers} },
	"target":   func(h hostData, l store.Location) string { return h.locationTarget(l) },
}).ParseFS(templateFS, "templates/*.tmpl"))

// Params are the host facts the rendered configuration depends on.
type Params struct {
	ConfDir           string // e.g. /etc/nginx/ngmym
	RunDir            string // e.g. /run/ngmym
	LogDir            string // per-host file logs
	CacheDir          string
	ProbeAddr         string // e.g. 127.0.0.1:8182
	ProbeListen       string // listen address of the probe server; default ProbeAddr
	IPv6              bool   // also listen on [::]
	HTTP2Directive    bool   // nginx >= 1.25.1: "http2 on;" instead of "listen ... http2"
	ACMEDefaultServer bool   // ngmym owns the :80 default_server
	HTTPPort          int    // 80 unless the host needs unprivileged ports
	HTTPSPort         int    // 443 likewise
	// WorkerGID, when positive, is the group of the nginx worker processes.
	// Files that workers (not only the master) read are handed to it:
	// htpasswd files and error pages.
	WorkerGID int
	// AdminUpstream is ngmym's own listen address, the target of the admin
	// interface's server block. AdminDefaultServer makes that block the
	// default for its port, so the interface answers on any address or name
	// that reaches the machine; it is off where another server already
	// claims the default.
	AdminUpstream string
	// NoAnalytics: analytics are off, so nginx must not log to ngmym's socket.
	NoAnalytics        bool
	AdminDefaultServer bool
	// AdminIPs are this machine's addresses, listed as names of the admin
	// server so access by address works even when it is not the default.
	AdminIPs []string
	// Key proves to ngmym that a request on one of its sockets, or a line
	// on its log socket, comes from nginx: the sockets are open to the
	// whole nginx worker group, which other software (PHP, CGI) may share.
	// It is only in files the workers cannot read. "" sends none.
	Key string
}

// AdminCertDir is where the admin interface's self-signed certificate lives.
func (p Params) AdminCertDir() string { return filepath.Join(p.ConfDir, "certs", "admin") }

func (p Params) Live() string { return filepath.Join(p.ConfDir, "live") }

// Syslog is the access_log target every managed server uses: ngmym's log
// socket, or "off" when analytics are off (nobody listens there then).
func (p Params) Syslog() string {
	if p.NoAnalytics {
		return "off"
	}
	return "syslog:server=unix:" + filepath.Join(p.RunDir, "access.sock") + ",facility=local7,severity=info,tag=ngmym,nohostname ngmym_json"
}

// HTTPSRedirect is the target of the plain-HTTP redirect server.
func (p Params) HTTPSRedirect() string {
	if p.HTTPSPort == 443 {
		return "https://$host$request_uri"
	}
	return "https://$host:" + strconv.Itoa(p.HTTPSPort) + "$request_uri"
}

// Files maps a path relative to the generation directory to its content.
type Files map[string][]byte

// workerReadable reports whether nginx worker processes read the file at
// request time (as opposed to the master reading it at load time).
func workerReadable(name string) bool {
	return strings.HasPrefix(name, "errors/") || strings.HasPrefix(name, "access/") || strings.HasPrefix(name, "static/")
}

// tlsData is what the shared listen/TLS template blocks need.
type tlsData struct {
	P       Params
	TLS     bool
	CertDir string
	HTTP2   bool
	// Server-wide options every managed server follows.
	Protocols   string // ssl_protocols value
	HideVersion bool
}

// global fills in the server-wide options.
func (t tlsData) global(d store.NginxOptions) tlsData {
	t.Protocols = "TLSv1.2 TLSv1.3"
	if d.TLSProfile != nil && *d.TLSProfile == "modern" {
		t.Protocols = "TLSv1.3"
	}
	t.HideVersion = d.HideVersion != nil && *d.HideVersion
	return t
}

func (p Params) tls(certID *int64, http2 bool) tlsData {
	d := tlsData{P: p, HTTP2: http2}
	if certID != nil {
		d.CertDir = filepath.Join(p.ConfDir, "certs", strconv.FormatInt(*certID, 10))
		d.TLS = fileExists(filepath.Join(d.CertDir, "fullchain.pem")) && fileExists(filepath.Join(d.CertDir, "privkey.pem"))
	}
	return d
}

type hostData struct {
	tlsData
	Host   store.ProxyHost
	Access *store.AccessList  // nil when the host is open to everyone
	Opt    store.NginxOptions // the host's options merged over the defaults
	// Secret signs bot challenge cookies (store.Config.BotSecret).
	Secret string
	// raw holds the directive names the host's custom configuration sets.
	// A typed option is left out when the custom configuration sets the
	// same directive: nginx refuses a directive given twice, and what an
	// administrator wrote by hand wins.
	raw map[string]bool
}

// rawDirectives lists the directive names used in a host's custom
// configuration, in its server block and in its locations.
func rawDirectives(h store.ProxyHost) map[string]bool {
	out := map[string]bool{}
	add := func(src string) {
		dirs, err := conftok.Parse(src)
		if err != nil {
			return
		}
		for _, d := range dirs {
			out[d.Name] = true
		}
	}
	add(h.AdvancedConfig)
	for _, l := range h.Locations {
		add(l.AdvancedConfig)
	}
	return out
}

// optionLines collects option directives, skipping those the custom
// configuration already sets.
func (h hostData) optionLines(indent string) (*strings.Builder, func(format string, a ...any)) {
	var b strings.Builder
	return &b, func(format string, a ...any) {
		name, _, _ := strings.Cut(strings.TrimSuffix(format, ";"), " ")
		if name != "add_header" && h.raw[name] {
			return
		}
		fmt.Fprintf(&b, indent+format+"\n", a...)
	}
}

func on(b *bool) bool { return b != nil && *b }

// Collect reports whether this host's requests go to ngmym's analytics.
func (h hostData) Collect() bool { return h.Host.Analytics && !h.P.NoAnalytics }

// zone is the name of this host's rate limit zone.
func (h hostData) zone() string { return "ngmym_rl_" + strconv.FormatInt(h.Host.ID, 10) }

// HTTPOptions are directives that must sit beside the server block, at http
// level: the rate limit zone.
func (h hostData) HTTPOptions() string {
	if o := h.Opt; o.RateLimitRPS != nil && *o.RateLimitRPS > 0 {
		return fmt.Sprintf("limit_req_zone $binary_remote_addr zone=%s:10m rate=%dr/s;\n", h.zone(), *o.RateLimitRPS)
	}
	return ""
}

// ServerOptions are the option directives of the server block.
func (h hostData) ServerOptions() string {
	b, line := h.optionLines("    ")
	o := h.Opt
	if h.HideVersion {
		line("server_tokens off;")
	}
	if o.MaxBodyMB != nil {
		if *o.MaxBodyMB == 0 {
			line("client_max_body_size 0;")
		} else {
			line("client_max_body_size %dm;", *o.MaxBodyMB)
		}
	}
	if o.ClientTimeoutS != nil {
		line("keepalive_timeout %ds;", *o.ClientTimeoutS)
		line("send_timeout %ds;", *o.ClientTimeoutS)
	}
	if o.Gzip != nil {
		if *o.Gzip {
			line("gzip on;")
			line("gzip_vary on;")
			line("gzip_proxied any;")
			line("gzip_comp_level 5;")
			if o.GzipMinBytes != nil {
				line("gzip_min_length %d;", *o.GzipMinBytes)
			} else {
				line("gzip_min_length 1024;")
			}
			line("gzip_types text/plain text/css text/xml text/javascript application/javascript application/json application/xml application/rss+xml application/atom+xml image/svg+xml;")
		} else {
			line("gzip off;")
		}
	}
	if o.RateLimitRPS != nil && *o.RateLimitRPS > 0 {
		burst := 0
		if o.RateLimitBurst != nil {
			burst = *o.RateLimitBurst
		}
		if burst > 0 {
			line("limit_req zone=%s burst=%d nodelay;", h.zone(), burst)
		} else {
			line("limit_req zone=%s;", h.zone())
		}
		line("limit_req_status 429;")
	}
	return strings.TrimRight(b.String(), "\n")
}

// LocationOptions are the option directives of a proxying or static
// location. Response headers go here, not in the server block: nginx drops
// inherited add_header lines in any location that adds a header of its own.
func (h hostData) LocationOptions() string {
	b, line := h.optionLines("        ")
	o := h.Opt
	if !h.Static() {
		if o.ConnectTimeoutS != nil {
			line("proxy_connect_timeout %ds;", *o.ConnectTimeoutS)
		}
		if o.ReadTimeoutS != nil {
			line("proxy_read_timeout %ds;", *o.ReadTimeoutS)
			line("proxy_send_timeout %ds;", *o.ReadTimeoutS)
		}
		if o.Buffering != nil && !*o.Buffering {
			line("proxy_buffering off;")
			line("proxy_request_buffering off;")
		}
		if h.Host.Caching {
			// The epoch is part of the key: raising it leaves every older
			// entry unreachable, which is how a purge works without
			// touching nginx's cache files.
			line("proxy_cache_key \"$scheme$host$request_uri#%d\";", h.Host.Options.CacheEpoch)
			// On unless turned off: otherwise a page made for a signed-in
			// visitor could be stored and shown to someone else.
			if o.CacheSkipLoggedIn == nil || *o.CacheSkipLoggedIn {
				line("proxy_cache_bypass $http_authorization $http_cookie;")
				line("proxy_no_cache $http_authorization $http_cookie;")
			}
		}
	}
	if on(o.SecurityHeaders) {
		line("add_header X-Content-Type-Options \"nosniff\" always;")
		line("add_header X-Frame-Options \"SAMEORIGIN\" always;")
		line("add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;")
	}
	return strings.TrimRight(b.String(), "\n")
}

// CacheMinutes is how long a cached response is served.
func (h hostData) CacheMinutes() int {
	if m := h.Opt.CacheMinutes; m != nil {
		return *m
	}
	return 10
}

// UpstreamOptions are the balancing directives of the upstream block.
func (h hostData) UpstreamOptions() string {
	var b strings.Builder
	o := h.Host.Options
	if o.LBMethod != nil && *o.LBMethod != "round_robin" {
		fmt.Fprintf(&b, "    %s;\n", *o.LBMethod)
	}
	if o.UpstreamKeepalive != nil && *o.UpstreamKeepalive > 0 {
		fmt.Fprintf(&b, "    keepalive %d;\n", *o.UpstreamKeepalive)
	}
	return strings.TrimRight(b.String(), "\n")
}

type locData struct {
	hostData
	Target  string
	Headers []store.Header
}

// Static: the host serves its own files instead of a backend.
func (h hostData) Static() bool { return h.Host.Mode == "static" }

// StaticRoot is the directory those files are rendered into.
func (h hostData) StaticRoot() string {
	return filepath.Join(h.P.Live(), "static", strconv.FormatInt(h.Host.ID, 10))
}

func (h hostData) UpstreamBlock() string {
	// One backend needs no upstream block, unless an option lives there.
	if len(h.Host.Upstreams) > 1 || (len(h.Host.Upstreams) == 1 && h.UpstreamOptions() != "") {
		return "ngmym_proxy_" + strconv.FormatInt(h.Host.ID, 10)
	}
	return ""
}

func (h hostData) Target() string {
	if name := h.UpstreamBlock(); name != "" {
		return h.Host.ForwardScheme + "://" + name
	}
	if len(h.Host.Upstreams) == 0 {
		return ""
	}
	u := h.Host.Upstreams[0]
	return h.Host.ForwardScheme + "://" + hostport(u.Host, u.Port)
}

func (h hostData) locationTarget(l store.Location) string {
	if l.ForwardHost == "" {
		return h.Target()
	}
	return l.ForwardScheme + "://" + hostport(l.ForwardHost, l.ForwardPort)
}

// RedirectServer is true when plain HTTP gets its own server that only
// redirects to HTTPS (and still answers ACME challenges).
func (h hostData) RedirectServer() bool { return h.TLS && h.Host.SSLForced }

// AccessRules are the allow/deny lines. When the list has rules and does not
// end in a catch-all, everyone else is denied: a list of allowed networks
// means "only these".
func (h hostData) AccessRules() []store.AccessRule {
	if h.Access == nil || len(h.Access.Rules) == 0 {
		return nil
	}
	rules := h.Access.Rules
	if rules[len(rules)-1].CIDR != "all" {
		rules = append(rules[:len(rules):len(rules)], store.AccessRule{Action: "deny", CIDR: "all"})
	}
	return rules
}

func (h hostData) AccessFile() string {
	return filepath.Join(h.P.Live(), "access", fmt.Sprintf("al_%d.htpasswd", h.Access.ID))
}

// StripAuth: credentials checked by nginx are not passed to the backend
// unless the list asks for it.
func (h hostData) StripAuth() bool {
	return h.Access != nil && len(h.Access.Users) > 0 && !h.Access.PassAuthUpstream
}

type redirectData struct {
	tlsData
	Host store.RedirectionHost
}

// Target is the URL of the return directive.
func (r redirectData) Target() string {
	scheme := r.Host.ForwardScheme
	if scheme == "auto" {
		scheme = "$scheme"
	}
	t := scheme + "://" + r.Host.ForwardDomain
	if r.Host.PreservePath {
		t += "$request_uri"
	}
	return t
}

type deadData struct {
	tlsData
	Host store.DeadHost
}

// Render produces every file of a generation except probe.conf, which carries
// the generation number and is therefore not part of the content hash.
// Output is deterministic: the same input always yields the same bytes.
func Render(p Params, cfg store.Config) (Files, error) {
	files := Files{}
	exec := func(name, tmpl string, data any) error {
		var b bytes.Buffer
		if err := templates.ExecuteTemplate(&b, tmpl, data); err != nil {
			return fmt.Errorf("render %s: %w", name, err)
		}
		files[name] = b.Bytes()
		return nil
	}

	// Error pages: one file per code, and one snippet every managed server
	// includes. With no custom pages the snippet is empty and nginx's own
	// pages are served.
	pages := append([]store.ErrorPage(nil), cfg.ErrorPages...)
	sort.Slice(pages, func(i, j int) bool { return pages[i].Code < pages[j].Code })
	for _, pg := range pages {
		files[fmt.Sprintf("errors/%d.html", pg.Code)] = []byte(pg.Body)
	}
	if err := exec("errors.conf", "errors.conf.tmpl", struct {
		Live  string
		Pages []store.ErrorPage
	}{p.Live(), pages}); err != nil {
		return nil, err
	}

	// Access lists: an htpasswd file per list that has users.
	lists := map[int64]*store.AccessList{}
	for i := range cfg.AccessLists {
		a := &cfg.AccessLists[i]
		lists[a.ID] = a
		if len(a.Users) == 0 {
			continue
		}
		var b bytes.Buffer
		for _, u := range a.Users {
			fmt.Fprintf(&b, "%s:%s\n", u.Username, u.PasswordCrypt)
		}
		files[fmt.Sprintf("access/al_%d.htpasswd", a.ID)] = b.Bytes()
	}

	caching := false
	hosts := append([]store.ProxyHost(nil), cfg.ProxyHosts...)
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].ID < hosts[j].ID })
	for _, h := range hosts {
		if !h.Enabled {
			continue
		}
		static := h.Mode == "static"
		if (len(h.Upstreams) == 0 && !static) || len(h.Domains) == 0 {
			return nil, fmt.Errorf("proxy host %d has no upstream or no domain", h.ID)
		}
		if static {
			for _, f := range h.Files {
				files[fmt.Sprintf("static/%d/%s", h.ID, f.Path)] = []byte(f.Body)
			}
		}
		d := hostData{tlsData: p.tls(h.CertificateID, h.HTTP2).global(cfg.Defaults), Host: h, Opt: h.Options.Merge(cfg.Defaults), raw: rawDirectives(h), Secret: cfg.BotSecret}
		if h.AccessListID != nil {
			d.Access = lists[*h.AccessListID]
		}
		caching = caching || h.Caching
		if err := exec(fmt.Sprintf("hosts/proxy_%d.conf", h.ID), "proxy_host.conf.tmpl", d); err != nil {
			return nil, err
		}
	}
	for _, h := range cfg.Redirections {
		if !h.Enabled || len(h.Domains) == 0 {
			continue
		}
		if err := exec(fmt.Sprintf("hosts/redirect_%d.conf", h.ID), "redirect_host.conf.tmpl", redirectData{p.tls(h.CertificateID, true).global(cfg.Defaults), h}); err != nil {
			return nil, err
		}
	}
	for _, h := range cfg.DeadHosts {
		if !h.Enabled || len(h.Domains) == 0 {
			continue
		}
		if err := exec(fmt.Sprintf("hosts/dead_%d.conf", h.ID), "dead_host.conf.tmpl", deadData{p.tls(h.CertificateID, true).global(cfg.Defaults), h}); err != nil {
			return nil, err
		}
	}

	// The admin interface. It needs a certificate on disk: an assigned one,
	// or the self-signed one ngmym keeps in certs/admin. Its protection uses
	// the bot lookups of http.conf.
	adminServed := false
	if a := cfg.Admin; a != nil && p.AdminUpstream != "" {
		certDir := p.AdminCertDir()
		if t := p.tls(a.CertificateID, true); t.TLS {
			certDir = t.CertDir
		}
		if fileExists(filepath.Join(certDir, "fullchain.pem")) && fileExists(filepath.Join(certDir, "privkey.pem")) {
			var ips []string
			for _, ip := range p.AdminIPs {
				if ip != a.FQDN {
					ips = append(ips, ip)
				}
			}
			// A name gets a plain-HTTP server for certificate challenges; an
			// address cannot have a certificate issued for it that way.
			if err := exec("hosts/000-admin.conf", "admin_site.conf.tmpl", struct {
				P             Params
				Site          store.AdminSite
				CertDir       string
				IPs           []string
				PlainRedirect bool
				Global        tlsData
				// Allow: the address rules that guard the interface; nil = open.
				Allow    []store.AccessRule
				HTTPConf string
				Protect  adminProtect
			}{p, *a, certDir, ips, net.ParseIP(a.FQDN) == nil, tlsData{}.global(cfg.Defaults), store.AdminRules(*a, cfg.AccessLists), adminHTTP(), adminProtect{}}); err != nil {
				return nil, err
			}
			adminServed = true
		}
	}

	// The MCP service, at its own name (needs its certificate on disk).
	mcpServed := false
	if m := cfg.MCP; m != nil && p.AdminUpstream != "" {
		if t := p.tls(m.CertificateID, true); t.TLS {
			var allow []store.AccessRule
			if m.AccessListID != nil {
				switch l := lists[*m.AccessListID]; {
				case l == nil:
					// The list is gone: fail closed rather than open.
					allow = []store.AccessRule{{Action: "deny", CIDR: "all"}}
				case len(l.Rules) > 0:
					allow = l.Rules
					if allow[len(allow)-1].CIDR != "all" {
						allow = append(allow[:len(allow):len(allow)], store.AccessRule{Action: "deny", CIDR: "all"})
					}
				}
			}
			if err := exec("hosts/001-mcp.conf", "mcp_site.conf.tmpl", struct {
				P                                Params
				Site                             store.MCPSite
				CertDir, Socket                  string
				Global                           tlsData
				Allow                            []store.AccessRule
				Rate, Burst, AuthRate, AuthBurst int
			}{p, *m, t.CertDir, filepath.Join(p.RunDir, "mcp.sock"), tlsData{}.global(cfg.Defaults), allow, 20, 100, adminAuthRate, adminAuthBurst}); err != nil {
				return nil, err
			}
			mcpServed = true
		}
	}

	var streams []store.Stream
	for _, st := range cfg.Streams {
		if st.Enabled {
			streams = append(streams, st)
		}
	}
	if err := exec("stream.conf", "stream.conf.tmpl", struct {
		P       Params
		Streams []store.Stream
	}{p, streams}); err != nil {
		return nil, err
	}

	realIPHeader := "X-Forwarded-For"
	if h := cfg.Defaults.RealIPHeader; h != nil {
		realIPHeader = *h
	}
	bots := ""
	if anyBots(cfg.ProxyHosts) || adminServed || mcpServed {
		bots = botHTTPConf(p.ConfDir)
	}
	if err := exec("http.conf", "http.conf.tmpl", struct {
		Params
		Live         string
		Caching      bool
		HideVersion  bool
		RealIPFrom   []string
		RealIPHeader string
		Bots         string
	}{p, p.Live(), caching, tlsData{}.global(cfg.Defaults).HideVersion, cfg.Defaults.RealIPFrom, realIPHeader, bots}); err != nil {
		return nil, err
	}
	return files, nil
}

func probeConf(p Params, generation int64) ([]byte, error) {
	listen := p.ProbeListen
	if listen == "" {
		listen = p.ProbeAddr
	}
	var b bytes.Buffer
	err := templates.ExecuteTemplate(&b, "probe.conf.tmpl", struct {
		ProbeAddr, Syslog string
		Generation        int64
	}{listen, p.Syslog(), generation})
	return b.Bytes(), err
}

// Hash is the content hash of a generation.
func Hash(files Files) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%d\x00", n, len(files[n]))
		h.Write(files[n])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// quote renders s as a double-quoted nginx string. Variables stay active.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func indent(n int, s string) string {
	pad := strings.Repeat(" ", n)
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = pad + l
		}
	}
	return strings.Join(lines, "\n")
}

func hostport(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port)) // brackets IPv6 literals
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}
