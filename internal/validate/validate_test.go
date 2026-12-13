package validate

import (
	"strings"
	"testing"

	"github.com/mycollablab/ngmym/internal/store"
)

func TestDomain(t *testing.T) {
	good := map[string]string{
		"Example.COM":      "example.com",
		" a.b.example.com": "a.b.example.com",
		"*.example.com":    "*.example.com",
		"bücher.example":   "xn--bcher-kva.example",
		"example.com.":     "example.com",
		"localhost":        "localhost",
	}
	for in, want := range good {
		if got, err := Domain(in); err != nil || got != want {
			t.Errorf("Domain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "*", "a.*.example.com", "*.*.example.com", "exa mple.com", "example.com;", "a..b.com",
		"-a.example.com", "example.com/x", "example.com{", "nodots", "$host.example.com"} {
		if got, err := Domain(bad); err == nil {
			t.Errorf("Domain(%q) accepted as %q", bad, got)
		}
	}
}

func TestInjectionAttemptsAreRejected(t *testing.T) {
	for _, bad := range []string{"/a b", "/a;", "/a{", "/a}", "/a\n", `/a"`, "/a'", "~ ^/a b", "foo /a", "relative", "/a#x", `/a\`} {
		if err := LocationMatch(bad); err == nil {
			t.Errorf("LocationMatch(%q) accepted", bad)
		}
	}
	for _, good := range []string{"/api", "= /exact", "~ ^/img/.*\\.png$", "~* \\.(jpg|gif)$", "^~ /static/", "@fallback"} {
		if err := LocationMatch(good); err != nil {
			t.Errorf("LocationMatch(%q): %v", good, err)
		}
	}
	for _, bad := range []string{"", "X Y", "X:Y", "X;", "X\n", "X{"} {
		if err := HeaderName(bad); err == nil {
			t.Errorf("HeaderName(%q) accepted", bad)
		}
	}
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b"} {
		if err := HeaderValue(bad); err == nil {
			t.Errorf("HeaderValue(%q) accepted", bad)
		}
	}
	for _, bad := range []string{"", "a b", "a;b", "a{b", "10.0.0.1;", "host/path", "a:80"} {
		if err := UpstreamHost(bad); err == nil {
			t.Errorf("UpstreamHost(%q) accepted", bad)
		}
	}
	for _, good := range []string{"10.0.0.1", "::1", "2001:db8::1", "backend", "app.internal", "my_service"} {
		if err := UpstreamHost(good); err != nil {
			t.Errorf("UpstreamHost(%q): %v", good, err)
		}
	}
}

func TestAdvancedConfigCannotCloseItsBlock(t *testing.T) {
	for _, good := range []string{
		"", "client_max_body_size 10m;", "location /x { return 200; }",
		`add_header X "}";  # a } in a comment`, "if ($a = '}') { return 403; }",
	} {
		if err := AdvancedConfig(good); err != nil {
			t.Errorf("AdvancedConfig(%q): %v", good, err)
		}
	}
	for _, bad := range []string{
		"} server { listen 81; ", "location /x {", "}", `add_header X "unterminated;`, "a\x00b",
	} {
		if err := AdvancedConfig(bad); err == nil {
			t.Errorf("AdvancedConfig(%q) accepted", bad)
		}
	}
}

func TestProxyHost(t *testing.T) {
	ok := func() store.ProxyHost {
		return store.ProxyHost{Domains: []string{"B.example.com", "a.example.com", "b.example.com"}, ForwardScheme: "http",
			Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80}}}
	}
	h := ok()
	if err := ProxyHost(&h); err != nil {
		t.Fatal(err)
	}
	if len(h.Domains) != 2 || h.Domains[0] != "a.example.com" || h.Upstreams[0].Weight != 1 {
		t.Errorf("not normalized: %+v", h)
	}
	for name, mutate := range map[string]func(*store.ProxyHost){
		"no domain":            func(h *store.ProxyHost) { h.Domains = nil },
		"no upstream":          func(h *store.ProxyHost) { h.Upstreams = nil },
		"bad scheme":           func(h *store.ProxyHost) { h.ForwardScheme = "ftp" },
		"bad port":             func(h *store.ProxyHost) { h.Upstreams[0].Port = 70000 },
		"ssl without cert":     func(h *store.ProxyHost) { h.SSLForced = true },
		"root location":        func(h *store.ProxyHost) { h.Locations = []store.Location{{Match: "/"}} },
		"duplicate location":   func(h *store.ProxyHost) { h.Locations = []store.Location{{Match: "/a"}, {Match: "/a"}} },
		"bad header direction": func(h *store.ProxyHost) { h.Headers = []store.Header{{Direction: "both", Name: "X", Value: "1"}} },
		"location bad host": func(h *store.ProxyHost) {
			h.Locations = []store.Location{{Match: "/a", ForwardScheme: "http", ForwardHost: "x;y", ForwardPort: 80}}
		},
	} {
		h := ok()
		mutate(&h)
		if err := ProxyHost(&h); !Is(err) {
			t.Errorf("%s: expected a validation error, got %v", name, err)
		}
	}
}

func TestRoutingObjects(t *testing.T) {
	r := store.RedirectionHost{Domains: []string{"Old.example.com"}, ForwardScheme: "auto", ForwardDomain: " New.Example.com:8443 ", HTTPCode: 301}
	if err := RedirectionHost(&r); err != nil || r.ForwardDomain != "new.example.com:8443" || r.Domains[0] != "old.example.com" {
		t.Errorf("redirection: %+v %v", r, err)
	}
	for name, mutate := range map[string]func(*store.RedirectionHost){
		"injection":   func(r *store.RedirectionHost) { r.ForwardDomain = "x.com; return 200" },
		"with path":   func(r *store.RedirectionHost) { r.ForwardDomain = "x.com/path" },
		"bad port":    func(r *store.RedirectionHost) { r.ForwardDomain = "x.com:99999" },
		"bad code":    func(r *store.RedirectionHost) { r.HTTPCode = 200 },
		"bad scheme":  func(r *store.RedirectionHost) { r.ForwardScheme = "ftp" },
		"to itself":   func(r *store.RedirectionHost) { r.ForwardDomain = "old.example.com" },
		"single word": func(r *store.RedirectionHost) { r.ForwardDomain = "intranet" },
	} {
		c := store.RedirectionHost{Domains: []string{"old.example.com"}, ForwardScheme: "auto", ForwardDomain: "new.example.com", HTTPCode: 301}
		mutate(&c)
		if err := RedirectionHost(&c); !Is(err) {
			t.Errorf("redirection %s: expected a validation error, got %v", name, err)
		}
	}

	if err := Stream(&store.Stream{ListenPort: 5432, TCP: true, ForwardHost: "db.internal", ForwardPort: 5432}, 80, 443); err != nil {
		t.Errorf("stream: %v", err)
	}
	for name, st := range map[string]store.Stream{
		"reserved port": {ListenPort: 443, TCP: true, ForwardHost: "a", ForwardPort: 1},
		"no protocol":   {ListenPort: 5000, ForwardHost: "a", ForwardPort: 1},
		"bad host":      {ListenPort: 5000, TCP: true, ForwardHost: "a;b", ForwardPort: 1},
		"bad port":      {ListenPort: 0, TCP: true, ForwardHost: "a", ForwardPort: 1},
	} {
		if err := Stream(&st, 80, 443); !Is(err) {
			t.Errorf("stream %s: expected a validation error, got %v", name, err)
		}
	}

	a := store.AccessList{Name: " Staff ", Rules: []store.AccessRule{{Action: "allow", CIDR: "10.1.2.3/8"}, {Action: "deny", CIDR: "all"}, {Action: "allow", CIDR: "2001:db8::1"}},
		Users: []store.AccessUser{{Username: "alice", Password: "secret1"}}}
	if err := AccessList(&a); err != nil || a.Name != "Staff" || a.Rules[0].CIDR != "10.0.0.0/8" {
		t.Errorf("access list: %+v %v", a, err)
	}
	for name, bad := range map[string]store.AccessList{
		"empty":           {Name: "x"},
		"no name":         {Rules: []store.AccessRule{{Action: "allow", CIDR: "all"}}},
		"bad action":      {Name: "x", Rules: []store.AccessRule{{Action: "permit", CIDR: "all"}}},
		"bad cidr":        {Name: "x", Rules: []store.AccessRule{{Action: "allow", CIDR: "10.0.0.0/33"}}},
		"cidr injection":  {Name: "x", Rules: []store.AccessRule{{Action: "allow", CIDR: "all; } server {"}}},
		"colon in user":   {Name: "x", Users: []store.AccessUser{{Username: "a:b", Password: "secret1"}}},
		"newline in user": {Name: "x", Users: []store.AccessUser{{Username: "a\nroot", Password: "secret1"}}},
		"duplicate user":  {Name: "x", Users: []store.AccessUser{{Username: "a", Password: "secret1"}, {Username: "a", Password: "secret2"}}},
		"short password":  {Name: "x", Users: []store.AccessUser{{Username: "a", Password: "123"}}},
	} {
		if err := AccessList(&bad); !Is(err) {
			t.Errorf("access list %s: expected a validation error, got %v", name, err)
		}
	}

	if err := ErrorPage(404, "<h1>gone</h1>"); err != nil {
		t.Errorf("error page: %v", err)
	}
	for _, code := range []int{200, 301, 399, 600} {
		if err := ErrorPage(code, "x"); !Is(err) {
			t.Errorf("error page code %d accepted", code)
		}
	}
	if err := ErrorPage(404, "   "); !Is(err) {
		t.Error("empty error page accepted")
	}
}

// Regression tests for the security review: inputs that nginx -t accepted as
// live configuration outside their intended position.
func TestReviewedInjections(t *testing.T) {
	// A header name starting with a quote let the value close it.
	for _, name := range []string{"'x", "x'y", "X#y", "$x", "`x", "-x", "_x", "x y", "x;"} {
		if err := HeaderName(name); !Is(err) {
			t.Errorf("HeaderName(%q) accepted", name)
		}
	}
	for _, name := range []string{"X-Custom", "x_forwarded_for", "Accept", "X-9"} {
		if err := HeaderName(name); err != nil {
			t.Errorf("HeaderName(%q): %v", name, err)
		}
	}
	h := store.ProxyHost{Domains: []string{"a.example.com"}, ForwardScheme: "http", Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80}},
		Headers: []store.Header{{Direction: "request", Name: "'x", Value: "' y; } location /inj { return 200 ok; #"}}}
	if err := ProxyHost(&h); !Is(err) {
		t.Errorf("the quoted-header-name injection passed validation: %v", err)
	}

	// nginx starts a comment or a quote only at the start of a token. A "#"
	// or quote inside a word must not hide the brace that follows.
	for _, cfg := range []string{
		"set $a b#c; } log_format evil escape=none '* * * * * root id'; server { listen 127.0.0.1:9;",
		"set $a b\"c; } server { listen 81; set $b d\"e;",
		"set $a b'c; } server { listen 81; set $b d'e;",
		"return 200 a#b; }",
	} {
		if err := AdvancedConfig(cfg); !Is(err) {
			t.Errorf("AdvancedConfig accepted a block escape: %q", cfg)
		}
	}
	// Legitimate configuration with the same characters still passes.
	for _, cfg := range []string{
		"set $a b#c;", "rewrite ^/a#b /c;", `add_header X-Note "it's fine";`, "location ~ ^/(a|b)$ { return 204; }",
		"if ($http_x = 'a}b') { return 403; } # trailing comment with }",
		"set $x \"${host}_suffix\";",
	} {
		if err := AdvancedConfig(cfg); err != nil {
			t.Errorf("AdvancedConfig(%q): %v", cfg, err)
		}
	}

	// ngmym's own locations cannot be redefined (it would break every apply).
	for _, m := range []string{"^~ /.well-known/acme-challenge/", "/.well-known/acme-challenge/x", "= /__ngmym_errors/404.html", "/__ngmym_errors"} {
		if err := LocationMatch(m); !Is(err) {
			t.Errorf("LocationMatch(%q) accepted", m)
		}
	}
	if err := LocationMatch("/.well-known/security.txt"); err != nil {
		t.Errorf("an unrelated .well-known path was refused: %v", err)
	}
}

func TestStaticHost(t *testing.T) {
	ok := func() store.ProxyHost {
		return store.ProxyHost{Domains: []string{"parked.example.com"}, Mode: "static", ForwardScheme: "http", Websockets: true,
			Files: []store.StaticFile{{Path: "index.html", Body: "<h1>parked</h1>"}, {Path: "css/site.css", Body: "body{}"}, {Path: "robots.txt", Body: "User-agent: *"}}}
	}
	h := ok()
	if err := ProxyHost(&h); err != nil {
		t.Fatalf("static host without a backend: %v", err)
	}
	if len(h.Upstreams) != 0 || h.Websockets {
		t.Errorf("backend options were kept on a static host: %+v", h)
	}
	for name, mutate := range map[string]func(*store.ProxyHost){
		"no index": func(h *store.ProxyHost) { h.Files = h.Files[1:] },
		"no files": func(h *store.ProxyHost) { h.Files = nil },
		"climbs out": func(h *store.ProxyHost) {
			h.Files = append(h.Files, store.StaticFile{Path: "../../etc/cron.d/x", Body: "x"})
		},
		"absolute":       func(h *store.ProxyHost) { h.Files = append(h.Files, store.StaticFile{Path: "/etc/passwd", Body: "x"}) },
		"hidden file":    func(h *store.ProxyHost) { h.Files = append(h.Files, store.StaticFile{Path: ".htaccess", Body: "x"}) },
		"dot segment":    func(h *store.ProxyHost) { h.Files = append(h.Files, store.StaticFile{Path: "a/./b", Body: "x"}) },
		"double slash":   func(h *store.ProxyHost) { h.Files = append(h.Files, store.StaticFile{Path: "a//b", Body: "x"}) },
		"space":          func(h *store.ProxyHost) { h.Files = append(h.Files, store.StaticFile{Path: "a b.html", Body: "x"}) },
		"nginx syntax":   func(h *store.ProxyHost) { h.Files = append(h.Files, store.StaticFile{Path: "a;}.html", Body: "x"}) },
		"duplicate":      func(h *store.ProxyHost) { h.Files = append(h.Files, store.StaticFile{Path: "index.html", Body: "x"}) },
		"too large":      func(h *store.ProxyHost) { h.Files[0].Body = strings.Repeat("a", 300<<10) },
		"binary":         func(h *store.ProxyHost) { h.Files[0].Body = "a\x00b" },
		"with locations": func(h *store.ProxyHost) { h.Locations = []store.Location{{Match: "/x"}} },
		"unknown mode":   func(h *store.ProxyHost) { h.Mode = "ftp" },
	} {
		h := ok()
		mutate(&h)
		if err := ProxyHost(&h); !Is(err) {
			t.Errorf("static host, %s: expected a validation error, got %v", name, err)
		}
	}
	// A proxy host ignores files sent with it.
	p := store.ProxyHost{Domains: []string{"a.example.com"}, ForwardScheme: "http", Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80}},
		Files: []store.StaticFile{{Path: "index.html", Body: "x"}}}
	if err := ProxyHost(&p); err != nil || p.Mode != "proxy" || p.Files != nil {
		t.Errorf("proxy host: %+v %v", p, err)
	}
}

func TestNginxOptions(t *testing.T) {
	n := func(v int) *int { return &v }
	s := func(v string) *string { return &v }
	yes := true
	good := store.NginxOptions{MaxBodyMB: n(0), ReadTimeoutS: n(300), RateLimitRPS: n(10), RateLimitBurst: n(20), Gzip: &yes}
	if err := NginxOptions(&good, true); err != nil {
		t.Errorf("valid host options refused: %v", err)
	}
	if err := NginxOptions(&good, false); err != nil {
		t.Errorf("valid defaults refused: %v", err)
	}
	for name, c := range map[string]struct {
		o       store.NginxOptions
		perHost bool
	}{
		"negative size":         {store.NginxOptions{MaxBodyMB: n(-1)}, true},
		"zero timeout":          {store.NginxOptions{ReadTimeoutS: n(0)}, true},
		"huge rate":             {store.NginxOptions{RateLimitRPS: n(1 << 30)}, false},
		"unknown balancing":     {store.NginxOptions{LBMethod: s("random; } evil {")}, true},
		"unknown profile":       {store.NginxOptions{TLSProfile: s("old")}, false},
		"profile on a host":     {store.NginxOptions{TLSProfile: s("modern")}, true},
		"hide version on host":  {store.NginxOptions{HideVersion: &yes}, true},
		"balancing in defaults": {store.NginxOptions{LBMethod: s("least_conn")}, false},
		"keepalive in defaults": {store.NginxOptions{UpstreamKeepalive: n(8)}, false},
	} {
		if err := NginxOptions(&c.o, c.perHost); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	d := store.NginxOptions{CacheEpoch: 9}
	NginxOptions(&d, false)
	if d.CacheEpoch != 0 {
		t.Error("defaults kept a cache epoch")
	}
	h := store.ProxyHost{Domains: []string{"a.example.com"}, ForwardScheme: "http", Mode: "proxy",
		Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}, {Host: "10.0.0.2", Port: 80, Weight: 1, Backup: true}},
		Options:   store.NginxOptions{LBMethod: s("ip_hash")}}
	if err := ProxyHost(&h); err == nil {
		t.Error("ip_hash with a backup upstream accepted; nginx refuses that combination")
	}
}

func TestReviewRound2(t *testing.T) {
	for _, d := range []string{"10.0.0.5", "1.2.3.4", "example.123"} {
		if _, err := Domain(d); err == nil {
			t.Errorf("domain %q accepted", d)
		}
	}
	for _, l := range []string{"^~ /", "~ ^/(?<ngmym_host_id>[0-9]+)", "~ ^/(?P<x>a)", "~* (?'x'a)"} {
		if err := LocationMatch(l); err == nil {
			t.Errorf("location %q accepted", l)
		}
	}
	for _, l := range []string{"= /", "^~ /static", "~ ^/(a|b)/"} {
		if err := LocationMatch(l); err != nil {
			t.Errorf("location %q refused: %v", l, err)
		}
	}
	files := []store.StaticFile{{Path: "index.html", Body: "x"}, {Path: "a", Body: "x"}, {Path: "a/b", Body: "x"}}
	if err := staticFiles(files); err == nil {
		t.Error("a path used as both file and directory was accepted")
	}
	h := store.ProxyHost{Domains: []string{"a.example.com"}, ForwardScheme: "http", Mode: "proxy",
		Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1, Backup: true}}}
	if err := ProxyHost(&h); err == nil {
		t.Error("a host whose only upstream is a backup was accepted")
	}
}

func TestTrustedProxies(t *testing.T) {
	str := func(s string) *string { return &s }
	o := store.NginxOptions{RealIPFrom: []string{" 173.245.48.0/20 ", "10.1.2.3", "2400:cb00::/32", "10.1.2.3", "192.168.1.7/24", ""},
		RealIPHeader: str("CF-Connecting-IP")}
	if err := NginxOptions(&o, false); err != nil {
		t.Fatal(err)
	}
	want := []string{"173.245.48.0/20", "10.1.2.3", "2400:cb00::/32", "192.168.1.0/24"}
	if strings.Join(o.RealIPFrom, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", o.RealIPFrom, want)
	}
	for _, bad := range []store.NginxOptions{
		{RealIPFrom: []string{"0.0.0.0/0"}},
		{RealIPFrom: []string{"::/0"}},
		{RealIPFrom: []string{"10.0.0.1; deny all"}},
		{RealIPFrom: []string{"10.0.0.1"}, RealIPHeader: str("X-Evil")},
	} {
		if err := NginxOptions(&bad, false); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	host := store.NginxOptions{RealIPFrom: []string{"10.0.0.1"}}
	if err := NginxOptions(&host, true); err == nil {
		t.Error("trusted proxies accepted per host")
	}
}
