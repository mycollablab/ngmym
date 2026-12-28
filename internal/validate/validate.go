// Package validate checks every user string that ends up in nginx syntax.
// The renderer relies on these rules: anything accepted here is safe to place
// in the position it is validated for.
package validate

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/mycollablab/ngmym/internal/nginx/conftok"
	"github.com/mycollablab/ngmym/internal/store"
)

// Error is a validation failure that is safe to show to the user.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errf(format string, a ...any) error { return &Error{Msg: fmt.Sprintf(format, a...)} }

// Is reports whether err is a validation failure.
func Is(err error) bool {
	var v *Error
	return errors.As(err, &v)
}

// Domain normalizes a server name: IDNA ASCII form, lowercase, wildcard only
// as the leftmost label.
func Domain(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	rest, wildcard := strings.CutPrefix(s, "*.")
	if rest == "" || strings.Contains(rest, "*") {
		return "", errf("invalid domain %q", s)
	}
	ascii, err := idna.Lookup.ToASCII(rest)
	if err != nil || len(ascii) > 253 || !strings.Contains(ascii, ".") && ascii != "localhost" {
		return "", errf("invalid domain %q", s)
	}
	for _, label := range strings.Split(ascii, ".") {
		if !isLabel(label) {
			return "", errf("invalid domain %q", s)
		}
	}
	// An all-digit last label is an address (10.0.0.5), not a name. Hosts
	// are matched by name; the admin interface is what answers by address.
	if last := ascii[strings.LastIndexByte(ascii, '.')+1:]; strings.Trim(last, "0123456789") == "" {
		return "", errf("invalid domain %q: use a host name, not an IP address", s)
	}
	if wildcard {
		return "*." + ascii, nil
	}
	return ascii, nil
}

func isLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ServerName is the name of the admin interface: a host name without a
// wildcard, or an IP address where the machine has no name.
func ServerName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	if strings.HasPrefix(s, "*") {
		return "", errf("the server name cannot be a wildcard")
	}
	return Domain(s)
}

// Domains normalizes, de-duplicates and sorts a list; it must not be empty.
func Domains(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, d := range in {
		n, err := Domain(d)
		if err != nil {
			return nil, err
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errf("at least one domain is required")
	}
	sort.Strings(out)
	return out, nil
}

// UpstreamHost accepts an IP address (v6 without brackets) or a hostname.
func UpstreamHost(s string) error {
	if net.ParseIP(s) != nil {
		return nil
	}
	if s == "" || len(s) > 253 {
		return errf("invalid upstream host %q", s)
	}
	for _, label := range strings.Split(strings.ToLower(s), ".") {
		if !isLabel(label) {
			return errf("invalid upstream host %q", s)
		}
	}
	return nil
}

func Port(p int) error {
	if p < 1 || p > 65535 {
		return errf("invalid port %d", p)
	}
	return nil
}

// HeaderName is rendered unquoted, so it is held to letters, digits, - and _
// starting with a letter or digit. RFC 7230 allows more (' # $ and others),
// but a leading quote or a # would change how nginx reads the directive.
func HeaderName(s string) error {
	if s == "" || len(s) > 128 {
		return errf("invalid header name %q", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !(alnum || i > 0 && (c == '-' || c == '_')) {
			return errf("invalid header name %q: use letters, digits, - and _", s)
		}
	}
	// ngmym sets Host itself; a second one would let a site name a
	// different virtual host on the backend than the one nginx checked.
	if strings.EqualFold(s, "Host") {
		return errf("the Host header is set by ngmym and cannot be changed")
	}
	return nil
}

// HeaderValue is rendered inside double quotes with " and \ escaped, so the
// only things to refuse are control characters. nginx variables ($host and
// so on) are allowed on purpose.
func HeaderValue(s string) error {
	if len(s) > 4096 {
		return errf("header value too long")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\t' || s[i] == 0x7f {
			return errf("header value contains control characters")
		}
	}
	return nil
}

var locationModifiers = map[string]bool{"=": true, "~": true, "~*": true, "^~": true}

// LocationMatch accepts "[modifier] pattern" where the pattern holds no
// whitespace, quotes, braces or semicolons, so it cannot end the directive.
func LocationMatch(s string) error {
	fields := strings.Split(s, " ")
	pattern := fields[len(fields)-1]
	switch {
	case len(fields) > 2, len(fields) == 2 && !locationModifiers[fields[0]]:
		return errf("invalid location %q: expected \"[= | ~ | ~* | ^~] pattern\"", s)
	case pattern == "" || len(pattern) > 1024:
		return errf("invalid location %q", s)
	case len(fields) == 1 && pattern[0] != '/' && pattern[0] != '@':
		return errf("invalid location %q: a prefix location starts with /", s)
	}
	// ngmym's own locations: a second definition would make nginx refuse the
	// whole configuration, for every host.
	for _, reserved := range []string{"/.well-known/acme-challenge", "/__ngmym_errors"} {
		if strings.HasPrefix(pattern, reserved) {
			return errf("location %q is reserved by ngmym", s)
		}
	}
	// "^~ /" and "/" are the same location to nginx, and every host has "/".
	if pattern == "/" && (len(fields) == 1 || fields[0] == "^~") {
		return errf("location %q duplicates the host's main location", s)
	}
	// A named capture becomes an nginx variable, and could overwrite the
	// ones ngmym relies on (the host id written to the access log).
	for _, named := range []string{"(?<", "(?P<", "(?'"} {
		if strings.Contains(pattern, named) {
			return errf("invalid location %q: named captures are not allowed", s)
		}
	}
	for i := 0; i < len(pattern); i++ {
		if c := pattern[i]; c <= 0x20 || c == 0x7f || strings.IndexByte("\"'{};\\#", c) >= 0 && !(c == '\\' && len(fields) == 2) {
			return errf("invalid location %q: character %q is not allowed", s, c)
		}
	}
	return nil
}

// AdvancedConfig is raw nginx configuration: the documented escape hatch,
// reserved for administrators and always gated by nginx -t. Here we make
// sure it cannot leave the block it is placed in. It is read with the same
// tokenizer rules nginx uses (quotes and comments only start a token at a
// token boundary), because a looser reading can be tricked into seeing a
// closing brace as part of a comment or string.
func AdvancedConfig(s string) error {
	if len(s) > 64<<10 {
		return errf("advanced config too long")
	}
	if strings.ContainsRune(s, 0) {
		return errf("advanced config contains a NUL byte")
	}
	if _, err := conftok.Parse(s); err != nil {
		return errf("advanced config is not well formed: %v", err)
	}
	return nil
}

func Email(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != strings.TrimSpace(s) || len(s) > 254 {
		return "", errf("invalid email address")
	}
	return strings.ToLower(a.Address), nil
}

func Password(s string) error {
	if len(s) < 10 {
		return errf("password must be at least 10 characters")
	}
	if len(s) > 1024 {
		return errf("password too long")
	}
	return nil
}

// staticFiles checks the files of a static host. Paths are relative, made
// of plain name characters, and cannot climb out of the host's directory.
func staticFiles(files []store.StaticFile) error {
	if len(files) > 50 {
		return errf("a static host can have at most 50 files")
	}
	seen, hasIndex, total := map[string]bool{}, false, 0
	for _, f := range files {
		if f.Path == "" || len(f.Path) > 200 || seen[f.Path] {
			return errf("invalid or duplicate file path %q", f.Path)
		}
		seen[f.Path] = true
		for _, segment := range strings.Split(f.Path, "/") {
			if segment == "" || segment[0] == '.' {
				return errf("invalid file path %q: no empty parts, and no part may start with a dot", f.Path)
			}
			for i := 0; i < len(segment); i++ {
				c := segment[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
					return errf("invalid file path %q: use letters, digits, . _ - and / only", f.Path)
				}
			}
		}
		if len(f.Body) > 256<<10 || strings.ContainsRune(f.Body, 0) {
			return errf("file %q is larger than 256 KB or is not text", f.Path)
		}
		total += len(f.Body)
		hasIndex = hasIndex || f.Path == "index.html"
	}
	// A path cannot be both a file and a directory.
	for p := range seen {
		for dir := p; ; {
			i := strings.LastIndexByte(dir, '/')
			if i < 0 {
				break
			}
			if dir = dir[:i]; seen[dir] {
				return errf("%q is a file, so %q cannot be inside it", dir, p)
			}
		}
	}
	if !hasIndex {
		return errf("a static host needs a file named index.html")
	}
	if total > 2<<20 {
		return errf("the files of a static host may total at most 2 MB")
	}
	return nil
}

func headers(hs []store.Header) error {
	for _, h := range hs {
		if h.Direction != "request" && h.Direction != "response" {
			return errf("header direction must be request or response")
		}
		if err := HeaderName(h.Name); err != nil {
			return err
		}
		if err := HeaderValue(h.Value); err != nil {
			return err
		}
	}
	return nil
}

// ProxyHost validates and normalizes h in place.
func ProxyHost(h *store.ProxyHost) error {
	var err error
	if h.Domains, err = Domains(h.Domains); err != nil {
		return err
	}
	if h.ForwardScheme != "http" && h.ForwardScheme != "https" {
		return errf("forward_scheme must be http or https")
	}
	switch h.Mode {
	case "", "proxy":
		h.Mode, h.Files = "proxy", nil
		primary := 0
		for _, u := range h.Upstreams {
			if !u.Backup {
				primary++
			}
		}
		if len(h.Upstreams) > 0 && primary == 0 {
			return errf("at least one upstream must not be a backup")
		}
		if len(h.Upstreams) == 0 {
			return errf("at least one upstream is required")
		}
	case "static":
		// Serves its own files; there is no backend.
		h.Upstreams, h.Websockets, h.Caching, h.InterceptErrors = nil, false, false, false
		if len(h.Locations) > 0 {
			return errf("a static host cannot have custom locations")
		}
		if err := staticFiles(h.Files); err != nil {
			return err
		}
	default:
		return errf("mode must be proxy or static")
	}
	for i := range h.Upstreams {
		u := &h.Upstreams[i]
		if err := UpstreamHost(u.Host); err != nil {
			return err
		}
		if err := Port(u.Port); err != nil {
			return err
		}
		if u.Weight == 0 {
			u.Weight = 1
		}
		if u.Weight < 1 || u.Weight > 1000 {
			return errf("upstream weight must be between 1 and 1000")
		}
		if u.MaxFails != nil && (*u.MaxFails < 0 || *u.MaxFails > 1000) ||
			u.FailTimeoutS != nil && (*u.FailTimeoutS < 0 || *u.FailTimeoutS > 86400) {
			return errf("upstream max_fails or fail_timeout_s out of range")
		}
	}
	if err := NginxOptions(&h.Options, true); err != nil {
		return err
	}
	if b := h.Options.Bots; b != nil && b.AutoBan && !h.Analytics {
		return errf("automatic bans learn from this host's requests: turn on \"Record analytics\" for it")
	}
	if m := h.Options.LBMethod; m != nil && *m == "ip_hash" {
		for _, u := range h.Upstreams {
			if u.Backup {
				return errf("sticky load balancing (ip_hash) cannot be combined with a backup upstream")
			}
		}
	}
	if (h.SSLForced || h.HSTS) && h.CertificateID == nil {
		return errf("ssl_forced and hsts need a certificate")
	}
	if err := AdvancedConfig(h.AdvancedConfig); err != nil {
		return err
	}
	if err := headers(h.Headers); err != nil {
		return err
	}
	seen := map[string]bool{}
	for i := range h.Locations {
		l := &h.Locations[i]
		if err := LocationMatch(l.Match); err != nil {
			return err
		}
		if l.Match == "/" || seen[l.Match] {
			return errf("location %q is defined twice (\"/\" is the host itself)", l.Match)
		}
		seen[l.Match] = true
		if l.ForwardHost != "" {
			if l.ForwardScheme != "http" && l.ForwardScheme != "https" {
				return errf("location forward_scheme must be http or https")
			}
			if err := UpstreamHost(l.ForwardHost); err != nil {
				return err
			}
			if err := Port(l.ForwardPort); err != nil {
				return err
			}
		} else {
			l.ForwardScheme, l.ForwardPort = "", 0
		}
		if err := AdvancedConfig(l.AdvancedConfig); err != nil {
			return err
		}
		if err := headers(l.Headers); err != nil {
			return err
		}
	}
	return nil
}

// RedirectionHost validates and normalizes h in place.
func RedirectionHost(h *store.RedirectionHost) error {
	var err error
	if h.Domains, err = Domains(h.Domains); err != nil {
		return err
	}
	switch h.ForwardScheme {
	case "http", "https", "auto":
	default:
		return errf("forward_scheme must be http, https or auto")
	}
	switch h.HTTPCode {
	case 301, 302, 307, 308:
	default:
		return errf("http_code must be 301, 302, 307 or 308")
	}
	// forward_domain is host or host:port; it is placed in a return directive.
	host, port, hasPort := strings.Cut(strings.ToLower(strings.TrimSpace(h.ForwardDomain)), ":")
	if err := UpstreamHost(host); err != nil || net.ParseIP(host) == nil && !strings.Contains(host, ".") && host != "localhost" {
		return errf("invalid forward domain %q", h.ForwardDomain)
	}
	if hasPort {
		if n, err := strconv.Atoi(port); err != nil || Port(n) != nil {
			return errf("invalid port in forward domain %q", h.ForwardDomain)
		}
		host += ":" + port
	}
	h.ForwardDomain = host
	for _, d := range h.Domains {
		if d == h.ForwardDomain {
			return errf("%s cannot redirect to itself", d)
		}
	}
	return AdvancedConfig(h.AdvancedConfig)
}

// DeadHost validates and normalizes h in place.
func DeadHost(h *store.DeadHost) (err error) {
	h.Domains, err = Domains(h.Domains)
	return err
}

// Stream validates st. reserved are ports nginx or ngmym already use.
func Stream(st *store.Stream, reserved ...int) error {
	if err := Port(st.ListenPort); err != nil {
		return err
	}
	for _, r := range reserved {
		if st.ListenPort == r {
			return errf("port %d is already used by nginx or ngmym", r)
		}
	}
	if !st.TCP && !st.UDP {
		return errf("choose TCP, UDP or both")
	}
	if err := UpstreamHost(st.ForwardHost); err != nil {
		return err
	}
	return Port(st.ForwardPort)
}

// AccessList validates and normalizes a in place. Passwords are checked for
// length only; hashing is the caller's job.
func AccessList(a *store.AccessList) error {
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" || len(a.Name) > 100 {
		return errf("name is required (at most 100 characters)")
	}
	if len(a.Rules) == 0 && len(a.Users) == 0 {
		return errf("an access list needs at least one address rule or one user")
	}
	for i := range a.Rules {
		r := &a.Rules[i]
		r.CIDR = strings.TrimSpace(r.CIDR)
		if r.Action != "allow" && r.Action != "deny" {
			return errf("rule action must be allow or deny")
		}
		if r.CIDR == "all" || net.ParseIP(r.CIDR) != nil {
			continue
		}
		_, network, err := net.ParseCIDR(r.CIDR)
		if err != nil {
			return errf("invalid address or network %q", r.CIDR)
		}
		r.CIDR = network.String() // canonical form, e.g. 10.1.2.3/8 becomes 10.0.0.0/8
	}
	seen := map[string]bool{}
	for _, u := range a.Users {
		if u.Username == "" || len(u.Username) > 64 || seen[u.Username] {
			return errf("invalid or duplicate username %q", u.Username)
		}
		seen[u.Username] = true
		for i := 0; i < len(u.Username); i++ {
			c := u.Username[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._@-", c) >= 0) {
				return errf("username %q may only hold letters, digits and . _ @ -", u.Username)
			}
		}
		if u.Password != "" && (len(u.Password) < 6 || len(u.Password) > 255) {
			return errf("the password of %q must be between 6 and 255 characters", u.Username)
		}
	}
	return nil
}

// ErrorPage checks a custom error page.
func ErrorPage(code int, body string) error {
	if code < 400 || code > 599 {
		return errf("the status code must be between 400 and 599")
	}
	if strings.TrimSpace(body) == "" {
		return errf("the page is empty")
	}
	if len(body) > 256<<10 {
		return errf("the page is larger than 256 KB")
	}
	if strings.ContainsRune(body, 0) {
		return errf("the page contains a NUL byte")
	}
	return nil
}

// realIP checks the trusted proxies and puts them in canonical form.
func realIP(o *store.NginxOptions) error {
	if len(o.RealIPFrom) > 200 {
		return errf("at most 200 trusted proxy ranges")
	}
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range o.RealIPFrom {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		var pfx netip.Prefix
		if a, err := netip.ParseAddr(v); err == nil {
			pfx = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		} else if p, err := netip.ParsePrefix(v); err == nil {
			pfx = p.Masked()
		} else {
			return errf("%q is not an IP address or CIDR range", v)
		}
		if pfx.Bits() == 0 {
			return errf("trusting %s would let any client pick the address it is logged and filtered as", v)
		}
		c := pfx.String()
		if pfx.IsSingleIP() {
			c = pfx.Addr().String()
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		o.RealIPFrom = nil
	} else {
		o.RealIPFrom = out
	}
	if o.RealIPHeader != nil {
		switch *o.RealIPHeader {
		case "X-Forwarded-For":
			o.RealIPHeader = nil // the default
		case "X-Real-IP", "CF-Connecting-IP", "True-Client-IP":
		default:
			return errf("the client address header must be X-Forwarded-For, X-Real-IP, CF-Connecting-IP or True-Client-IP")
		}
	}
	return nil
}

// NginxOptions checks typed nginx options. perHost says which set this is:
// the server-wide fields are refused on a host and the per-host fields are
// refused in the defaults, so a value can never silently do nothing.
func NginxOptions(o *store.NginxOptions, perHost bool) error {
	between := func(name string, v *int, lo, hi int) error {
		if v != nil && (*v < lo || *v > hi) {
			return errf("%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	for _, err := range []error{
		between("the upload limit (MB)", o.MaxBodyMB, 0, 102400),
		between("the connect timeout (seconds)", o.ConnectTimeoutS, 1, 600),
		between("the response timeout (seconds)", o.ReadTimeoutS, 1, 86400),
		between("the client idle timeout (seconds)", o.ClientTimeoutS, 1, 3600),
		between("the compression minimum (bytes)", o.GzipMinBytes, 0, 10<<20),
		between("the cache time (minutes)", o.CacheMinutes, 1, 525600),
		between("backend keepalive connections", o.UpstreamKeepalive, 0, 1024),
		between("the rate limit (requests per second)", o.RateLimitRPS, 0, 100000),
		between("the rate limit burst", o.RateLimitBurst, 0, 100000),
	} {
		if err != nil {
			return err
		}
	}
	if o.LBMethod != nil {
		switch *o.LBMethod {
		case "round_robin", "least_conn", "ip_hash":
		default:
			return errf("the load balancing method must be round_robin, least_conn or ip_hash")
		}
	}
	if o.TLSProfile != nil && *o.TLSProfile != "intermediate" && *o.TLSProfile != "modern" {
		return errf("the TLS profile must be intermediate or modern")
	}
	if perHost && (o.TLSProfile != nil || o.HideVersion != nil || o.RealIPFrom != nil || o.RealIPHeader != nil) {
		return errf("the TLS profile, hiding the nginx version and trusted proxies are set for the whole server, not per host")
	}
	if err := realIP(o); err != nil {
		return err
	}
	if !perHost && (o.LBMethod != nil || o.UpstreamKeepalive != nil) {
		return errf("load balancing and backend keepalive are set per host")
	}
	if !perHost {
		o.CacheEpoch = 0
		if o.Bots != nil {
			return errf("bot protection is set per host")
		}
	}
	if o.Bots != nil {
		if err := BotOptions(o.Bots); err != nil {
			return err
		}
		if !o.Bots.Active() {
			o.Bots = nil
		}
	}
	return nil
}

var challengePathRE = regexp.MustCompile(`^/[A-Za-z0-9/_.~-]*$`)

// BotOptions checks a host's bot protection and puts it in a canonical
// form: upper-case country codes without repeats, no empty category actions.
func BotOptions(b *store.BotOptions) error {
	cats := map[string]string{}
	for c, a := range b.Categories {
		if !store.IsBotCategory(c) {
			return errf("unknown bot category %q", c)
		}
		switch a {
		case "":
		case "block", "limit":
			cats[c] = a
		default:
			return errf("a bot category can be let through, limited or blocked, not %q", a)
		}
	}
	b.Categories = nil
	if len(cats) > 0 {
		b.Categories = cats
	}
	between := func(name string, v, lo, hi int) error {
		if v != 0 && (v < lo || v > hi) {
			return errf("%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	for _, err := range []error{
		between("the bot rate limit (requests per minute)", b.LimitPerMinute, 1, 60000),
		between("the bot rate limit burst", b.LimitBurst, 1, 10000),
		between("the ban time (minutes)", b.BanMinutes, 1, 43200),
		between("the probe hits before a ban", b.BanProbes, 1, 1000),
		between("the \"not found\" answers per minute before a ban", b.BanNotFound, 1, 100000),
		between("the \"too many requests\" answers per minute before a ban", b.BanLimited, 1, 100000),
		between("the challenge validity (hours)", b.ChallengeHours, 1, 720),
		between("the challenge difficulty (bits)", b.ChallengeBits, 8, 24),
	} {
		if err != nil {
			return err
		}
	}
	switch b.CountryMode {
	case "", "allow", "block":
	default:
		return errf("the country rule must allow or block the listed countries")
	}
	seen := map[string]bool{}
	var countries []string
	for _, c := range b.Countries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return errf("%q is not a two-letter country code", c)
		}
		if !seen[c] {
			seen[c] = true
			countries = append(countries, c)
		}
	}
	sort.Strings(countries)
	b.Countries = countries
	if b.CountryMode != "" && len(b.Countries) == 0 {
		return errf("list at least one country for the country rule")
	}
	switch b.Challenge {
	case "", "all", "paths":
	default:
		return errf("the challenge applies to all requests or to listed paths")
	}
	if len(b.ChallengePaths) > 50 {
		return errf("at most 50 challenge paths")
	}
	var paths []string
	for _, p := range b.ChallengePaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !challengePathRE.MatchString(p) || len(p) > 200 {
			return errf("challenge path %q must start with / and contain only letters, digits and / _ . ~ -", p)
		}
		if strings.HasPrefix(p, "/.well-known") {
			return errf("paths under /.well-known cannot be challenged")
		}
		paths = append(paths, p)
	}
	b.ChallengePaths = paths
	if b.Challenge == "paths" && len(paths) == 0 {
		return errf("list at least one path to challenge")
	}
	return nil
}
