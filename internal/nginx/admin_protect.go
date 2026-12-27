package nginx

import (
	"fmt"
	"strings"
)

// The admin interface is served by the same nginx as the sites, and gets the
// strictest protection ngmym has, fixed: it is not a setting. AdminProtection
// describes it for people (the read-only entry on the Proxy hosts page), from
// the same values the template renders, so the two cannot disagree.

// adminBlockedBots are the bot categories the admin interface refuses.
// Scripts and HTTP libraries ("tool") stay allowed: API clients, Prometheus
// and the nodes of a cluster use them.
var adminBlockedBots = []string{"empty", "scanner", "ai", "seo", "search", "social", "other"}

// Rate limits per client address.
const (
	adminAuthRate  = 10  // sign-in, setup and token requests per minute
	adminAuthBurst = 10  //
	adminRate      = 30  // all other requests per second
	adminBurst     = 200 // a dashboard loads many panels at once
)

// adminAuthPaths are rate limited strictly: where passwords and client
// secrets are tried.
var adminAuthPaths = []string{"= /api/v1/auth/login", "= /api/v1/setup", "= /oauth/token", "^~ /auth/oidc/"}

// adminAllowedMethods are the request methods the admin interface answers.
const adminAllowedMethods = "GET|HEAD|POST|PUT|DELETE|OPTIONS"

// adminHTTP is the admin interface's http-level part: its rate limit zones.
func adminHTTP() string {
	return fmt.Sprintf("limit_req_zone $binary_remote_addr zone=ngmym_admin:10m rate=%dr/s;\nlimit_req_zone $binary_remote_addr zone=ngmym_admin_auth:10m rate=%dr/m;\n", adminRate, adminAuthRate)
}

// adminServerRules are the server-level rules, checked before anything is
// passed to ngmym.
func adminServerRules() string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, "    "+format+"\n", a...) }
	line("# Strictest protection, the same on every ngmym (not a setting).")
	line("server_tokens off;")
	line(`if ($request_method !~ ^(%s)$) { return 405; }`, adminAllowedMethods)
	line("set $ngmym_block \"\";")
	line("if ($ngmym_banned) { set $ngmym_block banned; return 403; }")
	line("if ($ngmym_probe) { set $ngmym_block probe; return 444; }")
	line(`if ($ngmym_bot_cat ~ "^(%s)$") { set $ngmym_block "bot:$ngmym_bot_cat"; return 403; }`, strings.Join(adminBlockedBots, "|"))
	line("limit_req zone=ngmym_admin burst=%d nodelay;", adminBurst)
	line("limit_req_status 429;")
	line("client_header_timeout 15s;")
	line("client_body_timeout 30s;")
	line(`add_header X-Robots-Tag "noindex, nofollow" always;`)
	return strings.TrimRight(b.String(), "\n")
}

// AdminAuthLocations are the strictly limited paths, as location matches.
func (adminProtect) AuthPaths() []string { return adminAuthPaths }

// AuthLimit is the limit_req line of those locations.
func (adminProtect) AuthLimit() string {
	return fmt.Sprintf("limit_req zone=ngmym_admin_auth burst=%d nodelay;", adminAuthBurst)
}

// Rules are the server-level rules for the template.
func (adminProtect) Rules() string { return adminServerRules() }

// adminProtect gives the template what it needs.
type adminProtect struct{}

// ProtectionItem is one line of the admin interface's protection.
type ProtectionItem struct {
	Group  string `json:"group"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// AdminProtection lists what protects the admin interface. TLS versions,
// the address restriction and the certificate come from settings and are
// added by the caller.
func AdminProtection() []ProtectionItem {
	return []ProtectionItem{
		{"Connection", "HTTPS only", "Plain HTTP to the admin name is redirected to HTTPS (certificate challenges excepted)."},
		{"Connection", "HSTS", "Strict-Transport-Security: max-age=31536000 (one year)."},
		{"Connection", "HTTP/2", "On."},
		{"Response headers", "Content-Security-Policy", "Scripts, styles and connections only from the interface itself; no framing (frame-ancestors 'none')."},
		{"Response headers", "X-Frame-Options", "DENY."},
		{"Response headers", "X-Content-Type-Options", "nosniff."},
		{"Response headers", "Referrer-Policy", "same-origin."},
		{"Response headers", "X-Robots-Tag", "noindex, nofollow; robots.txt disallows everything."},
		{"Response headers", "nginx version", "Hidden (server_tokens off)."},
		{"Bot protection", "Blocked bot types", "No User-Agent, vulnerability scanners, AI crawlers, SEO crawlers, search engines, link previews, other bots. Scripts and HTTP libraries are allowed (API clients, Prometheus, cluster nodes)."},
		{"Bot protection", "Probe paths", "Requests for /.env, /.git/, /wp-login.php and similar are dropped."},
		{"Bot protection", "Banned addresses", "Addresses banned by hosts with automatic bans are refused here too."},
		{"Rate limits", "Sign-in and tokens", fmt.Sprintf("%d per minute per address (burst %d): sign-in, setup, OAuth token, identity provider sign-in. ngmym also locks out repeated wrong passwords.", adminAuthRate, adminAuthBurst)},
		{"Rate limits", "Everything else", fmt.Sprintf("%d requests per second per address (burst %d).", adminRate, adminBurst)},
		{"Requests", "Methods", "Only " + strings.ReplaceAll(adminAllowedMethods, "|", ", ") + "; others get 405."},
		{"Requests", "Size and timeouts", "Bodies up to 8 MB (64 MB for cluster messages); 15 s to send headers, 30 s between body reads."},
		{"Requests", "Forms and API", "Changes need a session with the X-Requested-With header, or a bearer token with the right scope."},
		{"Logging", "Access log", "Off: requests to the admin interface are not recorded in analytics."},
	}
}
