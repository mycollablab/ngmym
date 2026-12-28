package nginx

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/mycollablab/ngmym/internal/store"
)

// Bot protection. The rules of each host are rendered into its server block;
// what they look up lives at http level: maps that sort requests into bot
// categories and spot probe paths, and lists that change while nginx runs
// (verified crawler networks, banned addresses, country networks). Those
// lists sit outside the generations, in <conf dir>/bots, like certificates:
// package bots rewrites them and reloads nginx without a new generation.

// Bot list files, in BotsDir.
const (
	BotListClaims    = "claims.conf"    // map body: User-Agent pattern -> crawler operator
	BotListCrawlers  = "crawlers.conf"  // geo body: network -> crawler operator
	BotListBans      = "bans.conf"      // geo body: network -> "*" (everywhere) or ",3,7," (those hosts)
	BotListCountries = "countries.conf" // geo body: network -> country code, with its default
)

// BotsDir is where the bot lists live.
func BotsDir(confDir string) string { return filepath.Join(confDir, "bots") }

// emptyBotLists is what each list holds before package bots fills it in.
// The country list says "no data", which every country rule lets through:
// a rule must not lock everyone out because a database is missing.
var emptyBotLists = map[string]string{
	BotListClaims:    "# Filled in by ngmym.\n",
	BotListCrawlers:  "# Filled in by ngmym.\n",
	BotListBans:      "# Filled in by ngmym.\n",
	BotListCountries: "# Filled in by ngmym. No country data yet.\ndefault ZZ;\n",
}

// EnsureBotLists creates the bot lists that do not exist yet. http.conf
// includes them, so nginx cannot test a configuration without them.
func EnsureBotLists(confDir string) error {
	dir := BotsDir(confDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for name, body := range emptyBotLists {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := writeFileSync(path, []byte(body), 0o640); err != nil {
			return err
		}
	}
	return nil
}

// WriteBotList replaces one bot list. It reports whether the content changed,
// that is whether nginx needs a reload to see it.
func WriteBotList(confDir, name string, body []byte) (bool, error) {
	if _, ok := emptyBotLists[name]; !ok {
		return false, fmt.Errorf("unknown bot list %q", name)
	}
	if err := EnsureBotLists(confDir); err != nil {
		return false, err
	}
	path := filepath.Join(BotsDir(confDir), name)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, body) {
		return false, nil
	}
	tmp := path + ".tmp"
	if err := writeFileSync(tmp, body, 0o640); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}

// botCategoryPatterns sort User-Agents into store.BotCategories. nginx tries
// them in this order and the first match wins, so the specific groups come
// before "other", which catches anything that calls itself a bot.
var botCategoryPatterns = []struct{ cat, re string }{
	{"scanner", `sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|feroxbuster|acunetix|netsparker|openvas|nessus|qualys|censysinspect|expanse|l9explore|l9tcpid|projectdiscovery|zmap|jorgee|fuzz faster|wfuzz|whatweb|nexus scan`},
	{"ai", `gptbot|chatgpt-user|oai-searchbot|claudebot|claude-user|claude-searchbot|claude-web|anthropic-ai|ccbot|perplexitybot|perplexity-user|bytespider|amazonbot|meta-externalagent|meta-externalfetcher|facebookbot|cohere-ai|cohere-training|diffbot|imagesiftbot|omgili|timpibot|youbot|duckassistbot|mistralai-user|ai2bot|applebot-extended|novaact|iaskspider|kangaroo bot|webzio`},
	{"seo", `ahrefsbot|ahrefssiteaudit|semrushbot|siteauditbot|mj12bot|dotbot|blexbot|dataforseobot|serpstatbot|rogerbot|screaming frog|seokicks|linkdexbot|barkrowler|sistrix|megaindex|seobilitybot|awariobot`},
	{"search", `googlebot|google-inspectiontool|googleother|adsbot-google|storebot-google|mediapartners-google|bingbot|adidxbot|bingpreview|msnbot|duckduckbot|yandexbot|yandex\.com/bots|baiduspider|applebot|slurp|seznambot|qwantbot|petalbot|mojeekbot|yeti/|sogou|coccocbot|exabot`},
	{"social", `facebookexternalhit|facebookcatalog|twitterbot|linkedinbot|slackbot|discordbot|whatsapp|telegrambot|pinterestbot|redditbot|skypeuripreview|embedly|mastodon|bluesky|vkshare|iframely|tumblr`},
	{"tool", `curl/|wget/|python-requests|python-urllib|python-httpx|aiohttp|go-http-client|okhttp|java/|apache-httpclient|libwww-perl|node-fetch|axios/|undici|guzzlehttp|postmanruntime|insomnia|powershell|scrapy|headlesschrome|phantomjs|httpie`},
	{"other", `bot|crawl|spider|scrap|fetch`},
}

// probePaths are asked for by vulnerability scanners, almost never by
// visitors of a site that does not have them. A WordPress site, say, must
// turn the probe block off.
const probePaths = `^/(\.env|\.git(/|$)|\.svn/|\.hg/|\.aws/|\.ssh/|\.ds_store|\.htpasswd|\.vscode/|wp-login\.php|xmlrpc\.php|wp-admin(/|$)|wp-includes/|wp-content/plugins/|phpmyadmin|pma/|myadmin/|adminer\.php|vendor/phpunit/|cgi-bin/|server-status|actuator(/|$)|boaform/|hnap1|shell\.php|eval-stdin\.php|config\.php\.(bak|old)|\.well-known/security\.txt\.php)`

// robotsTokens are the names crawlers of each category look for in
// robots.txt. Categories without names (scanners, tools) ignore it anyway.
var robotsTokens = map[string][]string{
	"ai": {"GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-User", "Claude-SearchBot", "anthropic-ai", "CCBot",
		"Google-Extended", "Applebot-Extended", "PerplexityBot", "Perplexity-User", "Bytespider", "Amazonbot", "meta-externalagent",
		"cohere-ai", "Diffbot", "ImagesiftBot", "Omgilibot", "Timpibot", "YouBot", "DuckAssistBot", "MistralAI-User", "AI2Bot"},
	"seo":    {"AhrefsBot", "SemrushBot", "MJ12bot", "DotBot", "BLEXBot", "DataForSeoBot", "serpstatbot", "rogerbot", "Barkrowler"},
	"search": {"Googlebot", "Bingbot", "DuckDuckBot", "YandexBot", "Baiduspider", "Applebot", "Slurp"},
	"social": {"facebookexternalhit", "Twitterbot", "LinkedInBot", "Slackbot", "Discordbot"},
}

// botHTTPConf is the http-level part, rendered once when any host uses bot
// protection. Every lookup is lazy: nginx only evaluates a map or geo for a
// request whose server asks for its variable.
func botHTTPConf(confDir string) string {
	dir := BotsDir(confDir)
	var b strings.Builder
	b.WriteString("# Bot protection: what the rules of the hosts that use it look up.\n")
	b.WriteString("map $http_user_agent $ngmym_bot_cat {\n    default \"\";\n    \"\" empty;\n")
	for _, p := range botCategoryPatterns {
		fmt.Fprintf(&b, "    \"~*(%s)\" %s;\n", p.re, p.cat)
	}
	b.WriteString("}\n")
	fmt.Fprintf(&b, "map $uri $ngmym_probe {\n    default 0;\n    \"~*%s\" 1;\n}\n", probePaths)
	// Crawler verification: the operator a User-Agent claims, the operator
	// that owns the address, and whether the two agree (1), there is no
	// claim (0), or the claim is false (2). The claims list names only
	// operators whose networks are known, so a missing list blocks nobody.
	fmt.Fprintf(&b, "map $http_user_agent $ngmym_bot_claim {\n    default \"\";\n    include %s;\n}\n", filepath.Join(dir, BotListClaims))
	fmt.Fprintf(&b, "geo $ngmym_crawler_net {\n    default \"\";\n    include %s;\n}\n", filepath.Join(dir, BotListCrawlers))
	b.WriteString("map \"$ngmym_bot_claim:$ngmym_crawler_net\" $ngmym_crawler {\n    default 0;\n    \"~^([a-z0-9]+):\\1$\" 1;\n    \"~^[a-z0-9]+:\" 2;\n}\n")
	fmt.Fprintf(&b, "geo $ngmym_banned {\n    default \"\";\n    include %s;\n}\n", filepath.Join(dir, BotListBans))
	fmt.Fprintf(&b, "geo $ngmym_country {\n    include %s;\n}\n", filepath.Join(dir, BotListCountries))
	return b.String()
}

// anyBots reports whether an enabled host uses bot protection.
func anyBots(hosts []store.ProxyHost) bool {
	for _, h := range hosts {
		if h.Enabled && h.Options.Bots.Active() {
			return true
		}
	}
	return false
}

func (h hostData) bots() *store.BotOptions {
	if b := h.Host.Options.Bots; b.Active() {
		return b
	}
	return nil
}

func (h hostData) botZone() string { return "ngmym_bot_" + strconv.FormatInt(h.Host.ID, 10) }

// categoriesWith lists the categories that get the given action, in the
// order of store.BotCategories.
func categoriesWith(b *store.BotOptions, action string) []string {
	var out []string
	for _, c := range store.BotCategories {
		if b.Categories[c] == action {
			out = append(out, c)
		}
	}
	return out
}

// BotHTTP is the host's http-level bot configuration: the rate limit zone of
// its limited categories, keyed only for requests in those categories.
func (h hostData) BotHTTP() string {
	b := h.bots()
	if b == nil {
		return ""
	}
	limited := categoriesWith(b, "limit")
	if len(limited) == 0 {
		return ""
	}
	key := "ngmym_botkey_" + strconv.FormatInt(h.Host.ID, 10)
	return fmt.Sprintf("map $ngmym_bot_cat $%s {\n    default \"\";\n    \"~^(%s)$\" $binary_remote_addr;\n}\nlimit_req_zone $%s zone=%s:10m rate=%dr/m;\n",
		key, strings.Join(limited, "|"), key, h.botZone(), b.LimitRate())
}

// regexEscape quotes a challenge path (letters, digits and / _ . ~ -).
func regexEscape(s string) string { return regexp.QuoteMeta(s) }

// BanCheck refuses banned addresses: those banned everywhere (by an
// administrator), and, with a host id, those that host's own rules banned.
func BanCheck(hostID int64) string {
	if hostID == 0 {
		return `if ($ngmym_banned = "*") { set $ngmym_block banned; return 403; }`
	}
	return fmt.Sprintf(`if ($ngmym_banned ~ "^\*$|,%d,") { set $ngmym_block banned; return 403; }`, hostID)
}

// BotServer is the host's bot rules, in the order they are checked: bans,
// false crawlers, countries, probe paths, categories, then the challenge.
// Each rule that stops a request records why in $ngmym_block, which goes to
// the access log and from there to the analytics.
func (h hostData) BotServer() string {
	b := h.bots()
	if b == nil {
		return ""
	}
	var s strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&s, "    "+format+"\n", a...) }
	s.WriteString("\n    # Bot protection.\n")
	if b.AutoBan {
		line("%s", BanCheck(h.Host.ID))
	}
	if b.VerifyCrawlers {
		line("if ($ngmym_crawler = 2) { set $ngmym_block fake_crawler; return 403; }")
	}
	if b.CountryRule() {
		// Verified crawlers pass, as do private networks (--), visitors
		// whose country is unknown because no database is loaded (ZZ), and
		// certificate challenges: a CA validates from several countries.
		line(`set $ngmym_bot_cc "$ngmym_crawler:$ngmym_country:$uri";`)
		list := strings.Join(b.Countries, "|")
		if b.CountryMode == "allow" {
			line(`if ($ngmym_bot_cc ~ "^[02]:(?!(?:%s|--|ZZ):)[^:]*:(?!/\.well-known/acme-challenge/)") { set $ngmym_block country; return 403; }`, list)
		} else {
			line(`if ($ngmym_bot_cc ~ "^[02]:(?:%s):(?!/\.well-known/acme-challenge/)") { set $ngmym_block country; return 403; }`, list)
		}
	}
	if b.BlockProbes {
		line("if ($ngmym_probe) { set $ngmym_block probe; return 444; }")
	}
	if blocked := categoriesWith(b, "block"); len(blocked) > 0 {
		line(`if ($ngmym_bot_cat ~ "^(%s)$") { set $ngmym_block "bot:$ngmym_bot_cat"; return 403; }`, strings.Join(blocked, "|"))
	}
	if len(categoriesWith(b, "limit")) > 0 {
		line("limit_req zone=%s burst=%d nodelay;", h.botZone(), b.Burst())
		if !h.rateLimited() && !h.raw["limit_req_status"] {
			line("limit_req_status 429;")
		}
	}
	if b.ChallengeOn() && h.Secret != "" {
		// nginx checks the cookie itself; ngmym only sees the first visit.
		// The cookie is bound to the address and this host.
		line("secure_link $cookie_ngmym_h,$cookie_ngmym_e;")
		line(`secure_link_md5 "$secure_link_expires|$remote_addr|%d|%s";`, h.Host.ID, h.Secret)
		line(`set $ngmym_chal "$ngmym_crawler:$secure_link:$uri";`)
		var paths string
		if b.Challenge == "all" {
			paths = `/(?!\.well-known/|robots\.txt$)`
		} else {
			var alts []string
			for _, p := range b.ChallengePaths {
				alts = append(alts, regexEscape(p))
			}
			paths = "(" + strings.Join(alts, "|") + ")"
		}
		// Case-insensitive: many backends treat /Admin as /admin.
		line(`if ($ngmym_chal ~* "^[02]:0?:%s") { set $ngmym_block challenge; rewrite ^ %s last; }`, paths, ChallengePath)
	}
	return strings.TrimRight(s.String(), "\n")
}

// ChallengePath is where a request without a valid challenge cookie is sent
// (inside nginx: the address in the browser stays the same).
const ChallengePath = "/.well-known/ngmym/challenge"

// rateLimited reports whether the host's general rate limit is on, which
// already sets limit_req_status (nginx refuses it twice).
func (h hostData) rateLimited() bool {
	o := h.Opt
	return o.RateLimitRPS != nil && *o.RateLimitRPS > 0
}

// BotLocations are the locations bot protection adds: the challenge, served
// by ngmym, and a robots.txt.
func (h hostData) BotLocations() string {
	b := h.bots()
	if b == nil {
		return ""
	}
	var s strings.Builder
	if b.ChallengeOn() && h.Secret != "" {
		fmt.Fprintf(&s, `
    # Bot challenge, answered by ngmym.
    location ^~ /.well-known/ngmym/ {
        proxy_pass http://unix:%s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Ngmym-Host %d;
        proxy_set_header X-Ngmym-Key "%s";
        proxy_set_header Cookie "";
    }
`, filepath.Join(h.P.RunDir, "bots.sock"), h.Host.ID, h.P.Key)
	}
	if b.RobotsTxt {
		var body strings.Builder
		for _, c := range store.BotCategories {
			if b.Categories[c] == "" || len(robotsTokens[c]) == 0 {
				continue
			}
			for _, t := range robotsTokens[c] {
				body.WriteString("User-agent: " + t + `\n`)
			}
			body.WriteString(`Disallow: /\n\n`)
		}
		body.WriteString(`User-agent: *\nDisallow:\n`)
		fmt.Fprintf(&s, `
    # robots.txt from the bot protection settings.
    location = /robots.txt {
        default_type text/plain;
        return 200 "%s";
    }
`, body.String())
	}
	return strings.TrimRight(s.String(), "\n")
}
