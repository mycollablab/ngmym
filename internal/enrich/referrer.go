package enrich

import (
	"net/url"
	"strings"
)

// Traffic sources.
const (
	SourceDirect   = "direct"   // no referrer: typed, bookmarked, or the referrer was withheld
	SourceInternal = "internal" // from another page of the same site
	SourceSearch   = "search"
	SourceSocial   = "social"
	SourceEmail    = "email"
	SourceWebsite  = "website" // any other site
)

// Referrer returns the referring site's host name (without "www.") and what
// kind of source it is. host is the host name the request was for: a
// referrer from the same host is internal.
func Referrer(ref, host string) (domain, source string) {
	domain, kind := RefDomain(ref)
	switch {
	case ref == "":
		return "", SourceDirect
	case domain != "" && domain == bareHost(host):
		return domain, SourceInternal
	}
	return domain, kind
}

// RefDomain returns the referring host name and its kind, without deciding
// whether it is internal (that needs the request's host).
func RefDomain(ref string) (domain, kind string) {
	if ref == "" {
		return "", SourceDirect
	}
	// Android apps send android-app://<package>/.
	if pkg, ok := strings.CutPrefix(ref, "android-app://"); ok {
		pkg, _, _ = strings.Cut(pkg, "/")
		pkg = strings.ToLower(clip(pkg, 100))
		switch {
		case strings.Contains(pkg, "googlequicksearchbox"):
			return pkg, SourceSearch
		case strings.Contains(pkg, ".gm") || strings.Contains(pkg, "mail") || strings.Contains(pkg, "outlook"):
			return pkg, SourceEmail
		case strings.Contains(pkg, "facebook") || strings.Contains(pkg, "twitter") || strings.Contains(pkg, "linkedin") ||
			strings.Contains(pkg, "reddit") || strings.Contains(pkg, "instagram") || strings.Contains(pkg, "slack") ||
			strings.Contains(pkg, "whatsapp") || strings.Contains(pkg, "telegram") || strings.Contains(pkg, "discord"):
			return pkg, SourceSocial
		}
		return pkg, SourceWebsite
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return "", SourceWebsite
	}
	d := bareHost(u.Hostname())
	return d, classify(d)
}

func bareHost(h string) string {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") && strings.Count(h, ":") == 1 {
		h = h[:i] // host:port
	}
	return clip(strings.TrimPrefix(h, "www."), 253)
}

var searchSites = []string{
	"bing.com", "duckduckgo.com", "baidu.com", "ecosia.org", "search.brave.com", "startpage.com", "qwant.com",
	"kagi.com", "search.yahoo.com", "yandex.ru", "yandex.com", "naver.com", "seznam.cz", "sogou.com", "so.com",
	"perplexity.ai", "you.com", "chatgpt.com", "copilot.microsoft.com", "gemini.google.com",
}

var socialSites = []string{
	"facebook.com", "fb.com", "fb.me", "instagram.com", "t.co", "twitter.com", "x.com", "linkedin.com", "lnkd.in",
	"reddit.com", "redd.it", "youtube.com", "youtu.be", "tiktok.com", "pinterest.com", "news.ycombinator.com",
	"threads.net", "bsky.app", "mastodon.social", "tumblr.com", "vk.com", "weibo.com", "discord.com", "slack.com",
	"t.me", "telegram.org", "whatsapp.com", "quora.com", "medium.com", "snapchat.com", "twitch.tv", "lemmy.world",
}

var emailSites = []string{
	"mail.google.com", "outlook.live.com", "outlook.office.com", "outlook.office365.com", "mail.yahoo.com",
	"mail.proton.me", "mail.aol.com", "mail.yandex.ru", "fastmail.com", "mail.zoho.com", "icloud.com",
}

func under(d string, sites []string) bool {
	for _, s := range sites {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

func classify(d string) string {
	switch {
	case under(d, emailSites) || strings.HasPrefix(d, "mail.") || strings.HasPrefix(d, "webmail."):
		return SourceEmail
	case isGoogleSearch(d) || under(d, searchSites):
		return SourceSearch
	case under(d, socialSites) || strings.HasPrefix(d, "pinterest."):
		return SourceSocial
	}
	return SourceWebsite
}

// isGoogleSearch matches google.com, google.de, google.co.uk, ...
func isGoogleSearch(d string) bool {
	rest, ok := strings.CutPrefix(d, "google.")
	if !ok {
		return false
	}
	rest = strings.TrimPrefix(strings.TrimPrefix(rest, "co."), "com.")
	return len(rest) >= 2 && len(rest) <= 3 && !strings.Contains(rest, ".")
}

// Campaign reads the utm_source, utm_medium and utm_campaign tags from a
// query string.
func Campaign(query string) (source, medium, campaign string) {
	if !strings.Contains(query, "utm_") {
		return "", "", ""
	}
	for query != "" {
		var kv string
		kv, query, _ = strings.Cut(query, "&")
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "utm_") {
			continue
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		v = clip(strings.ToLower(strings.TrimSpace(v)), 100)
		switch k {
		case "utm_source":
			source = v
		case "utm_medium":
			medium = v
		case "utm_campaign":
			campaign = v
		}
	}
	return
}

// Language returns the primary language of an Accept-Language header, such
// as "en" for "en-US,en;q=0.9,de;q=0.8".
func Language(al string) string {
	first, _, _ := strings.Cut(al, ",")
	first, _, _ = strings.Cut(first, ";")
	first, _, _ = strings.Cut(strings.TrimSpace(first), "-")
	first, _, _ = strings.Cut(first, "_")
	if len(first) < 2 || len(first) > 3 {
		return ""
	}
	b := []byte(strings.ToLower(first))
	for _, c := range b {
		if c < 'a' || c > 'z' {
			return ""
		}
	}
	return string(b)
}

// PageView says whether a request loaded a page (an HTML document a person
// navigated to) rather than an image, script, API call or redirect.
// fetchDest is Sec-Fetch-Dest; contentType is the response's Content-Type.
func PageView(method string, status int, path, fetchDest, contentType string) bool {
	if method != "GET" || !(status >= 200 && status < 300 || status == 304) {
		return false
	}
	if fetchDest != "" {
		return fetchDest == "document"
	}
	if contentType != "" {
		return strings.HasPrefix(contentType, "text/html")
	}
	return LooksLikePage(path)
}

// LooksLikePage guesses from the path alone, for requests logged without
// the headers PageView uses: no file extension, or an HTML-like one.
func LooksLikePage(path string) bool {
	last := path[strings.LastIndexByte(path, '/')+1:]
	dot := strings.LastIndexByte(last, '.')
	if dot < 0 {
		return !strings.HasPrefix(path, "/api/")
	}
	switch strings.ToLower(last[dot+1:]) {
	case "html", "htm", "php", "asp", "aspx", "jsp", "shtml":
		return true
	}
	return false
}
