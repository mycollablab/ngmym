// Package enrich works out who sent a request from what nginx logged about
// it: browser, operating system and device from the User-Agent, where the
// visitor came from (referrer, campaign tags), their language, a daily
// visitor id that is not a cookie, and, with an IP database, their country
// and network.
package enrich

import (
	"strings"
)

// Device classes.
const (
	Desktop = "desktop"
	Mobile  = "mobile"
	Tablet  = "tablet"
	TV      = "tv"
	Bot     = "bot"
	Other   = "other"
)

// Agent is what a User-Agent header says about the client.
type Agent struct {
	Browser string // "Chrome", "Safari", ... or, for a bot, its name ("Googlebot", "curl")
	Version string // major version of the browser
	OS      string // "Windows", "macOS", "iOS", "iPadOS", "Android", "Linux", "ChromeOS"
	Device  string // one of the device classes above
	Bot     bool   // a crawler, monitor, script or library, not a person's browser
}

// Hints are the User-Agent client hints that Chromium browsers send on HTTPS
// without being asked. They are more reliable than the User-Agent, which
// Chrome has frozen.
type Hints struct {
	Mobile   string // Sec-CH-UA-Mobile: "?1" or "?0"
	Platform string // Sec-CH-UA-Platform, quoted: "\"Windows\""
}

// botWords mark a User-Agent as automated wherever they appear (lower case).
var botWords = []string{
	"bot", "crawl", "spider", "slurp", "scrap", "fetcher", "facebookexternalhit", "headless",
	"lighthouse", "pingdom", "uptime", "monitor", "statuscake", "check_http", "nagios",
	"zgrab", "masscan", "nmap", "nuclei", "censys", "expanse", "scan", "preview", "feed",
	"archive", "httrack", "phantomjs", "selenium", "puppeteer", "playwright", "cypress",
}

// tools are HTTP libraries and command line clients: the first product
// token names them.
var tools = map[string]string{
	"curl": "curl", "wget": "Wget", "python-requests": "python-requests", "python-urllib": "Python urllib",
	"python-httpx": "python-httpx", "aiohttp": "aiohttp", "go-http-client": "Go http client", "java": "Java",
	"okhttp": "OkHttp", "apache-httpclient": "Apache HttpClient", "libwww-perl": "libwww-perl",
	"axios": "axios", "node-fetch": "node-fetch", "undici": "undici", "node": "Node.js", "postmanruntime": "Postman",
	"insomnia": "Insomnia", "httpie": "HTTPie", "ruby": "Ruby", "guzzlehttp": "Guzzle", "php": "PHP",
	"powershell": "PowerShell", "dart": "Dart", "reqwest": "reqwest", "rest-client": "rest-client",
	"winhttp": "WinHTTP",
}

// ParseAgent reads a User-Agent header. An empty one is treated as a bot:
// browsers always send it.
func ParseAgent(ua string, h Hints) Agent {
	if ua == "" {
		return Agent{Browser: "(no user agent)", Device: Bot, Bot: true}
	}
	low := strings.ToLower(ua)

	// A library or command line tool names itself first: "curl/8.5.0".
	first := low
	if i := strings.IndexAny(first, "/ ;("); i >= 0 {
		first = first[:i]
	}
	if name, ok := tools[first]; ok && name != "" {
		return Agent{Browser: name, Device: Bot, Bot: true, OS: osOf(ua, low, h)}
	}
	for _, w := range botWords {
		if strings.Contains(low, w) && !(w == "bot" && strings.Contains(low, "cubot")) { // CUBOT is a phone maker
			return Agent{Browser: botName(ua, low), Device: Bot, Bot: true}
		}
	}
	if !strings.HasPrefix(low, "mozilla/") && !strings.HasPrefix(low, "opera") && !strings.Contains(low, "applewebkit") {
		// Not a browser and not a tool we know: an app or a script.
		name := ua
		if i := strings.IndexAny(name, "/ ;("); i > 0 {
			name = name[:i]
		}
		return Agent{Browser: clip(name, 40), Device: Other, OS: osOf(ua, low, h)}
	}

	a := Agent{OS: osOf(ua, low, h)}
	a.Browser, a.Version = browserOf(ua)
	a.Device = deviceOf(low, a.OS, h)
	return a
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// botName picks the product token that names the bot: the one with "bot",
// "crawler" or "spider" in it, or failing that, the first that is not a
// browser's.
func botName(ua, low string) string {
	tokens := strings.FieldsFunc(ua, func(r rune) bool { return r == ' ' || r == ';' || r == '(' || r == ')' || r == ',' })
	pick := ""
	for _, t := range tokens {
		lt := strings.ToLower(t)
		if strings.HasPrefix(lt, "+http") || strings.HasPrefix(lt, "http") || strings.Contains(lt, "@") {
			continue
		}
		name := t
		if i := strings.IndexByte(name, '/'); i >= 0 {
			name = name[:i]
		}
		ln := strings.ToLower(name)
		if strings.Contains(ln, "bot") || strings.Contains(ln, "crawl") || strings.Contains(ln, "spider") {
			return clip(name, 40)
		}
		if pick == "" && name != "" && !isBrowserToken(ln) {
			pick = name
		}
	}
	switch {
	case strings.Contains(low, "headlesschrome"):
		return "Headless Chrome"
	case strings.Contains(low, "facebookexternalhit"):
		return "facebookexternalhit"
	case pick != "":
		return clip(pick, 40)
	}
	return "(other bot)"
}

func isBrowserToken(t string) bool {
	switch t {
	case "mozilla", "applewebkit", "khtml", "like", "gecko", "chrome", "safari", "mobile", "compatible", "version",
		"windows", "nt", "linux", "x11", "macintosh", "intel", "mac", "os", "x", "u", "en", "en-us", "win64", "x64", "wow64", "android", "iphone", "cpu":
		return true
	}
	return false
}

// browserOf names the browser. The order matters: most browsers also claim
// to be Chrome and Safari.
func browserOf(ua string) (string, string) {
	for _, b := range []struct{ token, name string }{
		{"EdgA/", "Edge"}, {"EdgiOS/", "Edge"}, {"Edg/", "Edge"}, {"Edge/", "Edge"},
		{"OPR/", "Opera"}, {"OPiOS/", "Opera"}, {"Opera/", "Opera"},
		{"SamsungBrowser/", "Samsung Internet"}, {"YaBrowser/", "Yandex Browser"}, {"Vivaldi/", "Vivaldi"},
		{"UCBrowser/", "UC Browser"}, {"DuckDuckGo/", "DuckDuckGo"}, {"Whale/", "Whale"},
		{"FBAV/", "Facebook app"}, {"Instagram ", "Instagram app"}, {"Line/", "LINE app"},
		{"FxiOS/", "Firefox"}, {"Firefox/", "Firefox"},
		{"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Chromium/", "Chromium"},
	} {
		if i := strings.Index(ua, b.token); i >= 0 {
			return b.name, major(ua[i+len(b.token):])
		}
	}
	if strings.Contains(ua, "Safari/") || strings.Contains(ua, "AppleWebKit/") {
		if i := strings.Index(ua, "Version/"); i >= 0 {
			return "Safari", major(ua[i+len("Version/"):])
		}
		if strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad") {
			return "Safari (in-app)", ""
		}
		return "Safari", ""
	}
	if strings.Contains(ua, "Trident/") || strings.Contains(ua, "MSIE ") {
		if i := strings.Index(ua, "MSIE "); i >= 0 {
			return "Internet Explorer", major(ua[i+len("MSIE "):])
		}
		return "Internet Explorer", "11"
	}
	return "(other browser)", ""
}

func major(s string) string {
	n := 0
	for n < len(s) && n < 6 && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return s[:n]
}

func osOf(ua, low string, h Hints) string {
	switch strings.Trim(h.Platform, `"`) {
	case "Windows":
		return "Windows"
	case "macOS":
		return "macOS"
	case "Android":
		return "Android"
	case "Chrome OS", "ChromeOS":
		return "ChromeOS"
	case "Linux":
		if !strings.Contains(low, "android") {
			return "Linux"
		}
	case "iOS":
		return "iOS"
	}
	switch {
	case strings.Contains(ua, "iPad"):
		return "iPadOS"
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPod"):
		return "iOS"
	case strings.Contains(low, "android"):
		return "Android"
	case strings.Contains(ua, "Windows Phone"):
		return "Windows Phone"
	case strings.Contains(ua, "Windows"):
		return "Windows"
	case strings.Contains(ua, "CrOS"):
		return "ChromeOS"
	case strings.Contains(ua, "Mac OS X") || strings.Contains(ua, "Macintosh"):
		return "macOS"
	case strings.Contains(ua, "Tizen"):
		return "Tizen"
	case strings.Contains(low, "web0s") || strings.Contains(low, "webos"):
		return "webOS"
	case strings.Contains(ua, "Linux") || strings.Contains(ua, "X11"):
		return "Linux"
	}
	return ""
}

func deviceOf(low, os string, h Hints) string {
	switch {
	case strings.Contains(low, "smart-tv") || strings.Contains(low, "smarttv") || strings.Contains(low, "googletv") ||
		strings.Contains(low, "appletv") || strings.Contains(low, "crkey") || strings.Contains(low, "hbbtv") ||
		strings.Contains(low, "roku") || strings.Contains(low, "; aft") || // Amazon Fire TV: "; AFTMM Build/..."
		((os == "Tizen" || os == "webOS") && !strings.Contains(low, "mobile")):
		return TV
	case strings.Contains(low, "ipad") || strings.Contains(low, "tablet") || strings.Contains(low, "kindle") || strings.Contains(low, "silk/"):
		return Tablet
	}
	switch {
	case h.Mobile == "?1":
		return Mobile
	case strings.Contains(low, "mobi") || strings.Contains(low, "iphone") || strings.Contains(low, "ipod") || os == "Windows Phone":
		return Mobile
	case os == "Android":
		return Tablet // Android without "Mobile" is a tablet
	case os == "Windows" || os == "macOS" || os == "Linux" || os == "ChromeOS":
		return Desktop
	}
	return Other
}
