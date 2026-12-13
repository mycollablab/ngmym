package enrich

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
)

func TestParseAgent(t *testing.T) {
	for _, c := range []struct {
		ua      string
		h       Hints
		browser string
		version string
		os      string
		device  string
		bot     bool
	}{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			Hints{}, "Chrome", "131", "Windows", Desktop, false},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
			Hints{}, "Edge", "131", "Windows", Desktop, false},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
			Hints{}, "Safari", "18", "macOS", Desktop, false},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			Hints{}, "Safari", "18", "iOS", Mobile, false},
		{"Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0 Mobile/15E148 Safari/604.1",
			Hints{}, "Chrome", "120", "iPadOS", Tablet, false},
		{"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
			Hints{}, "Chrome", "131", "Android", Mobile, false},
		{"Mozilla/5.0 (Linux; Android 13; SM-X200) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
			Hints{}, "Chrome", "120", "Android", Tablet, false},
		{"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36",
			Hints{}, "Samsung Internet", "25", "Android", Mobile, false},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", Hints{}, "Firefox", "133", "Linux", Desktop, false},
		{"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			Hints{}, "Chrome", "131", "ChromeOS", Desktop, false},
		// Client hints win over the frozen User-Agent.
		{"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			Hints{Mobile: "?1", Platform: `"Android"`}, "Chrome", "131", "Android", Mobile, false},
		{"Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko", Hints{}, "Internet Explorer", "11", "Windows", Desktop, false},
		{"Mozilla/5.0 (Linux; Android 9; AFTMM Build/PS7233) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36",
			Hints{}, "Chrome", "120", "Android", TV, false},

		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", Hints{}, "Googlebot", "", "", Bot, true},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0 Safari/537.36",
			Hints{}, "bingbot", "", "", Bot, true},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36",
			Hints{}, "Headless Chrome", "", "", Bot, true},
		{"curl/8.5.0", Hints{}, "curl", "", "", Bot, true},
		{"python-requests/2.31.0", Hints{}, "python-requests", "", "", Bot, true},
		{"Go-http-client/1.1", Hints{}, "Go http client", "", "", Bot, true},
		{"", Hints{}, "(no user agent)", "", "", Bot, true},
		{"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", Hints{}, "facebookexternalhit", "", "", Bot, true},
		// A phone maker whose name contains "bot".
		{"Mozilla/5.0 (Linux; Android 10; CUBOT X30) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
			Hints{}, "Chrome", "120", "Android", Mobile, false},
	} {
		a := ParseAgent(c.ua, c.h)
		if a.Browser != c.browser || a.Version != c.version || a.Device != c.device || a.Bot != c.bot || (!c.bot && a.OS != c.os) {
			t.Errorf("%q:\n got %+v\nwant browser=%s version=%s os=%s device=%s bot=%v", c.ua, a, c.browser, c.version, c.os, c.device, c.bot)
		}
	}
}

func TestReferrer(t *testing.T) {
	for _, c := range []struct{ ref, host, domain, source string }{
		{"", "example.com", "", SourceDirect},
		{"https://www.example.com/about", "example.com", "example.com", SourceInternal},
		{"https://example.com/", "www.example.com", "example.com", SourceInternal},
		{"https://www.google.co.uk/", "example.com", "google.co.uk", SourceSearch},
		{"https://www.google.com/", "example.com", "google.com", SourceSearch},
		{"https://duckduckgo.com/", "example.com", "duckduckgo.com", SourceSearch},
		{"https://t.co/abc", "example.com", "t.co", SourceSocial},
		{"https://old.reddit.com/r/x", "example.com", "old.reddit.com", SourceSocial},
		{"https://mail.google.com/mail/u/0/", "example.com", "mail.google.com", SourceEmail},
		{"android-app://com.google.android.gm/", "example.com", "com.google.android.gm", SourceEmail},
		{"https://blog.other.org/post", "example.com", "blog.other.org", SourceWebsite},
		{"https://google.evil.example/", "example.com", "google.evil.example", SourceWebsite},
	} {
		d, s := Referrer(c.ref, c.host)
		if d != c.domain || s != c.source {
			t.Errorf("Referrer(%q, %q) = %q, %q; want %q, %q", c.ref, c.host, d, s, c.domain, c.source)
		}
	}
}

func TestCampaignLanguagePageView(t *testing.T) {
	s, m, c := Campaign("a=1&utm_source=News%20Letter&utm_medium=email&utm_campaign=Winter+Sale")
	if s != "news letter" || m != "email" || c != "winter sale" {
		t.Errorf("Campaign = %q %q %q", s, m, c)
	}
	for in, want := range map[string]string{"en-US,en;q=0.9": "en", "de": "de", "zh_CN": "zh", "*": "", "": "", "x-klingon": ""} {
		if got := Language(in); got != want {
			t.Errorf("Language(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range []struct {
		method        string
		status        int
		path, sfd, ct string
		want          bool
	}{
		{"GET", 200, "/", "document", "text/html", true},
		{"GET", 200, "/", "empty", "application/json", false},
		{"GET", 200, "/app.js", "", "text/javascript", false},
		{"GET", 200, "/about", "", "text/html; charset=utf-8", true},
		{"GET", 304, "/about", "", "", true},
		{"GET", 200, "/logo.png", "", "", false},
		{"GET", 200, "/api/items", "", "", false},
		{"GET", 404, "/missing", "document", "text/html", false},
		{"POST", 200, "/form", "document", "text/html", false},
		{"GET", 301, "/old", "document", "", false},
	} {
		if got := PageView(c.method, c.status, c.path, c.sfd, c.ct); got != c.want {
			t.Errorf("PageView(%+v) = %v", c, got)
		}
	}
}

func TestShortenIP(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.77":          "203.0.113.0",
		"2001:db8:1234:5678::1": "2001:db8:1234::",
		"::ffff:198.51.100.9":   "198.51.100.0",
		"not an ip":             "not an ip",
	} {
		if got := ShortenIP(in); got != want {
			t.Errorf("ShortenIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVisitorSalts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "salt.json")
	s := NewSalts(path)
	day := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return day }
	a := s.Visitor(day.UnixMicro(), "example.com", "203.0.113.1", "UA")
	if b := s.Visitor(day.Add(time.Hour).UnixMicro(), "example.com", "203.0.113.1", "UA"); a != b {
		t.Fatal("same visitor, same day: ids differ")
	}
	if b := s.Visitor(day.UnixMicro(), "example.com", "203.0.113.2", "UA"); a == b {
		t.Fatal("different visitors share an id")
	}
	// A restart keeps today's salt.
	s2 := NewSalts(path)
	s2.now = s.now
	if b := s2.Visitor(day.UnixMicro(), "example.com", "203.0.113.1", "UA"); a != b {
		t.Fatal("restart changed the id")
	}
	// The next day the same visitor gets a new id; a late line from the
	// previous day still gets yesterday's for a few minutes.
	next := day.Add(12 * time.Hour)
	s2.now = func() time.Time { return next }
	if b := s2.Visitor(next.UnixMicro(), "example.com", "203.0.113.1", "UA"); a == b {
		t.Fatal("id did not change with the day")
	}
	if b := s2.Visitor(day.Add(11*time.Hour+59*time.Minute).UnixMicro(), "example.com", "203.0.113.1", "UA"); a != b {
		t.Fatal("late line lost yesterday's salt")
	}
	s2.now = func() time.Time { return next.Add(time.Hour) }
	if b := s2.Visitor(day.Add(11*time.Hour).UnixMicro(), "example.com", "203.0.113.1", "UA"); a == b {
		t.Fatal("yesterday's salt kept too long")
	}
}

func TestWorker(t *testing.T) {
	e := &Enricher{Salts: NewSalts(""), Geo: &GeoDB{}}
	w := e.Worker()
	r := analytics.Row{TS: time.Now().UnixMicro(), Method: "GET", Status: 200, Path: "/pricing", Query: "utm_source=hn",
		Host: "example.com", ClientIP: "203.0.113.5", Referer: "https://news.ycombinator.com/item?id=1",
		UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
		FetchDest: "document", AcceptLanguage: "fr-FR,fr;q=0.9"}
	w(&r)
	if r.Browser != "Firefox" || r.Device != Desktop || r.IsBot || !r.PageView || r.Source != SourceSocial ||
		r.RefDomain != "news.ycombinator.com" || r.UTMSource != "hn" || r.Lang != "fr" || r.Visitor == 0 ||
		r.Enriched != analytics.EnrichedBasic || r.Country != "" {
		t.Fatalf("%+v", r)
	}
	e.SetShortenIPs(true)
	r2 := analytics.Row{ClientIP: "203.0.113.5", UserAgent: r.UserAgent, Host: r.Host, TS: r.TS}
	w(&r2)
	if r2.ClientIP != "203.0.113.0" || r2.Enriched&analytics.EnrichedShortIP == 0 || r2.Visitor != r.Visitor {
		t.Fatalf("shortened: %+v (visitor must come from the full address)", r2)
	}
}
