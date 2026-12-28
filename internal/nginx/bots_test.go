package nginx

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mycollablab/ngmym/internal/store"
)

func TestBotProtection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, "bots.secret", "s3cr3t"); err != nil {
		t.Fatal(err)
	}
	h1, p1 := backend(t, "one")
	host := e.addHost(store.ProxyHost{
		Enabled: true, Domains: []string{"bots.example.com"}, ForwardScheme: "http", Analytics: true,
		Upstreams: []store.Upstream{{Host: h1, Port: p1, Weight: 1}},
		Options: store.NginxOptions{Bots: &store.BotOptions{
			Categories:     map[string]string{"ai": "block", "seo": "limit", "empty": "block"},
			LimitPerMinute: 1, LimitBurst: 1, RobotsTxt: true,
			VerifyCrawlers: true, BlockProbes: true, AutoBan: true,
			CountryMode: "block", Countries: []string{"DE"},
			Challenge: "paths", ChallengePaths: []string{"/login"},
		}},
	})
	// Lists as package bots writes them: Googlebot's network is 10.9.0.0/16
	// (not ours), 127.0.0.2 is banned, 127.0.0.3 is in Germany.
	write := func(name, body string) {
		if _, err := WriteBotList(e.p.ConfDir, name, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	write(BotListClaims, "\"~*googlebot\" google;\n")
	write(BotListCrawlers, "10.9.0.0/16 google;\n")
	// 127.0.0.2 is banned by this host, 127.0.0.4 by another one only,
	// 127.0.0.5 everywhere (by hand).
	write(BotListBans, fmt.Sprintf("127.0.0.2/32 \",%d,\";\n127.0.0.4/32 \",%d,\";\n127.0.0.5/32 \"*\";\n", host.ID, host.ID+1000))
	write(BotListCountries, "default \"\";\n127.0.0.3 DE;\n127.0.0.0/8 --;\n")
	if res := e.apply(); !res.OK() {
		b, _ := os.ReadFile(filepath.Join(e.p.ConfDir, "live", "hosts", fmt.Sprintf("proxy_%d.conf", host.ID)))
		t.Fatalf("apply: %+v\n%s", res, b)
	}

	ua := func(s string) map[string]string { return map[string]string{"User-Agent": s} }
	browser := ua("Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
	check := func(name string, want int, path string, hdr map[string]string) string {
		t.Helper()
		code, body, _ := e.request("GET", "bots.example.com", path, nil, hdr)
		if code != want {
			t.Errorf("%s: got %d, want %d (%s)", name, code, want, body)
		}
		return string(body)
	}
	check("browser", 200, "/", browser)
	check("AI crawler", 403, "/", ua("Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"))
	check("no User-Agent", 403, "/", map[string]string{"User-Agent": ""})
	// 444: nginx closes the connection without an answer.
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/.env", e.p.HTTPPort), nil)
	req.Host = "bots.example.com"
	if resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req); err == nil {
		resp.Body.Close()
		t.Errorf("probe: got %d, want the connection closed", resp.StatusCode)
	}
	check("false Googlebot", 403, "/", ua("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"))
	check("unclaimed crawler", 200, "/", ua("Mozilla/5.0 (compatible; DuckDuckBot/1.1)"))
	if body := check("robots.txt", 200, "/robots.txt", browser); !strings.Contains(body, "User-agent: GPTBot\n") || !strings.Contains(body, "User-agent: AhrefsBot\n") {
		t.Errorf("robots.txt: %q", body)
	}
	seo := ua("Mozilla/5.0 (compatible; AhrefsBot/7.0)")
	check("SEO crawler, first", 200, "/", seo)
	check("SEO crawler, burst", 200, "/", seo)
	check("SEO crawler, limited", 429, "/", seo)

	// The challenge: a page from ngmym (here: nothing listens, so 502) until
	// the cookie nginx expects is present.
	check("challenge without cookie", 502, "/login", browser)
	exp := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	sum := md5.Sum([]byte(exp + "|127.0.0.1|" + strconv.FormatInt(host.ID, 10) + "|s3cr3t"))
	cookie := "ngmym_h=" + base64.RawURLEncoding.EncodeToString(sum[:]) + "; ngmym_e=" + exp
	check("challenge with cookie", 200, "/login", map[string]string{"User-Agent": browser["User-Agent"], "Cookie": cookie})
	check("challenge with a cookie for another address", 502, "/login", map[string]string{"User-Agent": browser["User-Agent"],
		"Cookie": "ngmym_h=" + base64.RawURLEncoding.EncodeToString(sum[:8]) + "; ngmym_e=" + exp})
	check("path not challenged", 200, "/other", browser)
	check("challenged path in capitals", 502, "/LOGIN", browser)

	// Bans and countries depend on the client address: connect from others.
	from := func(src, path string, hdr map[string]string) int {
		t.Helper()
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 3 * time.Second}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", e.p.HTTPPort, path), nil)
		req.Host = "bots.example.com"
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("from %s: %v", src, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := from("127.0.0.2", "/", browser); c != 403 {
		t.Errorf("banned address: %d", c)
	}
	if c := from("127.0.0.5", "/", browser); c != 403 {
		t.Errorf("address banned everywhere: %d", c)
	}
	if c := from("127.0.0.4", "/", browser); c != 200 {
		t.Errorf("an address another host banned was refused: %d", c)
	}
	if c := from("127.0.0.3", "/", browser); c != 403 {
		t.Errorf("blocked country: %d", c)
	}
	if c := from("127.0.0.3", "/.well-known/acme-challenge/x", browser); c == 403 {
		t.Errorf("a certificate challenge from a blocked country was blocked")
	}
	if c := from("127.0.0.4", "/", browser); c != 200 {
		t.Errorf("private network: %d", c)
	}

	// Allow mode: only listed countries, private networks and unknown pass.
	host.Options.Bots = &store.BotOptions{CountryMode: "allow", Countries: []string{"FR"}}
	write(BotListCountries, "default \"\";\n127.0.0.3 DE;\n127.0.0.5 FR;\n127.0.0.6 ZZ;\n")
	e.update(host)
	// 127.0.0.7 passed the old rule (block DE) and fails the new one, so
	// once it is refused every worker runs the new configuration.
	// Old workers keep taking connections for a moment after a reload, so
	// wait for several refusals in a row.
	e.settle(func() bool {
		for range 10 {
			if from("127.0.0.7", "/", browser) != 403 {
				return false
			}
		}
		return true
	})
	for src, want := range map[string]int{"127.0.0.3": 403, "127.0.0.5": 200, "127.0.0.6": 200, "127.0.0.7": 403} {
		if c := from(src, "/", browser); c != want {
			t.Errorf("allow FR, from %s: %d, want %d", src, c, want)
		}
	}
}
