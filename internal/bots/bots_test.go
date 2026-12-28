package bots

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/store"
)

type clock struct{ t atomic.Pointer[time.Time] }

func (c *clock) now() time.Time      { return *c.t.Load() }
func (c *clock) set(t time.Time)     { c.t.Store(&t) }
func (c *clock) add(d time.Duration) { c.set(c.now().Add(d)) }

func newTestManager(t *testing.T, crawlers []Crawler) (*Manager, *clock, string) {
	t.Helper()
	dir := t.TempDir()
	c := &clock{}
	c.set(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	if crawlers == nil {
		crawlers = []Crawler{}
	}
	m := New(Options{ConfDir: filepath.Join(dir, "conf"), DataDir: filepath.Join(dir, "data"), Now: c.now, Crawlers: crawlers,
		Reload: func(context.Context) error { return nil }})
	return m, c, dir
}

func list(t *testing.T, m *Manager, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(nginx.BotsDir(m.opt.ConfDir), name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hostWith(id int64, b store.BotOptions) store.ProxyHost {
	return store.ProxyHost{ID: id, Enabled: true, Options: store.NginxOptions{Bots: &b}}
}

func TestParseCrawlerList(t *testing.T) {
	nets, err := parseCrawlerList(strings.NewReader(`{"creationTime":"x","prefixes":[{"ipv4Prefix":"66.249.64.1/27"},{"ipv6Prefix":"2001:4860:4801:10::/64"}]}`))
	if err != nil || len(nets) != 2 || nets[0].String() != "66.249.64.0/27" {
		t.Fatalf("got %v %v", nets, err)
	}
	for _, bad := range []string{`{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}`, `{"prefixes":[{"ipv4Prefix":"x"}]}`, `<html>`} {
		if _, err := parseCrawlerList(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestCrawlerLists(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() || r.URL.Path == "/broken.json" {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"prefixes":[{"ipv4Prefix":"10.9.0.0/16"}]}`)
	}))
	defer srv.Close()
	m, c, _ := newTestManager(t, []Crawler{
		{Name: "good", Pattern: "goodbot", URLs: []string{srv.URL + "/good.json"}},
		{Name: "bad", Pattern: "badbot", URLs: []string{srv.URL + "/good.json", srv.URL + "/broken.json"}},
	})
	ctx := context.Background()
	// Nothing is downloaded while no host uses bot protection.
	m.Prepare(ctx, store.Config{})
	if m.refreshCrawlers(ctx, true) {
		t.Fatal("downloaded without a host that needs it")
	}
	m.Prepare(ctx, store.Config{ProxyHosts: []store.ProxyHost{hostWith(1, store.BotOptions{VerifyCrawlers: true})}})
	if !m.refreshCrawlers(ctx, true) || !m.writeCrawlerLists() {
		t.Fatal("no change after the first download")
	}
	// Only operators whose lists all downloaded are claimed.
	if got := list(t, m, nginx.BotListClaims); !strings.Contains(got, `"~*(goodbot)" good;`) || strings.Contains(got, "badbot") {
		t.Errorf("claims:\n%s", got)
	}
	if got := list(t, m, nginx.BotListCrawlers); !strings.Contains(got, "10.9.0.0/16 good;") {
		t.Errorf("crawlers:\n%s", got)
	}
	st := m.Status()
	if st.Crawlers[0].Networks != 1 || st.Crawlers[1].Error == "" {
		t.Errorf("status: %+v", st.Crawlers)
	}
	// A failed refresh keeps the last good networks.
	fail.Store(true)
	c.add(25 * time.Hour)
	m.refreshCrawlers(ctx, false)
	m.writeCrawlerLists()
	if got := list(t, m, nginx.BotListClaims); !strings.Contains(got, "goodbot") {
		t.Errorf("networks lost after a failed download:\n%s", got)
	}
	// They survive a restart.
	m.saveState()
	m2 := New(m.opt)
	if !m2.isCrawler(netip.MustParseAddr("10.9.1.1")) {
		t.Error("crawler networks not kept across a restart")
	}
}

func TestRangePrefixes(t *testing.T) {
	for _, tc := range []struct{ first, last, want string }{
		{"10.0.0.0", "10.0.0.255", "10.0.0.0/24"},
		{"10.0.0.0", "10.0.1.127", "10.0.0.0/24 10.0.1.0/25"},
		{"10.0.0.1", "10.0.0.6", "10.0.0.1/32 10.0.0.2/31 10.0.0.4/31 10.0.0.6/32"},
		{"0.0.0.0", "255.255.255.255", "0.0.0.0/0"},
		{"2001:db8::", "2001:db8::ffff", "2001:db8::/112"},
	} {
		var got []string
		for _, p := range rangePrefixes(netip.MustParseAddr(tc.first), netip.MustParseAddr(tc.last)) {
			got = append(got, p.String())
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s-%s: got %v, want %s", tc.first, tc.last, got, tc.want)
		}
	}
	// Neighbours of the same country are joined; others are not.
	var out []string
	a := &aggregator{out: func(p netip.Prefix, cc string) { out = append(out, p.String()+" "+cc) }}
	for _, x := range []struct{ p, cc string }{
		{"10.0.0.0/25", "DE"}, {"10.0.0.128/25", "DE"}, {"10.0.1.0/24", "FR"}, {"10.0.3.0/24", "FR"}, {"255.255.255.255/32", "FR"}, {"::/127", "FR"},
	} {
		a.add(netip.MustParsePrefix(x.p), x.cc)
	}
	a.flush()
	if got := strings.Join(out, ","); got != "10.0.0.0/24 DE,10.0.1.0/24 FR,10.0.3.0/24 FR,255.255.255.255/32 FR,::/127 FR" {
		t.Errorf("aggregated: %s", got)
	}
}

func TestCountryListWithoutDatabase(t *testing.T) {
	m, _, _ := newTestManager(t, nil)
	ctx := context.Background()
	m.Prepare(ctx, store.Config{ProxyHosts: []store.ProxyHost{hostWith(1, store.BotOptions{CountryMode: "allow", Countries: []string{"DE"}})}})
	// No database: every address is "unknown", which country rules let through.
	if got := list(t, m, nginx.BotListCountries); !strings.Contains(got, "default ZZ;") {
		t.Errorf("countries:\n%s", got)
	}
	if st := m.Status(); st.Countries.Database || st.Countries.Error == "" || len(st.Countries.Wanted) != 1 {
		t.Errorf("status: %+v", st.Countries)
	}
}

func TestAutoBan(t *testing.T) {
	m, c, _ := newTestManager(t, nil)
	ctx := context.Background()
	m.Prepare(ctx, store.Config{
		Defaults:   store.NginxOptions{RealIPFrom: []string{"192.0.2.0/24"}},
		ProxyHosts: []store.ProxyHost{hostWith(1, store.BotOptions{AutoBan: true, BanProbes: 2, BanNotFound: 3, BanMinutes: 10}), hostWith(2, store.BotOptions{BlockProbes: true})},
	})
	row := func(host uint32, ip string, status uint16, blocked string) {
		m.Observe(&analytics.Row{HostID: host, ClientIP: ip, Status: status, Blocked: blocked})
	}
	row(1, "203.0.113.5", 444, "probe")
	if len(m.Bans()) != 0 {
		t.Fatal("banned after one probe")
	}
	row(1, "203.0.113.5", 444, "probe")
	if b := m.Bans(); len(b) != 1 || b[0].Addr != "203.0.113.5" || b[0].Reason != "probe" {
		t.Fatalf("bans: %+v", b)
	}
	// Hosts without automatic bans do not count.
	for range 10 {
		row(2, "203.0.113.6", 444, "probe")
	}
	// "Not found" counts per minute.
	row(1, "2001:db8::7", 404, "")
	row(1, "2001:db8::7", 404, "")
	c.add(2 * time.Minute)
	row(1, "2001:db8::7", 404, "")
	if len(m.Bans()) != 1 {
		t.Fatal("counted across minutes")
	}
	row(1, "2001:db8::7", 404, "")
	row(1, "2001:db8::7", 404, "")
	if len(m.Bans()) != 2 {
		t.Fatalf("not banned after 3 in a minute: %+v", m.Bans())
	}
	// Trusted proxies are never banned.
	for range 5 {
		row(1, "192.0.2.10", 444, "probe")
	}
	if len(m.Bans()) != 2 {
		t.Fatal("a trusted proxy was banned")
	}
	if _, err := m.BanAddr("192.0.2.10", time.Hour); err == nil {
		t.Fatal("a trusted proxy can be banned by hand")
	}
	if !m.writeBanList() {
		t.Fatal("ban list not written")
	}
	// Automatic bans apply on the host that made them; IPv6 per /64.
	if got := list(t, m, nginx.BotListBans); !strings.Contains(got, "203.0.113.5/32 \",1,\";\n") || !strings.Contains(got, "2001:db8::/64 \",1,\";\n") {
		t.Errorf("bans:\n%s", got)
	}
	// Another address of the same IPv6 network is already banned there.
	row(1, "2001:db8::8", 404, "")
	row(1, "2001:db8::8", 404, "")
	row(1, "2001:db8::8", 404, "")
	if len(m.Bans()) != 2 {
		t.Fatalf("the same /64 was banned twice: %+v", m.Bans())
	}
	// Bans are kept across a restart, and run out.
	m.saveState()
	m2 := New(m.opt)
	if len(m2.Bans()) != 2 {
		t.Fatalf("bans after a restart: %+v", m2.Bans())
	}
	c.add(11 * time.Minute)
	m.expire()
	if len(m.Bans()) != 0 || !m.writeBanList() {
		t.Fatalf("bans did not run out: %+v", m.Bans())
	}
	// By hand.
	if _, err := m.BanAddr("::ffff:198.51.100.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	m.writeBanList()
	if got := list(t, m, nginx.BotListBans); !strings.Contains(got, "198.51.100.1/32 \"*\";\n") {
		t.Errorf("a manual ban does not apply everywhere:\n%s", got)
	}
	if !m.Unban("198.51.100.1") || m.Unban("198.51.100.1") {
		t.Fatal("unban")
	}
	if _, err := m.BanAddr("2001:db8::/32", time.Hour); err == nil {
		t.Fatal("a ban may cover more than a /64")
	}
}

// One "not found" on a host with the lowest thresholds must not lock an
// address out of other hosts, the admin interface or the MCP service.
func TestAutoBanStaysOnItsHost(t *testing.T) {
	m, _, _ := newTestManager(t, nil)
	low := store.BotOptions{AutoBan: true, BanNotFound: 1, BanMinutes: 43200}
	m.Prepare(context.Background(), store.Config{ProxyHosts: []store.ProxyHost{hostWith(7, low), hostWith(8, store.BotOptions{AutoBan: true})}})
	m.Observe(&analytics.Row{HostID: 7, ClientIP: "203.0.113.9", Status: 404})
	m.writeBanList()
	got := list(t, m, nginx.BotListBans)
	if !strings.Contains(got, "203.0.113.9/32 \",7,\";") || strings.Contains(got, "\"*\"") {
		t.Fatalf("ban list:\n%s", got)
	}
}

func TestChallenge(t *testing.T) {
	m, _, _ := newTestManager(t, nil)
	m.Prepare(context.Background(), store.Config{BotSecret: "k3y",
		ProxyHosts: []store.ProxyHost{hostWith(7, store.BotOptions{Challenge: "all", ChallengeBits: 8, ChallengeHours: 2})}})
	h := m.ChallengeHandler()
	do := func(method, path string, body url.Values, host string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != nil {
			r = httptest.NewRequest(method, path, strings.NewReader(body.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("X-Ngmym-Host", host)
		r.Header.Set("X-Real-IP", "203.0.113.9")
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", nginx.ChallengePath, nil, "8"); w.Code != 404 {
		t.Fatalf("a host without the challenge got %d", w.Code)
	}
	w := do("GET", nginx.ChallengePath, nil, "7")
	if w.Code != 403 || !strings.Contains(w.Body.String(), "Checking your browser") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "nonce-") {
		t.Fatalf("page: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	i := strings.Index(body, `var seed = "`) + len(`var seed = "`)
	seed := body[i : i+strings.Index(body[i:], `"`)]
	if !m.checkSeed(seed, "k3y", "203.0.113.9", 7) || m.checkSeed(seed, "k3y", "203.0.113.10", 7) || m.checkSeed(seed, "k3y", "203.0.113.9", 8) {
		t.Fatal("seed is not bound to address and host")
	}
	// A wrong answer, then a right one.
	nonce := 0
	for leadingZeroBits(seed, strconv.Itoa(nonce)) < 8 {
		nonce++
	}
	wrong := nonce + 1
	for leadingZeroBits(seed, strconv.Itoa(wrong)) >= 8 {
		wrong++
	}
	if w := do("POST", verifyPath, url.Values{"seed": {seed}, "nonce": {strconv.Itoa(wrong)}}, "7"); w.Code != 403 {
		t.Fatalf("wrong answer accepted: %d", w.Code)
	}
	w = do("POST", verifyPath, url.Values{"seed": {seed}, "nonce": {strconv.Itoa(nonce)}}, "7")
	if w.Code != 204 {
		t.Fatalf("right answer: %d %s", w.Code, w.Body.String())
	}
	cookies := map[string]*http.Cookie{}
	for _, c := range w.Result().Cookies() {
		cookies[c.Name] = c
	}
	e, hc := cookies["ngmym_e"], cookies["ngmym_h"]
	if e == nil || hc == nil || !hc.HttpOnly || !hc.Secure || hc.MaxAge != 7200 {
		t.Fatalf("cookies: %+v", w.Result().Cookies())
	}
	// What nginx's secure_link_md5 line computes (see package nginx).
	sum := md5.Sum([]byte(e.Value + "|203.0.113.9|7|k3y"))
	if hc.Value != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatal("the cookie does not match what nginx checks")
	}
	exp, _ := strconv.ParseInt(e.Value, 10, 64)
	if want := m.opt.Now().Add(2 * time.Hour).Unix(); exp != want {
		t.Fatalf("expiry %d, want %d", exp, want)
	}
}
