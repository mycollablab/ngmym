//go:build !lite

package analytics

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeEnrichment struct{ geo, short atomic.Bool }

func (f *fakeEnrichment) Agent(ua string) (string, string, string, string, bool) {
	if strings.HasPrefix(ua, "curl") || ua == "" {
		return "curl", "", "", "bot", true
	}
	return "Firefox", "133", "Linux", "desktop", false
}

func (f *fakeEnrichment) RefDomain(ref string) (string, string) {
	if ref == "" {
		return "", "direct"
	}
	d := strings.TrimPrefix(strings.TrimPrefix(ref, "https://"), "www.")
	d, _, _ = strings.Cut(d, "/")
	if d == "google.com" {
		return d, "search"
	}
	return d, "website"
}

func (f *fakeEnrichment) Place(ip string) (string, string, string, uint32, string, bool, bool) {
	if !f.geo.Load() {
		return "", "", "", 0, "", false, false
	}
	if strings.HasPrefix(ip, "10.0.0.") {
		return "DE", "", "", 3320, "Telekom", false, true
	}
	return "", "", "", 0, "", false, true
}

func (f *fakeEnrichment) GeoReady() bool   { return f.geo.Load() }
func (f *fakeEnrichment) ShortenIPs() bool { return f.short.Load() }
func (f *fakeEnrichment) ShortenIP(ip string) string {
	if i := strings.LastIndexByte(ip, '.'); i > 0 {
		return ip[:i] + ".0"
	}
	return ip
}

// A partition written by an older version gets the new columns and its rows
// filled in; then locations once a database is there; then addresses
// shortened once that is switched on.
func TestBackfill(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "a.duckdb")
	db, err := Open(ctx, Options{Path: path, MemoryLimit: "256MiB", Threads: 2, ReadPool: 2}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	old := tableFor(dayOf(now.Add(-24 * time.Hour)))
	if _, err := db.Read().ExecContext(ctx, fmt.Sprintf(strings.Replace(createPartitionSQL, enrichColumnsSQL, "", 1), old)); err != nil {
		t.Fatal(err)
	}
	base := now.Add(-24 * time.Hour)
	for i, r := range []struct{ path, ip, ua, ref, query, host string }{
		{"/", "10.0.0.1", "Mozilla/5.0 Firefox", "https://www.google.com/", "utm_source=News%20Letter", "example.com"},
		{"/app.js", "10.0.0.1", "Mozilla/5.0 Firefox", "https://www.example.com/", "", "example.com"},
		{"/about", "10.0.0.2", "curl/8", "", "", "example.com"},
		{"/api/x", "192.0.2.4", "Mozilla/5.0 Firefox", "", "", "example.com"},
	} {
		if _, err := db.Read().ExecContext(ctx, "INSERT INTO "+old+` (ts, host_id, host, client_ip, method, path, query, status, user_agent, referer, request_id)
			VALUES (?, 1, ?, ?, 'GET', ?, nullif(?, ''), 200, ?, nullif(?, ''), ?)`,
			base.Add(time.Duration(i)*time.Minute), r.host, r.ip, r.path, r.query, r.ua, r.ref, fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	rows := make(chan Row, 10)
	w, err := NewWriter(ctx, db, rows, WriterOptions{FlushRows: 10, FlushInterval: 10 * time.Millisecond,
		Retention: func() time.Duration { return retention }, Now: func() time.Time { return now }}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	go w.Run()
	defer func() { close(rows); <-w.Stopped(); db.Close() }()

	fe := &fakeEnrichment{}
	b := &Backfill{W: w, DB: db, E: fe, Log: quiet, salts: map[string]string{}}
	if err := b.pass(ctx); err != nil {
		t.Fatal(err)
	}
	type got struct {
		path, browser, device, source, ref, utm, country, ip string
		bot, page                                            bool
		visitor                                              uint64
		ev                                                   int
	}
	read := func() map[string]got {
		out := map[string]got{}
		r, err := db.Read().QueryContext(ctx, `SELECT path, coalesce(browser, ''), coalesce(device, ''), coalesce(source, ''),
			coalesce(ref_domain, ''), coalesce(utm_source, ''), coalesce(country, ''), client_ip, is_bot, page_view, visitor, ev FROM `+old)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		for r.Next() {
			var g got
			if err := r.Scan(&g.path, &g.browser, &g.device, &g.source, &g.ref, &g.utm, &g.country, &g.ip, &g.bot, &g.page, &g.visitor, &g.ev); err != nil {
				t.Fatal(err)
			}
			out[g.path] = g
		}
		return out
	}
	g := read()
	if x := g["/"]; x.browser != "Firefox" || x.device != "desktop" || x.source != "search" || x.ref != "google.com" ||
		x.utm != "news letter" || !x.page || x.bot || x.visitor == 0 || x.ev != EnrichedBasic || x.country != "" {
		t.Errorf("/: %+v", x)
	}
	if x := g["/app.js"]; x.source != "internal" || x.page {
		t.Errorf("/app.js: %+v", x)
	}
	if x := g["/about"]; !x.bot || x.source != "direct" || !x.page {
		t.Errorf("/about: %+v", x)
	}
	if x := g["/api/x"]; x.page {
		t.Errorf("/api/x counted as a page view: %+v", x)
	}
	if g["/"].visitor != g["/app.js"].visitor || g["/"].visitor == g["/api/x"].visitor {
		t.Errorf("visitor ids: %d %d %d", g["/"].visitor, g["/app.js"].visitor, g["/api/x"].visitor)
	}

	// The IP database arrives.
	fe.geo.Store(true)
	if err := b.pass(ctx); err != nil {
		t.Fatal(err)
	}
	g = read()
	if x := g["/"]; x.country != "DE" || x.ev != EnrichedBasic|EnrichedGeo {
		t.Errorf("geo: %+v", x)
	}
	if x := g["/api/x"]; x.country != "" || x.ev != EnrichedBasic|EnrichedGeo {
		t.Errorf("unknown address: %+v", x)
	}

	// Shortening is switched on: addresses change, visitor ids do not.
	visitor := g["/"].visitor
	fe.short.Store(true)
	if err := b.pass(ctx); err != nil {
		t.Fatal(err)
	}
	g = read()
	if x := g["/"]; x.ip != "10.0.0.0" || x.visitor != visitor || x.ev != EnrichedBasic|EnrichedGeo|EnrichedShortIP {
		t.Errorf("shortened: %+v", x)
	}

	// Nothing left to do: a further pass finds no hours.
	if h, err := b.hoursToDo(ctx, old, b.want()); err != nil || len(h) != 0 {
		t.Errorf("hours left: %v %v", h, err)
	}

	// Queries on the filled-in rows.
	q := NewQuerier(db, w.Partitions, 2, 10*time.Second)
	f := Filter{From: now.Add(-48 * time.Hour), To: now}
	s, err := q.Summary(ctx, f)
	if err != nil || s.Requests != 4 || s.PageViews != 2 || s.BotRequests != 1 || s.Visitors < 2 {
		t.Errorf("summary: %+v %v", s, err)
	}
	f.Traffic = "humans"
	f.PageViews = true
	top, err := q.TopBy(ctx, f, "source", "visitors", 10)
	if err != nil || len(top) != 1 || *top[0].Key != "search" || top[0].PageViews != 1 || top[0].Visitors != 1 {
		t.Errorf("top sources: %+v %v", top, err)
	}
	f = Filter{From: now.Add(-48 * time.Hour), To: now, Match: []Match{{"country", "DE"}, {"asn", "3320"}}}
	top, err = q.Top(ctx, f, "asn", 10)
	if err != nil || len(top) != 1 || *top[0].Key != "3320" || top[0].Label == nil || *top[0].Label != "Telekom" || top[0].Requests != 3 {
		t.Errorf("top networks: %+v %v", top, err)
	}
}
