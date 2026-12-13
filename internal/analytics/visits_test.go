//go:build !lite

package analytics

import (
	"context"
	"testing"
	"time"
)

func TestVisits(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	base := now.Add(-3 * time.Hour)
	id := 0
	pv := func(visitor uint64, at time.Duration, path, source string) {
		id++
		r := row(base.Add(at), 1, 200, path, 1000, id)
		r.Visitor, r.PageView, r.Source, r.Enriched = visitor, true, source, EnrichedBasic
		f.rows <- r
	}
	// Visitor 1: one visit of three pages over 10 minutes, then (after a
	// 40-minute gap) a second visit of one page.
	pv(1, 0, "/", "search")
	pv(1, 5*time.Minute, "/pricing", "internal")
	pv(1, 10*time.Minute, "/signup", "internal")
	pv(1, 50*time.Minute, "/blog", "social")
	// Visitor 2: a single page.
	pv(2, time.Minute, "/", "direct")
	// Not page views: ignored.
	id++
	asset := row(base.Add(2*time.Minute), 1, 200, "/app.js", 1000, id)
	asset.Visitor, asset.Enriched = 2, EnrichedBasic
	f.rows <- asset
	f.sync()

	ctx := context.Background()
	flt := Filter{From: now.Add(-6 * time.Hour), To: now}
	s, err := f.q.Visits(ctx, flt)
	if err != nil {
		t.Fatal(err)
	}
	if s.Visits != 3 || s.Bounces != 2 || s.PageViews != 5 || s.DurationS != 600 {
		t.Fatalf("visits: %+v", s)
	}
	entry, err := f.q.VisitTop(ctx, flt, "entry_page", 10)
	if err != nil || len(entry) != 2 || *entry[0].Key != "/" || entry[0].Visits != 2 || entry[0].Bounces != 1 || entry[0].PageViews != 4 {
		t.Fatalf("entry pages: %+v %v", entry, err)
	}
	exit, _ := f.q.VisitTop(ctx, flt, "exit_page", 10)
	got := map[string]int64{}
	for _, r := range exit {
		got[*r.Key] = r.Visits
	}
	if got["/signup"] != 1 || got["/blog"] != 1 || got["/"] != 1 {
		t.Fatalf("exit pages: %v", got)
	}
	src, _ := f.q.VisitTop(ctx, flt, "entry_source", 10)
	got = map[string]int64{}
	for _, r := range src {
		got[*r.Key] = r.Visits
	}
	if got["search"] != 1 || got["social"] != 1 || got["direct"] != 1 || got["internal"] != 0 {
		t.Fatalf("entry sources: %v", got)
	}
	if _, err := f.q.VisitTop(ctx, flt, "nope", 10); err == nil {
		t.Fatal("unknown dimension accepted")
	}
}
