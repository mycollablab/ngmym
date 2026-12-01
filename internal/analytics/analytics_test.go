//go:build !lite

package analytics

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fixture struct {
	t    *testing.T
	db   *DB
	w    *Writer
	q    *Querier
	rows chan Row
	now  atomic.Pointer[time.Time]
}

func (f *fixture) Now() time.Time  { return *f.now.Load() }
func (f *fixture) set(t time.Time) { f.now.Store(&t) }

const retention = 72 * time.Hour

func newFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, rows: make(chan Row, 1024)}
	f.set(now)
	db, err := Open(ctx, Options{Path: filepath.Join(t.TempDir(), "a.duckdb"), MemoryLimit: "256MiB", Threads: 2, ReadPool: 2}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	f.db = db
	f.w, err = NewWriter(ctx, db, f.rows, WriterOptions{
		FlushRows: 100, FlushInterval: 10 * time.Millisecond,
		Retention: func() time.Duration { return retention }, Now: f.Now,
	}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	go f.w.Run()
	f.q = NewQuerier(db, f.w.Partitions, 2, 10*time.Second)
	t.Cleanup(f.stop)
	return f
}

func (f *fixture) stop() {
	if f.rows != nil {
		close(f.rows)
		<-f.w.Stopped()
		f.rows = nil
		f.db.Close()
	}
}

// sync waits until everything sent so far has been flushed.
func (f *fixture) sync() {
	f.t.Helper()
	for len(f.rows) > 0 { // a command does not wait for queued rows
		time.Sleep(time.Millisecond)
	}
	if err := f.w.Checkpoint(context.Background()); err != nil { // commands flush first
		f.t.Fatal(err)
	}
}

func row(ts time.Time, host uint32, status uint16, path string, rtUS uint32, id int) Row {
	return Row{TS: ts.UnixMicro(), HostID: host, Status: status, Path: path, Method: "GET", Host: "h.example",
		ClientIP: fmt.Sprintf("10.0.0.%d", id%7), BytesSent: 100, RequestTimeUS: rtUS, RequestID: fmt.Sprintf("r%06d", id)}
}

func tables(parts []Partition) (out []string) {
	for _, p := range parts {
		out = append(out, p.Table)
	}
	return out
}

func TestWriterAndQueries(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)

	if got := fmt.Sprint(tables(f.w.Partitions())); got != "[access_20261130 access_20261201]" {
		t.Fatalf("startup partitions: %s", got)
	}

	// 300 rows today (two hosts, some errors), 10 late rows from yesterday,
	// plus rows too old and too far ahead to keep.
	for i := range 300 {
		host, status := uint32(1+i%2), uint16(200)
		if i%10 == 0 {
			status = 500
		} else if i%10 == 1 {
			status = 404
		}
		f.rows <- row(now.Add(-time.Duration(i)*time.Second), host, status, fmt.Sprintf("/p%d", i%3), uint32(1000+i), i)
	}
	for i := range 10 {
		f.rows <- row(now.Add(-13*time.Hour), 1, 200, "/late", 5, 1000+i)
	}
	f.rows <- row(now.Add(-30*24*time.Hour), 1, 200, "/ancient", 5, 2000)
	f.rows <- row(now.Add(5*24*time.Hour), 1, 200, "/future", 5, 2001)
	f.sync()

	st := f.w.Stats()
	if st.RowsAppended != 310 || st.RowsOutOfRange != 2 || st.RowsLost != 0 {
		t.Fatalf("stats: %+v", st)
	}
	if got := fmt.Sprint(tables(f.w.Partitions())); got != "[access_20261129 access_20261130 access_20261201]" {
		t.Fatalf("late rows should have created yesterday's partition: %s", got)
	}

	all := Filter{From: now.Add(-24 * time.Hour), To: now.Add(time.Second)}
	s, err := f.q.Summary(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	if s.Requests != 310 || s.Bytes != 31000 || s.Errors5xx != 30 || s.Errors4xx != 30 || s.P95US == nil {
		t.Errorf("summary: %+v", s)
	}
	if s.UniqueClients < 6 || s.UniqueClients > 8 {
		t.Errorf("unique clients ~7, got %d", s.UniqueClients)
	}

	// Filters.
	for name, tc := range map[string]struct {
		f    Filter
		want int64
	}{
		"host":         {Filter{From: all.From, To: all.To, HostID: 2}, 150},
		"status class": {Filter{From: all.From, To: all.To, StatusClass: 5}, 30},
		"path prefix":  {Filter{From: all.From, To: all.To, PathPrefix: "/late"}, 10},
		"method":       {Filter{From: all.From, To: all.To, Method: "POST"}, 0},
		"last minute":  {Filter{From: now.Add(-59 * time.Second), To: all.To}, 60},
		"no partition": {Filter{From: now.Add(-10 * 24 * time.Hour), To: now.Add(-9 * 24 * time.Hour)}, 0},
	} {
		s, err := f.q.Summary(ctx, tc.f)
		if err != nil || s.Requests != tc.want {
			t.Errorf("%s: got %d want %d (err %v)", name, s.Requests, tc.want, err)
		}
	}

	ts, err := f.q.Timeseries(ctx, Filter{From: now.Add(-5 * time.Minute), To: all.To}, "requests")
	if err != nil {
		t.Fatal(err)
	}
	var total float64
	for _, p := range ts.Points {
		total += *p.V
	}
	if ts.StepSeconds != 5 || total != 300 || len(ts.Points) != 61 {
		t.Errorf("timeseries: step=%d points=%d total=%v", ts.StepSeconds, len(ts.Points), total)
	}
	if _, err := f.q.Timeseries(ctx, all, "nope; DROP TABLE x"); err == nil {
		t.Error("unknown metric must be rejected")
	}
	for _, m := range []string{"bytes", "p95", "errors"} {
		if _, err := f.q.Timeseries(ctx, all, m); err != nil {
			t.Errorf("timeseries %s: %v", m, err)
		}
	}

	sb, err := f.q.Status(ctx, all)
	if err != nil || len(sb.ByStatus) != 3 || sb.ByStatus[0] != (StatusCount{200, 250}) {
		t.Errorf("status: %+v err=%v", sb.ByStatus, err)
	}
	var c5 int64
	for _, b := range sb.OverTime {
		c5 += b.C5xx
	}
	if c5 != 30 {
		t.Errorf("5xx over time: %d", c5)
	}

	lat, err := f.q.Latency(ctx, all)
	if err != nil || lat.Total.P50 == nil || lat.Upstream.P50 != nil || len(lat.OverTime) == 0 {
		t.Errorf("latency: %+v err=%v", lat, err)
	}

	top, err := f.q.Top(ctx, all, "path", 2)
	if err != nil || len(top) != 2 || *top[0].Key != "/p0" || top[0].Requests != 100 {
		t.Errorf("top: %+v err=%v", top, err)
	}
	if _, err := f.q.Top(ctx, all, "password", 5); err == nil {
		t.Error("unknown dim must be rejected")
	}

	// Keyset pagination walks all rows exactly once, newest first.
	seen := map[string]bool{}
	var cur *Cursor
	var last time.Time
	for page := 0; ; page++ {
		rows, err := f.q.Requests(ctx, all, cur, 64)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if seen[r.RequestID] {
				t.Fatalf("row %s returned twice", r.RequestID)
			}
			if !last.IsZero() && r.TS.After(last) {
				t.Fatal("rows out of order")
			}
			seen[r.RequestID], last = true, r.TS
		}
		if len(rows) < 64 {
			break
		}
		cur = &Cursor{TS: rows[63].TS, RequestID: rows[63].RequestID}
	}
	if len(seen) != 310 {
		t.Errorf("pagination saw %d rows, want 310", len(seen))
	}
}

func TestRetentionAndRollover(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 11, 27, 23, 59, 30, 0, time.UTC)
	f := newFixture(t, start)
	count := func(from, to time.Time) int64 {
		t.Helper()
		f.sync()
		s, err := f.q.Summary(ctx, Filter{From: from, To: to})
		if err != nil {
			t.Fatal(err)
		}
		return s.Requests
	}

	// One row per hour over the 27th, then cross midnight.
	day27 := dayOf(start)
	for h := range 24 {
		f.rows <- row(day27.Add(time.Duration(h)*time.Hour+time.Minute), 1, 200, "/", 1, h)
	}
	if n := count(day27, day27.Add(24*time.Hour)); n != 24 {
		t.Fatalf("rows on the 27th: %d", n)
	}

	// Midnight: the Writer must switch to the 28th and create the 29th when
	// it is less than an hour away.
	f.set(time.Date(2026, 11, 28, 23, 30, 0, 0, time.UTC))
	deadline := time.Now().Add(5 * time.Second)
	for fmt.Sprint(tables(f.w.Partitions())) != "[access_20261127 access_20261128 access_20261129]" {
		if time.Now().After(deadline) {
			t.Fatalf("no rollover: %v", tables(f.w.Partitions()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.rows <- row(f.Now(), 1, 200, "/", 1, 100)
	if n := count(day27.Add(24*time.Hour), day27.Add(48*time.Hour)); n != 1 {
		t.Fatalf("rows on the 28th: %d", n)
	}
	if err := f.w.DropPartition(ctx, dayOf(f.Now())); err == nil {
		t.Fatal("dropping the active partition must be refused")
	}

	ret := &Retention{W: f.w, Window: func() time.Duration { return retention }, Now: f.Now, Log: quiet}

	// 30th 05:30 with 72 h retention: cutoff is 27th 05:30, so hours 0-4 of
	// the 27th are trimmed and nothing is dropped.
	f.set(time.Date(2026, 11, 30, 5, 30, 0, 0, time.UTC))
	ret.Cycle(ctx)
	if n := count(day27, day27.Add(24*time.Hour)); n != 19 {
		t.Errorf("after trim: %d rows on the 27th, want 19", n)
	}
	// A second cycle a bit later trims only the next hour.
	f.set(time.Date(2026, 11, 30, 6, 10, 0, 0, time.UTC))
	ret.Cycle(ctx)
	if n := count(day27, day27.Add(24*time.Hour)); n != 18 {
		t.Errorf("after second trim: %d rows on the 27th, want 18", n)
	}

	// 1 Dec 00:05: the 27th is entirely expired and gets dropped.
	f.set(time.Date(2026, 12, 1, 0, 5, 0, 0, time.UTC))
	ret.Cycle(ctx)
	for _, p := range f.w.Partitions() {
		if p.Table == "access_20261127" {
			t.Errorf("expired partition still present: %v", tables(f.w.Partitions()))
		}
	}
	if n := count(day27, day27.Add(24*time.Hour)); n != 0 {
		t.Errorf("rows visible after drop: %d", n)
	}
}

func TestReopenKeepsDataAndBrokenFileIsReplaced(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := filepath.Join(dir, "a.duckdb")
	opts := Options{Path: path, MemoryLimit: "256MiB", Threads: 2, ReadPool: 2}
	wopts := WriterOptions{FlushRows: 100, FlushInterval: time.Hour,
		Retention: func() time.Duration { return retention }, Now: func() time.Time { return now }}

	run := func(send int) int64 {
		t.Helper()
		db, err := Open(ctx, opts, quiet)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		rows := make(chan Row, 64)
		w, err := NewWriter(ctx, db, rows, wopts, quiet)
		if err != nil {
			t.Fatal(err)
		}
		go w.Run()
		s0, err := NewQuerier(db, w.Partitions, 1, time.Minute).Summary(ctx, Filter{From: now.Add(-time.Hour), To: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		for i := range send {
			rows <- row(now, 1, 200, "/", 1, i)
		}
		close(rows) // shutdown path: drain, flush, checkpoint
		<-w.Stopped()
		return s0.Requests
	}

	if n := run(42); n != 0 {
		t.Fatalf("fresh database has %d rows", n)
	}
	if n := run(0); n != 42 {
		t.Fatalf("rows after reopen: %d, want 42 (shutdown flush lost data)", n)
	}

	// Corrupt the file: Open must move it aside and start fresh.
	if err := writeGarbage(path); err != nil {
		t.Fatal(err)
	}
	if n := run(0); n != 0 {
		t.Fatalf("fresh database after corruption has %d rows", n)
	}
	if m, _ := filepath.Glob(path + ".broken-*"); len(m) != 1 {
		t.Errorf("broken file not kept: %v", m)
	}
}

func TestHostHealth(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	id := 0
	send := func(host uint32, ago time.Duration, status uint16) {
		id++
		f.rows <- row(now.Add(-ago), host, status, "/", 1000, id)
	}
	// Host 1: fine for a long time, then the backend went away: the last
	// 20 requests are what counts, not the 100 good ones before.
	for i := range 100 {
		send(1, time.Duration(30+i)*time.Second, 200)
	}
	for i := range 20 {
		send(1, time.Duration(i)*time.Second, 502)
	}
	// Host 2: 12 of its last 20 time out; other errors are not "down".
	for i := range 20 {
		status := uint16(200)
		switch {
		case i < 12:
			status = 504
		case i < 15:
			status = 500
		case i < 17:
			status = 404
		}
		send(2, time.Duration(i)*time.Second, status)
	}
	// Host 3: little traffic, all good. Host 4: only requests older than the range.
	for i := range 3 {
		send(3, time.Duration(i)*time.Minute, 200)
	}
	send(4, 2*time.Hour, 502)
	f.sync()

	got, err := f.q.HostHealth(ctx, Filter{From: now.Add(-time.Hour), To: now.Add(time.Second)}, 20)
	if err != nil {
		t.Fatal(err)
	}
	want := []HostHealth{
		{HostID: 1, Sampled: 20, Down: 20, Errors5x: 20, Last: now.Unix()},
		{HostID: 2, Sampled: 20, Down: 12, Errors5x: 15, Last: now.Unix()},
		{HostID: 3, Sampled: 3, Down: 0, Errors5x: 0, Last: now.Unix()},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("host health:\n got %+v\nwant %+v", got, want)
	}
	// Traffic by proxy host: one row per host id, busiest first.
	top, err := f.q.Top(ctx, Filter{From: now.Add(-time.Hour), To: now.Add(time.Second)}, "proxy_host", 10)
	if err != nil || len(top) != 3 || *top[0].Key != "1" || top[0].Requests != 120 || *top[1].Key != "2" || top[1].Requests != 20 || *top[2].Key != "3" {
		t.Errorf("top by proxy host: %+v %v", top, err)
	}
	// A scoped account sees its own hosts only.
	got, _ = f.q.HostHealth(ctx, Filter{From: now.Add(-time.Hour), To: now.Add(time.Second), HostIDs: []uint32{3}}, 20)
	if len(got) != 1 || got[0].HostID != 3 {
		t.Errorf("scoped: %+v", got)
	}
}
