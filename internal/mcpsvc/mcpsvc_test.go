package mcpsvc

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLargeResultsBecomeLinks(t *testing.T) {
	s := New(Options{API: "http://127.0.0.1:1", PublicURL: "https://mcp.example.test/mcp"})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	rows := []any{}
	for i := range 500 {
		rows = append(rows, map[string]any{"key": fmt.Sprintf("/page/%d", i), "requests": i, "geo": map[string]any{"country": "DE"}})
	}
	data := map[string]any{"top": rows, "summary": map[string]any{"requests": 12345}}
	out := s.asDownload(data, compactJSON(data), true, "csv")
	if !strings.Contains(out, "500 rows in top") || !strings.Contains(out, "https://mcp.example.test/dl/") || len(out) > 600 {
		t.Fatalf("description: %q", out)
	}
	// The link works (its path, against the test server) and holds a CSV
	// with flattened columns.
	link := out[strings.Index(out, "https://mcp.example.test"):]
	link = strings.Fields(link)[0]
	path := strings.TrimPrefix(link, "https://mcp.example.test")
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if resp.StatusCode != 200 || lines[0] != "geo.country,key,requests" || len(lines) != 501 || !strings.Contains(resp.Header.Get("Content-Disposition"), "top.csv") {
		t.Fatalf("download: %d %q (%d lines)", resp.StatusCode, lines[0], len(lines))
	}
	// Unknown links are refused.
	resp, _ = http.Get(srv.URL + "/dl/nope/x.csv")
	if resp.StatusCode != 404 {
		t.Errorf("unknown link: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestSupervisor(t *testing.T) {
	dir := t.TempDir()
	// A stand-in for "ngmym mcp serve": records each start, then runs until
	// told to stop, or exits at once when asked to crash.
	bin := filepath.Join(dir, "fake")
	starts := filepath.Join(dir, "starts")
	os.WriteFile(bin, []byte("#!/bin/sh\necho started >> "+starts+"\n[ \"$1\" = crash ] && exit 3\ntrap 'exit 0' INT TERM\nwhile :; do sleep 0.1; done\n"), 0o755)
	var want atomic.Value
	want.Store([]string{})
	sup := NewSupervisor(func(context.Context) []string {
		w := want.Load().([]string)
		if len(w) == 0 {
			return nil
		}
		return w
	}, slog.New(slog.DiscardHandler))
	sup.Binary = bin
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sup.Run(ctx); close(done) }()
	count := func() int { b, _ := os.ReadFile(starts); return strings.Count(string(b), "started") }
	wait := func(cond func() bool, what string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for: %s (status %+v, starts %d)", what, sup.Status(), count())
			}
		}
	}
	if count() != 0 {
		t.Fatal("started while not wanted")
	}
	want.Store([]string{"serve"})
	sup.Kick()
	wait(func() bool { return sup.Status().Running && count() == 1 }, "first start")
	// New arguments: a restart with them.
	want.Store([]string{"serve", "--url", "x"})
	sup.Kick()
	wait(func() bool { return count() == 2 && sup.Status().Running }, "restart with new arguments")
	// A crashing child is restarted, with a growing pause.
	want.Store([]string{"crash"})
	sup.Kick()
	wait(func() bool { return sup.Status().Restarts >= 2 }, "restarts after crashes")
	if sup.Status().LastError == "" {
		t.Error("no error recorded for the crash")
	}
	// Not wanted any more: stopped.
	want.Store([]string{})
	sup.Kick()
	wait(func() bool { return !sup.Status().Running }, "stop")
	cancel()
	<-done
}

func TestParseChildLine(t *testing.T) {
	l, msg, rest := parseLine(`time=2026-12-28T10:00:00.000Z level=WARN msg="token check failed" err="ngmym answered 401"`)
	if l != slog.LevelWarn || msg != "token check failed" || rest != `err="ngmym answered 401"` {
		t.Errorf("got %v %q %q", l, msg, rest)
	}
	if l, msg, _ := parseLine("panic: something"); l != slog.LevelInfo || msg != "panic: something" {
		t.Errorf("plain line: %v %q", l, msg)
	}
}
