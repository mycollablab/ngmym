package logbuf

import (
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestBuffer(t *testing.T) {
	b := New(3)
	log := slog.New(b.Handler(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.Debug("one")
	log.Info("two", "setup_token", "s3cr3t", "host", 7)
	log.With("source", "mcp").Warn("three", "client_secret", "x")
	log.WithGroup("req").Error("four", "path", "/api")

	all := b.Query(Filter{})
	if len(all.Lines) != 3 || all.Lines[0].Msg != "two" || all.Lines[2].Msg != "four" || all.First != 2 || all.Last != 4 {
		t.Fatalf("ring: %+v", all)
	}
	if v := all.Lines[0].Attrs["setup_token"]; v != "[hidden]" || all.Lines[0].Attrs["host"] != "7" {
		t.Errorf("attrs: %v", all.Lines[0].Attrs)
	}
	if all.Lines[1].Source != "mcp" || all.Lines[1].Attrs["client_secret"] != "[hidden]" || all.Lines[2].Attrs["req.path"] != "/api" {
		t.Errorf("source and groups: %+v %+v", all.Lines[1], all.Lines[2])
	}
	if r := b.Query(Filter{Level: slog.LevelWarn}); len(r.Lines) != 2 {
		t.Errorf("level filter: %d", len(r.Lines))
	}
	if r := b.Query(Filter{Source: "mcp"}); len(r.Lines) != 1 || r.Lines[0].Msg != "three" {
		t.Errorf("source filter: %+v", r.Lines)
	}
	if r := b.Query(Filter{Text: "/API"}); len(r.Lines) != 1 {
		t.Errorf("text filter: %+v", r.Lines)
	}
	// Following: only what came after.
	log.Info("five")
	if r := b.Query(Filter{After: all.Last}); len(r.Lines) != 1 || r.Lines[0].Msg != "five" {
		t.Errorf("after: %+v", r.Lines)
	}
	if txt := Text(b.Query(Filter{Limit: 1}).Lines); !strings.Contains(txt, "INFO  ngmym five") {
		t.Errorf("text: %q", txt)
	}
	if strings.Contains(Text(b.Query(Filter{}).Lines), "s3cr3t") {
		t.Error("a secret reached the buffer")
	}
}
