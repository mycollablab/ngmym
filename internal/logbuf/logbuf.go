// Package logbuf keeps ngmym's recent log lines in memory, so the interface
// and the API can show them (GET /api/v1/system/log) without access to the
// system journal. It is a slog.Handler that passes every record on to the
// real handler and keeps a copy. Values of attributes whose names suggest a
// secret (token, secret, password, key) are not kept.
package logbuf

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
)

// Line is one log record.
type Line struct {
	Seq    uint64            `json:"seq"`
	Time   time.Time         `json:"time"`
	Level  string            `json:"level"`  // DEBUG, INFO, WARN, ERROR
	Source string            `json:"source"` // ngmym, or mcp for the MCP service's own lines
	Msg    string            `json:"msg"`
	Attrs  map[string]string `json:"attrs,omitempty"`
}

// Buffer is a ring of the most recent lines.
type Buffer struct {
	mu    sync.Mutex
	lines []Line
	start int    // index of the oldest line in lines
	n     int    // lines kept
	seq   uint64 // seq of the newest line
}

// New keeps up to capacity lines.
func New(capacity int) *Buffer { return &Buffer{lines: make([]Line, capacity)} }

func (b *Buffer) add(l Line) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	l.Seq = b.seq
	if b.n < len(b.lines) {
		b.lines[(b.start+b.n)%len(b.lines)] = l
		b.n++
		return
	}
	b.lines[b.start] = l
	b.start = (b.start + 1) % len(b.lines)
}

// Filter selects lines.
type Filter struct {
	After  uint64     // only lines newer than this seq (for following)
	Level  slog.Level // at least this level
	Source string     // "" for all
	Text   string     // case-insensitive, in the message or an attribute
	Limit  int        // the newest this many; 0 = 500
}

// Result is a page of lines, oldest first.
type Result struct {
	Lines []Line `json:"lines"`
	Last  uint64 `json:"last"`  // seq of the newest line kept: pass as after to follow
	First uint64 `json:"first"` // seq of the oldest line kept; older ones are gone
}

// Query returns the newest lines that match, oldest first.
func (b *Buffer) Query(f Filter) Result {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 500
	}
	text := strings.ToLower(f.Text)
	b.mu.Lock()
	defer b.mu.Unlock()
	res := Result{Lines: []Line{}, Last: b.seq}
	if b.n > 0 {
		res.First = b.lines[b.start].Seq
	}
	for i := b.n - 1; i >= 0 && len(res.Lines) < f.Limit; i-- {
		l := b.lines[(b.start+i)%len(b.lines)]
		if l.Seq <= f.After {
			break
		}
		if levelOf(l.Level) < f.Level || f.Source != "" && l.Source != f.Source {
			continue
		}
		if text != "" && !matches(l, text) {
			continue
		}
		res.Lines = append(res.Lines, l)
	}
	for i, j := 0, len(res.Lines)-1; i < j; i, j = i+1, j-1 {
		res.Lines[i], res.Lines[j] = res.Lines[j], res.Lines[i]
	}
	return res
}

func matches(l Line, text string) bool {
	if strings.Contains(strings.ToLower(l.Msg), text) {
		return true
	}
	for k, v := range l.Attrs {
		if strings.Contains(strings.ToLower(k+"="+v), text) {
			return true
		}
	}
	return false
}

func levelOf(s string) slog.Level {
	var l slog.Level
	l.UnmarshalText([]byte(s))
	return l
}

// secretKey reports whether an attribute's value must not be kept.
func secretKey(k string) bool {
	k = strings.ToLower(k)
	for _, w := range []string{"token", "secret", "password", "passwd", "key", "cookie", "authorization"} {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// Handler returns a handler that writes to next and keeps a copy here.
func (b *Buffer) Handler(next slog.Handler) slog.Handler { return &handler{buf: b, next: next} }

type handler struct {
	buf    *Buffer
	next   slog.Handler
	attrs  []slog.Attr
	groups []string
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	err := h.next.Handle(ctx, r)
	l := Line{Time: r.Time, Level: r.Level.String(), Source: "ngmym", Msg: r.Message, Attrs: map[string]string{}}
	prefix := strings.Join(h.groups, ".")
	add := func(a slog.Attr) {
		a.Value = a.Value.Resolve()
		key := a.Key
		if prefix != "" {
			key = prefix + "." + key
		}
		if key == "source" {
			l.Source = a.Value.String()
			return
		}
		v := a.Value.String()
		if a.Value.Kind() == slog.KindTime {
			v = a.Value.Time().Format(time.RFC3339)
		}
		if secretKey(a.Key) {
			v = "[hidden]"
		}
		if len(v) > 2000 {
			v = v[:2000] + "..."
		}
		l.Attrs[key] = v
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(func(a slog.Attr) bool { add(a); return true })
	if len(l.Attrs) == 0 {
		l.Attrs = nil
	}
	if len(l.Msg) > 4000 {
		l.Msg = l.Msg[:4000] + "..."
	}
	h.buf.add(l)
	return err
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.next = h.next.WithAttrs(as)
	c.attrs = append(append([]slog.Attr(nil), h.attrs...), as...)
	return &c
}

func (h *handler) WithGroup(name string) slog.Handler {
	c := *h
	c.next = h.next.WithGroup(name)
	c.groups = append(append([]string(nil), h.groups...), name)
	return &c
}

// Text renders lines like the journal does, for downloads.
func Text(lines []Line) string {
	var b strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&b, "%s %-5s %s %s", l.Time.UTC().Format("2006-01-02T15:04:05.000Z"), l.Level, l.Source, l.Msg)
		keys := make([]string, 0, len(l.Attrs))
		for k := range l.Attrs {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, " %s=%q", k, l.Attrs[k])
		}
		b.WriteByte('\n')
	}
	return b.String()
}
