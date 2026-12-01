package api

import (
	"net/url"
	"testing"
	"time"
)

func TestParseFilter(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	ret := 72 * time.Hour
	q := func(s string) url.Values { v, _ := url.ParseQuery(s); return v }

	f, err := parseFilter(q(""), now, ret)
	if err != nil || !f.From.Equal(now.Add(-time.Hour)) || !f.To.Equal(now) {
		t.Errorf("defaults: %+v %v", f, err)
	}
	f, err = parseFilter(q("from=-6h&to=-1h&host_id=7&status_class=5xx&method=GET&path_prefix=/api"), now, ret)
	if err != nil || !f.From.Equal(now.Add(-6*time.Hour)) || !f.To.Equal(now.Add(-time.Hour)) ||
		f.HostID != 7 || f.StatusClass != 5 || f.Method != "GET" || f.PathPrefix != "/api" {
		t.Errorf("relative: %+v %v", f, err)
	}
	f, err = parseFilter(q("from=2026-11-01T00:00:00Z&to=2026-11-30T11:00:00Z"), now, ret)
	if err != nil || !f.From.Equal(now.Add(-ret)) {
		t.Errorf("from should be clamped to retention: %+v %v", f, err)
	}
	for _, bad := range []string{
		"from=yesterday", "to=-2h", "from=-1h&to=-2h", "host_id=x", "host_id=-1", "status_class=9",
		"from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z", // entirely outside retention
	} {
		if _, err := parseFilter(q(bad), now, ret); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestCache(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCache(5*time.Second, 2)
	c.put("a", []byte("1"), now)
	if b, ok := c.get("a", now.Add(4*time.Second)); !ok || string(b) != "1" {
		t.Error("expected a hit")
	}
	if _, ok := c.get("a", now.Add(6*time.Second)); ok {
		t.Error("expected expiry")
	}
	c.put("b", []byte("2"), now)
	c.put("c", []byte("3"), now) // full of live entries: not stored
	if _, ok := c.get("c", now); ok {
		t.Error("cache grew past its limit")
	}
	c.put("c", []byte("3"), now.Add(time.Minute)) // expired entries make room
	if _, ok := c.get("c", now.Add(time.Minute)); !ok {
		t.Error("expected room after expiry")
	}
}
