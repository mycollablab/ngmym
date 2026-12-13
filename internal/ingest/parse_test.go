package ingest

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/valyala/fastjson"

	"github.com/mycollablab/ngmym/internal/analytics"
)

const sample = `<190>Nov 30 12:00:00 ngmym: {"t":1796040000.123,"h":"12","host":"example.com","ip":"203.0.113.9",` +
	`"m":"GET","u":"/a/b?x=1&y=2","p":"HTTP/2.0","sch":"https","s":200,"bs":1234,"bbs":1000,"rl":321,` +
	`"rt":0.042,"ut":"0.001, 0.002 : 0.010","us":"502, 502 : 200","ua_addr":"10.0.0.1:80, 10.0.0.2:80 : 10.0.0.3:80",` +
	`"cs":"-","tls":"TLSv1.3","ref":"-","ua":"curl/8.5.0","rid":"abc123"}`

func parseLine(t *testing.T, s string) (analytics.Row, error) {
	t.Helper()
	var p fastjson.Parser
	var r analytics.Row
	line, ok := stripSyslog([]byte(s))
	if !ok {
		t.Fatalf("no payload in %q", s)
	}
	return r, parse(&p, line, &r)
}

func TestParse(t *testing.T) {
	r, err := parseLine(t, sample)
	if err != nil {
		t.Fatal(err)
	}
	want := analytics.Row{
		TS: 1796040000123000, HostID: 12, Status: 200, UpstreamStatus: 200, HasUpstream: true,
		RequestTimeUS: 42000, UpstreamTimeUS: 13000, BytesSent: 1234, BodyBytesSent: 1000, RequestLength: 321,
		Host: "example.com", ClientIP: "203.0.113.9", Method: "GET", Path: "/a/b", Query: "x=1&y=2",
		Protocol: "HTTP/2.0", Scheme: "https", UpstreamAddr: "10.0.0.1:80, 10.0.0.2:80 : 10.0.0.3:80",
		TLSProtocol: "TLSv1.3", UserAgent: "curl/8.5.0", RequestID: "abc123",
	}
	if r != want {
		t.Errorf("got  %+v\nwant %+v", r, want)
	}
}

func TestParseEdgeCases(t *testing.T) {
	// No upstream, empty host id (server without $ngmym_host_id), bare JSON.
	r, err := parseLine(t, `{"t":1796040000.000,"h":"","s":404,"rt":0.000,"ut":"-","us":"-","u":"/"}`)
	if err != nil {
		t.Fatal(err)
	}
	if r.HostID != 0 || r.HasUpstream || r.UpstreamTimeUS != 0 || r.Path != "/" || r.Query != "" {
		t.Errorf("unexpected row %+v", r)
	}
	// An upstream that failed before responding logs "-" inside the list.
	r, err = parseLine(t, `{"t":1796040000.5,"s":502,"ut":"-, 0.250","us":"-, 502"}`)
	if err != nil || !r.HasUpstream || r.UpstreamTimeUS != 250000 || r.UpstreamStatus != 502 {
		t.Errorf("list with dash: %+v, %v", r, err)
	}

	for name, line := range map[string]string{
		"no timestamp":  `{"s":200}`,
		"no status":     `{"t":1796040000.1}`,
		"string status": `{"t":1796040000.1,"s":"200"}`,
		"truncated":     `{"t":1796040000.1,"s":200,"u":"/abc`,
		"array":         `{}`,
	} {
		if _, err := parseLine(t, line); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, ok := stripSyslog([]byte("garbage")); ok {
		t.Error("garbage should have no payload")
	}
	if _, ok := stripSyslog([]byte(`x{"t":1}`)); ok {
		t.Error("junk before the object without a syslog header should be rejected")
	}
}

func TestStrTruncatesOnRuneBoundaryAndFixesUTF8(t *testing.T) {
	long := strings.Repeat("é", 2000) // 4000 bytes
	if s := str([]byte(long), maxPath); len(s) > maxPath || !utf8.ValidString(s) {
		t.Errorf("len=%d valid=%v", len(s), utf8.ValidString(s))
	}
	if s := str([]byte("ab\xffcd"), 100); !utf8.ValidString(s) {
		t.Errorf("invalid UTF-8 survived: %q", s)
	}
	r, err := parseLine(t, `{"t":1796040000.1,"s":200,"u":"/`+strings.Repeat("a", 5000)+`?`+strings.Repeat("b", 5000)+`"}`)
	if err != nil || len(r.Path) != maxPath || len(r.Query) != maxQuery {
		t.Errorf("path=%d query=%d err=%v", len(r.Path), len(r.Query), err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(sample))
	f.Add([]byte(`{"t":1796040000.1,"s":200,"ut":"0.1,,: :","us":":::"}`))
	f.Add([]byte(`<190>Nov 30 12:00:00 ngmym: {"t":1e400,"s":-1}`))
	var p fastjson.Parser
	f.Fuzz(func(t *testing.T, b []byte) {
		var r analytics.Row
		if _, err := ParseLine(&p, b, &r); err != nil {
			return
		}
		for _, s := range []string{r.Host, r.ClientIP, r.Method, r.Path, r.Query, r.Protocol, r.Scheme,
			r.UpstreamAddr, r.CacheStatus, r.TLSProtocol, r.Referer, r.UserAgent, r.RequestID} {
			if !utf8.ValidString(s) {
				t.Fatalf("invalid UTF-8 in row: %q", s)
			}
			if len(s) > maxPath {
				t.Fatalf("field too long: %d", len(s))
			}
		}
	})
}

func BenchmarkParse(b *testing.B) {
	var p fastjson.Parser
	line, _ := stripSyslog([]byte(sample))
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for b.Loop() {
		var r analytics.Row
		if err := parse(&p, line, &r); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSalvageTruncatedLines(t *testing.T) {
	// The format ngmym renders: long fields last.
	full := `<190>Nov 30 12:00:00 ngmym: {"t":1796040000.123,"h":"7","host":"example.com","ip":"203.0.113.9","m":"GET","p":"HTTP/2.0","sch":"https",` +
		`"s":200,"bs":1234,"bbs":1000,"rl":321,"rt":0.042,"ut":"0.010","us":"200","ua_addr":"10.0.0.1:80","cs":"-","tls":"TLSv1.3",` +
		`"rid":"abc123","u":"/search?q=` + strings.Repeat("x", 300) + `","ref":"https://example.com/aé\"b\\","ua":"Mozilla/5.0 (X11; Linux)"}`
	var p fastjson.Parser
	var want analytics.Row
	if salvaged, err := ParseLine(&p, []byte(full), &want); err != nil || salvaged {
		t.Fatalf("complete line: salvaged=%v err=%v", salvaged, err)
	}
	if want.RequestID != "abc123" || !strings.HasPrefix(want.Query, "q=xxx") || want.Referer != "https://example.com/aé\"b\\" {
		t.Fatalf("complete line parsed wrong: %+v", want)
	}

	// Cut the line at every possible length after the fixed fields: each
	// one must be recovered, with the short fields intact.
	start := strings.Index(full, `"u":"`)
	for cut := start; cut < len(full); cut++ {
		var r analytics.Row
		salvaged, err := ParseLine(&p, []byte(full[:cut]), &r)
		if err != nil || !salvaged {
			t.Fatalf("cut at %d (...%q): salvaged=%v err=%v", cut, full[max(0, cut-12):cut], salvaged, err)
		}
		if r.TS != want.TS || r.HostID != 7 || r.Status != 200 || r.BytesSent != 1234 || r.RequestID != "abc123" ||
			r.UpstreamTimeUS != 10000 || r.ClientIP != "203.0.113.9" || r.Method != "GET" {
			t.Fatalf("cut at %d: fixed fields damaged: %+v", cut, r)
		}
		if !strings.HasPrefix(want.Path+"?"+want.Query, strings.TrimSuffix(r.Path+"?"+r.Query, "?")) {
			t.Fatalf("cut at %d: URL %q is not a prefix of the original", cut, r.Path+"?"+r.Query)
		}
		for _, s := range []string{r.Path, r.Query, r.Referer, r.UserAgent} {
			if !utf8.ValidString(s) {
				t.Fatalf("cut at %d: invalid UTF-8 %q", cut, s)
			}
		}
		// A shortened referer is a prefix of the real one, never garbage
		// from a half-read escape sequence.
		if !strings.HasPrefix(want.Referer, strings.TrimSuffix(r.Referer, "�")) && !strings.HasPrefix(want.Referer, r.Referer) {
			t.Fatalf("cut at %d: referer %q is not a prefix of %q", cut, r.Referer, want.Referer)
		}
	}

	// A cut inside the fixed fields loses the timestamp or status: not recoverable.
	for _, cut := range []int{30, strings.Index(full, `"s":200`) + 2} {
		var r analytics.Row
		if _, err := ParseLine(&p, []byte(full[:cut]), &r); err == nil {
			t.Errorf("cut at %d was accepted: %+v", cut, r)
		}
	}
	// Garbage that happens to be unterminated is not "salvaged" into a row.
	var r analytics.Row
	if salvaged, err := ParseLine(&p, []byte(`<190>x: {"hello":"wor`), &r); err == nil || salvaged {
		t.Errorf("garbage accepted: %+v", r)
	}
}

func TestParseVisitorHeaders(t *testing.T) {
	line := strings.Replace(sample, `"rid":"abc123"}`, `"rid":"abc123","sfd":"document","ct":"text/html; charset=utf-8",`+
		`"chm":"?1","chp":"\"Android\"","al":"de-DE,de;q=0.9"}`, 1)
	r, err := parseLine(t, line)
	if err != nil {
		t.Fatal(err)
	}
	if r.FetchDest != "document" || r.ContentType != "text/html; charset=utf-8" || r.CHMobile != "?1" ||
		r.CHPlatform != `"Android"` || r.AcceptLanguage != "de-DE,de;q=0.9" {
		t.Fatalf("%+v", r)
	}
	// nginx logs "-" for a header that was not sent.
	r, _ = parseLine(t, strings.Replace(sample, `"rid":"abc123"}`, `"rid":"abc123","sfd":"-","ct":"-","al":"-"}`, 1))
	if r.FetchDest != "" || r.ContentType != "" || r.AcceptLanguage != "" {
		t.Fatalf("dash kept: %+v", r)
	}
}
