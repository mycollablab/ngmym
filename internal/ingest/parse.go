package ingest

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/valyala/fastjson"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/store"
)

const (
	maxPath      = 2 << 10
	maxQuery     = 1 << 10
	maxReferer   = 1 << 10
	maxUserAgent = 512
	maxShort     = 256 // host, addresses and other short fields
)

var (
	errNoTimestamp = errors.New("missing or invalid timestamp")
	errNoStatus    = errors.New("missing or invalid status")
)

// parse fills r from one JSON log line (the ngmym_json log_format).
func parse(p *fastjson.Parser, line []byte, r *analytics.Row) error {
	v, err := p.ParseBytes(line)
	if err != nil {
		return err
	}
	if v.Type() != fastjson.TypeObject {
		return errors.New("not a JSON object")
	}

	t := v.GetFloat64("t") // $msec: seconds.milliseconds
	if !(t > 0) || t > 1e11 {
		return errNoTimestamp
	}
	r.TS = int64(math.Round(t*1000)) * 1000

	status := v.GetInt("s")
	if status < 100 || status > 999 {
		return errNoStatus
	}
	r.Status = uint16(status)

	// $ngmym_host_id is empty for servers that do not set it: host 0.
	if id, err := strconv.ParseUint(string(v.GetStringBytes("h")), 10, 32); err == nil {
		r.HostID = uint32(id)
	}
	r.BytesSent = v.GetUint64("bs")
	r.BodyBytesSent = v.GetUint64("bbs")
	r.RequestLength = v.GetUint64("rl")
	r.RequestTimeUS = secondsToUS(v.GetFloat64("rt"))

	r.UpstreamTimeUS, r.HasUpstream = upstreamTime(v.GetStringBytes("ut"))
	if r.HasUpstream {
		r.UpstreamStatus = upstreamStatus(v.GetStringBytes("us"))
	}

	uri := v.GetStringBytes("u")
	path, query := uri, []byte(nil)
	for i, c := range uri {
		if c == '?' {
			path, query = uri[:i], uri[i+1:]
			break
		}
	}
	r.Path = str(path, maxPath)
	r.Query = str(query, maxQuery)
	r.Host = str(v.GetStringBytes("host"), maxShort)
	r.ClientIP = str(v.GetStringBytes("ip"), maxShort)
	r.Method = intern(v.GetStringBytes("m"))
	r.Protocol = intern(v.GetStringBytes("p"))
	r.Scheme = intern(v.GetStringBytes("sch"))
	r.UpstreamAddr = dash(str(v.GetStringBytes("ua_addr"), maxShort))
	r.CacheStatus = dash(intern(v.GetStringBytes("cs")))
	r.TLSProtocol = dash(intern(v.GetStringBytes("tls")))
	r.Referer = dash(str(v.GetStringBytes("ref"), maxReferer))
	r.UserAgent = dash(str(v.GetStringBytes("ua"), maxUserAgent))
	r.RequestID = str(v.GetStringBytes("rid"), maxShort)
	// Headers logged for the visitor analytics (package enrich). Lines from
	// before they were added to the log format simply lack them.
	r.FetchDest = dash(intern(v.GetStringBytes("sfd")))
	r.ContentType = dash(str(v.GetStringBytes("ct"), 100))
	r.CHMobile = dash(intern(v.GetStringBytes("chm")))
	r.CHPlatform = dash(str(v.GetStringBytes("chp"), 40))
	r.AcceptLanguage = dash(str(v.GetStringBytes("al"), 100))
	r.Blocked = blocked(v.GetStringBytes("blk"))
	return nil
}

// blocked keeps a bot protection reason only when it is one nginx writes:
// the field is part of a log line anyone could try to shape.
func blocked(b []byte) string {
	switch s := string(b); s {
	case "banned", "fake_crawler", "country", "probe", "challenge":
		return s
	default:
		if c, ok := strings.CutPrefix(s, "bot:"); ok && store.IsBotCategory(c) {
			return s
		}
	}
	return ""
}

func secondsToUS(s float64) uint32 {
	us := math.Round(s * 1e6)
	switch {
	case !(us > 0):
		return 0
	case us > math.MaxUint32:
		return math.MaxUint32
	}
	return uint32(us)
}

// upstreamTime sums $upstream_response_time, which is "-" when no upstream
// was contacted, or a list such as "0.001, 0.002 : 0.010" after retries and
// internal redirects. Entries that are "-" are skipped.
func upstreamTime(b []byte) (us uint32, ok bool) {
	var sum float64
	eachListItem(b, func(item []byte) {
		if f, err := strconv.ParseFloat(string(item), 64); err == nil {
			sum += f
			ok = true
		}
	})
	return secondsToUS(sum), ok
}

// upstreamStatus returns the last numeric entry of $upstream_status.
func upstreamStatus(b []byte) (status uint16) {
	eachListItem(b, func(item []byte) {
		if n, err := strconv.ParseUint(string(item), 10, 16); err == nil {
			status = uint16(n)
		}
	})
	return status
}

func eachListItem(b []byte, fn func([]byte)) {
	start := -1
	for i := 0; i <= len(b); i++ {
		if i == len(b) || b[i] == ',' || b[i] == ':' || b[i] == ' ' {
			if start >= 0 {
				fn(b[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
}

// str copies b into a string of at most max bytes that is valid UTF-8. nginx
// passes bytes >= 0x80 through unescaped, and DuckDB rejects invalid UTF-8,
// which would fail the whole batch.
func str(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
		for len(b) > 0 && !utf8.RuneStart(b[len(b)-1]) { // do not cut inside a rune
			b = b[:len(b)-1]
		}
		if len(b) > 0 && b[len(b)-1] >= utf8.RuneSelf {
			b = b[:len(b)-1] // lead byte whose continuation was cut
		}
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "�")
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// intern avoids an allocation for the handful of values these fields take.
func intern(b []byte) string {
	switch string(b) { // the compiler does not allocate for this conversion
	case "":
		return ""
	case "-":
		return "-"
	case "GET":
		return "GET"
	case "POST":
		return "POST"
	case "HEAD":
		return "HEAD"
	case "PUT":
		return "PUT"
	case "DELETE":
		return "DELETE"
	case "PATCH":
		return "PATCH"
	case "OPTIONS":
		return "OPTIONS"
	case "HTTP/1.1":
		return "HTTP/1.1"
	case "HTTP/2.0":
		return "HTTP/2.0"
	case "HTTP/3.0":
		return "HTTP/3.0"
	case "HTTP/1.0":
		return "HTTP/1.0"
	case "http":
		return "http"
	case "https":
		return "https"
	case "TLSv1.3":
		return "TLSv1.3"
	case "TLSv1.2":
		return "TLSv1.2"
	case "HIT":
		return "HIT"
	case "MISS":
		return "MISS"
	case "BYPASS":
		return "BYPASS"
	case "EXPIRED":
		return "EXPIRED"
	case "document":
		return "document"
	case "image":
		return "image"
	case "script":
		return "script"
	case "style":
		return "style"
	case "empty":
		return "empty"
	case "?0":
		return "?0"
	case "?1":
		return "?1"
	}
	return str(b, 32)
}

// ParseLine parses one datagram as nginx sends it (syslog header and JSON
// object) into r. A datagram larger than the receive buffer arrives cut off,
// which leaves the JSON unterminated; such a line is repaired and reported
// as salvaged. The log format puts the long fields last, so only one of them
// is shortened.
func ParseLine(p *fastjson.Parser, datagram []byte, r *analytics.Row) (salvaged bool, err error) {
	line, ok := stripSyslog(datagram)
	if !ok {
		return false, errors.New("no JSON payload")
	}
	if err = parse(p, line, r); err == nil || len(line) == 0 || line[len(line)-1] == '}' {
		return false, err
	}
	for _, candidate := range repairs(line) {
		*r = analytics.Row{}
		if parse(p, candidate, r) == nil {
			return true, nil
		}
	}
	return false, errTruncated
}

var errTruncated = errors.New("line cut off and not recoverable")

// repairs returns ways to complete a JSON object that was cut off, tried in
// order: end the object where it stands, close the string the cut landed
// in, or drop the unfinished last field.
func repairs(line []byte) [][]byte {
	out := make([][]byte, 0, 4)
	with := func(b []byte, tail ...byte) []byte {
		return append(append(make([]byte, 0, len(b)+len(tail)), b...), tail...)
	}

	// 0. The cut fell exactly between fields: after a complete value, or
	// after the comma that follows one.
	if line[len(line)-1] == ',' {
		out = append(out, with(line[:len(line)-1], '}'))
	} else {
		out = append(out, with(line, '}'))
	}

	// 1. The cut is inside a string value: end the string and the object.
	// A dangling escape (a lone backslash, or part of \uXXXX) goes first.
	b := line
	for back := 0; back < 6 && back < len(b); back++ {
		i := len(b) - 1 - back
		if b[i] != '\\' {
			continue
		}
		slashes := 0
		for j := i; j >= 0 && b[j] == '\\'; j-- {
			slashes++
		}
		// An odd run means this backslash starts an escape that the cut
		// left unfinished (complete escapes are at most 6 bytes: \u00e9).
		if slashes%2 == 1 && (back == 0 || (b[i+1] == 'u' && back < 5)) {
			b = b[:i]
		}
		break
	}
	closed := make([]byte, 0, len(b)+2)
	out = append(out, append(append(closed, b...), '"', '}'))

	// 2. The cut is in a key or between fields: keep the complete fields.
	// Quotes inside values are escaped, so `,"` only occurs between fields.
	if i := bytes.LastIndex(line, []byte(`,"`)); i > 0 {
		cut := make([]byte, 0, i+1)
		out = append(out, append(append(cut, line[:i]...), '}'))
	}
	return out
}
