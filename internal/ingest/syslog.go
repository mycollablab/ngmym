// Package ingest receives nginx access log datagrams and turns them into rows.
package ingest

import "bytes"

// stripSyslog returns the JSON payload of an RFC 3164 datagram as nginx sends
// it with nohostname: "<190>Nov 30 12:00:00 ngmym: {...}". The header never
// contains '{', so the payload starts at the first one. A bare JSON object is
// accepted too. ok is false when there is no payload.
func stripSyslog(b []byte) (payload []byte, ok bool) {
	i := bytes.IndexByte(b, '{')
	if i < 0 {
		return nil, false
	}
	if i > 0 && b[0] != '<' {
		return nil, false
	}
	return bytes.TrimRight(b[i:], "\n\x00"), true
}
