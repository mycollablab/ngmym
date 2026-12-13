package enrich

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sort"
	"testing"
)

// A minimal MaxMind DB writer for tests: IPv4 only, 24-bit records, values
// made of maps, strings and unsigned integers. Enough to exercise lookups
// without shipping a real database.

type mmNode struct {
	child [2]*mmNode
	data  map[string]any // set on the node that ends a prefix
}

func encodeMM(buf *bytes.Buffer, v any) {
	ctrl := func(typ, size int) {
		if typ <= 7 {
			buf.WriteByte(byte(typ<<5 | size))
		} else {
			buf.WriteByte(byte(size))
			buf.WriteByte(byte(typ - 7))
		}
	}
	uint := func(typ int, n uint64, max int) {
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, n)
		b = bytes.TrimLeft(b, "\x00")
		if len(b) > max {
			panic("too large")
		}
		ctrl(typ, len(b))
		buf.Write(b)
	}
	switch x := v.(type) {
	case string:
		if len(x) >= 29 {
			buf.WriteByte(2<<5 | 29)
			buf.WriteByte(byte(len(x) - 29))
		} else {
			ctrl(2, len(x))
		}
		buf.WriteString(x)
	case uint16:
		uint(5, uint64(x), 2)
	case uint32:
		uint(6, uint64(x), 4)
	case uint64:
		uint(9, x, 8)
	case []any:
		ctrl(11, len(x))
		for _, e := range x {
			encodeMM(buf, e)
		}
	case map[string]any:
		ctrl(7, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			encodeMM(buf, k)
			encodeMM(buf, x[k])
		}
	default:
		panic("unsupported type")
	}
}

// buildMMDB returns a database of the given type mapping IPv4 prefixes to records.
func buildMMDB(t *testing.T, dbType string, records map[string]map[string]any) []byte {
	t.Helper()
	root := &mmNode{}
	for p, rec := range records {
		pfx := netip.MustParsePrefix(p)
		a := pfx.Addr().As4()
		n := root
		for i := 0; i < pfx.Bits(); i++ {
			bit := (a[i/8] >> (7 - i%8)) & 1
			if n.child[bit] == nil {
				n.child[bit] = &mmNode{}
			}
			n = n.child[bit]
		}
		n.data = rec
	}
	// Number the inner nodes (those without data) breadth first.
	var nodes []*mmNode
	index := map[*mmNode]int{}
	queue := []*mmNode{root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		index[n] = len(nodes)
		nodes = append(nodes, n)
		for _, c := range n.child {
			if c != nil && c.data == nil {
				queue = append(queue, c)
			}
		}
	}
	count := len(nodes)
	var data bytes.Buffer
	offsets := map[*mmNode]int{}
	var tree bytes.Buffer
	for _, n := range nodes {
		for _, c := range n.child {
			var v int
			switch {
			case c == nil:
				v = count // empty
			case c.data == nil:
				v = index[c]
			default:
				off, ok := offsets[c]
				if !ok {
					off = data.Len()
					offsets[c] = off
					encodeMM(&data, c.data)
				}
				v = count + 16 + off
			}
			tree.Write([]byte{byte(v >> 16), byte(v >> 8), byte(v)})
		}
	}
	var out bytes.Buffer
	out.Write(tree.Bytes())
	out.Write(make([]byte, 16))
	out.Write(data.Bytes())
	out.WriteString("\xAB\xCD\xEFMaxMind.com")
	encodeMM(&out, map[string]any{
		"node_count": uint32(count), "record_size": uint16(24), "ip_version": uint16(4),
		"database_type": dbType, "languages": []any{"en"},
		"binary_format_major_version": uint16(2), "binary_format_minor_version": uint16(0),
		"build_epoch": uint64(1764547200), "description": map[string]any{"en": "test"},
	})
	return out.Bytes()
}

func cityRecord(country, region, city string) map[string]any {
	return map[string]any{
		"country":      map[string]any{"iso_code": country},
		"subdivisions": []any{map[string]any{"names": map[string]any{"en": region}}},
		"city":         map[string]any{"names": map[string]any{"en": city}},
	}
}

func asnRecordOf(asn uint32, org string) map[string]any {
	return map[string]any{"autonomous_system_number": asn, "autonomous_system_organization": org}
}
