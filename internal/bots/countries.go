package bots

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx"
)

// CountryStatus says whether country rules can work on this node.
type CountryStatus struct {
	Wanted   []string  `json:"wanted"`   // the countries host rules name
	Database bool      `json:"database"` // an IP database is loaded
	Networks int       `json:"networks"` // networks in the list nginx has
	Built    time.Time `json:"built,omitzero"`
	Error    string    `json:"error,omitempty"`
}

type countryState struct {
	key    string // what the list nginx has was built from
	status CountryStatus
}

// privateNets are answered with "--": visitors on a local network pass every
// country rule. Listed first; database networks inside them are left out.
var privateNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
	"::1/128", "fc00::/7", "fe80::/10"}

func (m *Manager) geoChanged() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.countries) > 0 && m.geo.key != m.countryKey()
}

// countryKey identifies the input of the country list. Callers hold mu.
func (m *Manager) countryKey() string {
	if len(m.countries) == 0 {
		return "none"
	}
	if !m.opt.Geo.Ready() {
		return "nodb"
	}
	return fmt.Sprintf("%d:%s", m.opt.Geo.Generation(), strings.Join(sortedKeys(m.countries), ","))
}

// writeCountryList rebuilds the country list when the countries or the IP
// database changed. Without a database the list says "unknown" (ZZ) for
// every address, which country rules let through: better than locking
// every visitor out.
func (m *Manager) writeCountryList(ctx context.Context) bool {
	m.countryMu.Lock()
	defer m.countryMu.Unlock()
	m.mu.Lock()
	key := m.countryKey()
	if key == m.geo.key {
		m.mu.Unlock()
		return false
	}
	want := map[string]bool{}
	for c := range m.countries {
		want[c] = true
	}
	m.mu.Unlock()

	var b strings.Builder
	b.WriteString("# Networks of the countries host rules name. Managed by ngmym.\n")
	st := CountryStatus{Built: m.opt.Now()}
	switch key {
	case "none":
		b.WriteString("default \"\";\n")
	case "nodb":
		b.WriteString("# No IP database is loaded: every address is unknown (ZZ).\ndefault ZZ;\n")
		st.Error = "no IP database is loaded; country rules let everyone through until one is"
	default:
		b.WriteString("default \"\";\n")
		var private []netip.Prefix
		for _, s := range privateNets {
			p := netip.MustParsePrefix(s)
			private = append(private, p)
			fmt.Fprintf(&b, "%s --;\n", p)
		}
		start := time.Now()
		agg := &aggregator{out: func(p netip.Prefix, cc string) {
			for _, q := range private {
				if q.Overlaps(p) {
					return
				}
			}
			fmt.Fprintf(&b, "%s %s;\n", p, cc)
			st.Networks++
		}}
		if err := m.opt.Geo.CountryNetworks(want, agg.add); err != nil {
			m.log.Error("bot protection: cannot read the countries from the IP database", "err", err)
			m.mu.Lock()
			m.geo.status.Error = err.Error()
			m.mu.Unlock()
			return false
		}
		agg.flush()
		m.log.Info("bot protection: country list built", "countries", len(want), "networks", st.Networks, "took", time.Since(start).Round(time.Millisecond))
	}
	if ctx.Err() != nil {
		return false
	}
	changed := m.writeList(nginx.BotListCountries, []byte(b.String()))
	m.mu.Lock()
	m.geo.key, m.geo.status = key, st
	m.mu.Unlock()
	return changed
}

// aggregator joins neighbouring networks of the same country, which come in
// address order from the database, and hands on the fewest prefixes that
// cover each run. A city database splits a country into many small networks;
// joined, the list nginx loads is far shorter.
type aggregator struct {
	out        func(netip.Prefix, string)
	start, end netip.Addr
	cc         string
}

func (a *aggregator) add(p netip.Prefix, cc string) {
	first, last := p.Masked().Addr(), lastAddr(p)
	if a.cc == cc && a.end.IsValid() && a.end.Is4() == first.Is4() && a.end.Next() == first {
		a.end = last
		return
	}
	a.flush()
	a.start, a.end, a.cc = first, last, cc
}

func (a *aggregator) flush() {
	if a.cc == "" {
		return
	}
	for _, p := range rangePrefixes(a.start, a.end) {
		a.out(p, a.cc)
	}
	a.cc = ""
}

// lastAddr is the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().As16()
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		return a.Unmap()
	}
	return a
}

// rangePrefixes covers first..last (same family, first <= last) with the
// fewest prefixes.
func rangePrefixes(first, last netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for first.IsValid() && first.Compare(last) <= 0 {
		// The largest block that starts at first and ends at or before last.
		bits := first.BitLen()
		for b := 0; b <= first.BitLen(); b++ {
			p := netip.PrefixFrom(first, b).Masked()
			if p.Addr() == first && lastAddr(p).Compare(last) <= 0 {
				bits = b
				break
			}
		}
		p := netip.PrefixFrom(first, bits)
		out = append(out, p)
		end := lastAddr(p)
		if end == last {
			break
		}
		first = end.Next()
	}
	return out
}
