package bots

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/nginx"
)

// Ban is one banned address: an IPv4 address, or the /64 network of an
// IPv6 address (one network hands out the whole range, so banning a single
// address would only make the client move to the next).
//
// An automatic ban applies to the host whose rules triggered it (HostID),
// and only there: the people who set a host's thresholds may be limited to
// some domains, and must not be able to lock anyone out of the rest, the
// admin interface included. A manual ban (HostID 0) applies to every host
// with automatic bans, to the admin interface and to the MCP service.
type Ban struct {
	Addr   string    `json:"addr"`
	Reason string    `json:"reason"` // probe, not_found, limited or manual
	HostID int64     `json:"host_id,omitempty"`
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
}

// Limits on memory: an attack from many addresses must not exhaust it.
const (
	maxBans   = 50000
	maxCounts = 200000
	// Probe hits count over this window; "not found" and "too many
	// requests" answers over a minute.
	probeWindow = 10 * time.Minute
	rateWindow  = time.Minute
)

type banKey struct {
	p    netip.Prefix
	host int64 // 0: everywhere (manual)
}

// banPrefix is what a ban covers for an address (or a prefix written by
// hand): the address itself for IPv4, its /64 for IPv6.
func banPrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		a := p.Addr().Unmap()
		bits := p.Bits()
		if a.Is4() && bits < 32 || a.Is6() && bits < 64 {
			return netip.Prefix{}, fmt.Errorf("%q covers too many addresses: ban an IPv4 address or an IPv6 /64", s)
		}
		return prefixOf(a), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address", s)
	}
	return prefixOf(a.Unmap()), nil
}

func prefixOf(a netip.Addr) netip.Prefix {
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}

// prefixString shows an IPv4 ban as the plain address.
func prefixString(p netip.Prefix) string {
	if p.Addr().Is4() {
		return p.Addr().String()
	}
	return p.String()
}

// bannedFor reports whether addr is banned on a host. Callers hold mu.
func (m *Manager) bannedFor(p netip.Prefix, host int64) bool {
	_, a := m.bans[banKey{p, 0}]
	_, b := m.bans[banKey{p, host}]
	return a || b
}

type countKey struct {
	host uint32
	addr netip.Addr
}

type counter struct {
	probes, notFound, limited int
	probeStart, rateStart     time.Time
}

// Observe looks at one access log line, before anything shortens the
// address. It is called by every ingest worker and must stay cheap: most
// lines return at the first check.
func (m *Manager) Observe(r *analytics.Row) {
	rule, ok := (*m.hosts.Load())[r.HostID]
	if !ok || !rule.bots.AutoBan {
		return
	}
	probe := r.Blocked == "probe"
	notFound := r.Status == 404 && r.Blocked == ""
	limited := r.Status == 429
	if !probe && !notFound && !limited {
		return
	}
	addr, err := netip.ParseAddr(r.ClientIP)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	now := m.opt.Now()

	pfx := prefixOf(addr)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bannedFor(pfx, int64(r.HostID)) {
		return
	}
	k := countKey{r.HostID, addr}
	c := m.counts[k]
	if c == nil {
		if len(m.counts) >= maxCounts {
			return
		}
		c = &counter{probeStart: now, rateStart: now}
		m.counts[k] = c
	}
	if now.Sub(c.probeStart) > probeWindow {
		c.probes, c.probeStart = 0, now
	}
	if now.Sub(c.rateStart) > rateWindow {
		c.notFound, c.limited, c.rateStart = 0, 0, now
	}
	reason := ""
	switch {
	case probe:
		if c.probes++; c.probes >= rule.bots.ProbeLimit() {
			reason = "probe"
		}
	case notFound:
		if c.notFound++; c.notFound >= rule.bots.NotFoundLimit() {
			reason = "not_found"
		}
	case limited:
		if c.limited++; c.limited >= rule.bots.LimitedLimit() {
			reason = "limited"
		}
	}
	if reason == "" {
		return
	}
	delete(m.counts, k)
	if m.isExempt(addr) || m.overlapsExempt(pfx) {
		return
	}
	if len(m.bans) >= maxBans {
		m.log.Warn("bot protection: too many bans; not banning more", "addr", addr)
		return
	}
	m.bans[banKey{pfx, int64(r.HostID)}] = Ban{Addr: prefixString(pfx), Reason: reason, HostID: int64(r.HostID), Since: now,
		Until: now.Add(time.Duration(rule.bots.BanFor()) * time.Minute)}
	m.dirty = true
	m.log.Info("bot protection: address banned", "addr", addr, "reason", reason, "host", r.HostID, "minutes", rule.bots.BanFor())
	m.listChanged()
}

// overlapsExempt reports whether a banned network would cover an exempt
// one (a trusted proxy inside a /64). Callers hold mu.
func (m *Manager) overlapsExempt(p netip.Prefix) bool {
	for _, e := range m.exempt {
		if e.Overlaps(p) {
			return true
		}
	}
	return false
}

// isExempt: trusted proxies and verified crawlers are never banned. Banning
// a proxy would lock out everyone behind it. Callers hold mu.
func (m *Manager) isExempt(addr netip.Addr) bool {
	for _, p := range m.exempt {
		if p.Contains(addr) {
			return true
		}
	}
	return m.isCrawler(addr)
}

// ErrExempt: the address may not be banned.
var ErrExempt = errors.New("this address is a trusted proxy, the local machine or a verified crawler, and cannot be banned")

// BanAddr bans an address (an IPv6 address: its /64) by hand, everywhere,
// for the given time.
func (m *Manager) BanAddr(s string, d time.Duration) (Ban, error) {
	pfx, err := banPrefix(s)
	if err != nil {
		return Ban{}, err
	}
	now := m.opt.Now()
	m.mu.Lock()
	if m.isExempt(pfx.Addr()) || m.overlapsExempt(pfx) {
		m.mu.Unlock()
		return Ban{}, ErrExempt
	}
	b := Ban{Addr: prefixString(pfx), Reason: "manual", Since: now, Until: now.Add(d)}
	m.bans[banKey{pfx, 0}] = b
	m.dirty = true
	m.mu.Unlock()
	m.listChanged()
	return b, nil
}

// Unban lifts every ban of one address (on every host); it reports
// whether there was one.
func (m *Manager) Unban(s string) bool {
	pfx, err := banPrefix(s)
	if err != nil {
		return false
	}
	m.mu.Lock()
	ok := false
	for k := range m.bans {
		if k.p == pfx {
			delete(m.bans, k)
			ok = true
		}
	}
	m.dirty = m.dirty || ok
	m.mu.Unlock()
	if ok {
		m.listChanged()
	}
	return ok
}

// ClearBans lifts every ban and returns how many there were.
func (m *Manager) ClearBans() int {
	m.mu.Lock()
	n := len(m.bans)
	m.bans = map[banKey]Ban{}
	m.dirty = m.dirty || n > 0
	m.mu.Unlock()
	if n > 0 {
		m.listChanged()
	}
	return n
}

// Bans returns the current bans, newest first.
func (m *Manager) Bans() []Ban {
	m.mu.Lock()
	out := make([]Ban, 0, len(m.bans))
	for _, b := range m.bans {
		out = append(out, b)
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b Ban) int {
		if c := b.Since.Compare(a.Since); c != 0 {
			return c
		}
		return strings.Compare(a.Addr, b.Addr)
	})
	return out
}

// expire lifts the bans that ran out.
func (m *Manager) expire() {
	now := m.opt.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for a, b := range m.bans {
		if !b.Until.After(now) {
			delete(m.bans, a)
			m.dirty = true
		}
	}
}

// sweepCounts forgets counters nobody added to for a while.
func (m *Manager) sweepCounts() {
	now := m.opt.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, c := range m.counts {
		if now.Sub(c.probeStart) > probeWindow && now.Sub(c.rateStart) > rateWindow {
			delete(m.counts, k)
		}
	}
}

// writeBanList writes the bans for nginx when they changed since the last
// write, and keeps them for the next start.
func (m *Manager) writeBanList() bool {
	m.mu.Lock()
	if !m.dirty {
		m.mu.Unlock()
		return false
	}
	// One line per network: "*" when it is banned everywhere, otherwise the
	// hosts it is banned on as ",3,7," (see nginx.BanCheck).
	where := map[netip.Prefix]map[int64]bool{}
	for k := range m.bans {
		if where[k.p] == nil {
			where[k.p] = map[int64]bool{}
		}
		where[k.p][k.host] = true
	}
	m.dirty = false
	m.mu.Unlock()
	nets := make([]netip.Prefix, 0, len(where))
	for p := range where {
		nets = append(nets, p)
	}
	slices.SortFunc(nets, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var b strings.Builder
	b.WriteString("# Banned addresses. Managed by ngmym.\n")
	for _, p := range nets {
		hosts := where[p]
		v := "*"
		if !hosts[0] {
			ids := make([]int64, 0, len(hosts))
			for h := range hosts {
				ids = append(ids, h)
			}
			slices.Sort(ids)
			var sb strings.Builder
			for _, h := range ids {
				fmt.Fprintf(&sb, ",%d", h)
			}
			v = sb.String() + ","
		}
		fmt.Fprintf(&b, "%s \"%s\";\n", p, v)
	}
	changed := m.writeList(nginx.BotListBans, []byte(b.String()))
	m.saveState()
	return changed
}
