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

// Ban is one banned address.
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

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, banned := m.bans[addr]; banned {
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
	if m.isExempt(addr) {
		return
	}
	if len(m.bans) >= maxBans {
		m.log.Warn("bot protection: too many bans; not banning more", "addr", addr)
		return
	}
	m.bans[addr] = Ban{Addr: addr.String(), Reason: reason, HostID: int64(r.HostID), Since: now,
		Until: now.Add(time.Duration(rule.bots.BanFor()) * time.Minute)}
	m.dirty = true
	m.log.Info("bot protection: address banned", "addr", addr, "reason", reason, "host", r.HostID, "minutes", rule.bots.BanFor())
	m.listChanged()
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

// BanAddr bans addr by hand for the given time.
func (m *Manager) BanAddr(s string, d time.Duration) (Ban, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return Ban{}, fmt.Errorf("%q is not an IP address", s)
	}
	addr = addr.Unmap()
	now := m.opt.Now()
	m.mu.Lock()
	if m.isExempt(addr) {
		m.mu.Unlock()
		return Ban{}, ErrExempt
	}
	b := Ban{Addr: addr.String(), Reason: "manual", Since: now, Until: now.Add(d)}
	m.bans[addr] = b
	m.dirty = true
	m.mu.Unlock()
	m.listChanged()
	return b, nil
}

// Unban lifts the ban of one address; it reports whether there was one.
func (m *Manager) Unban(s string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	m.mu.Lock()
	_, ok := m.bans[addr.Unmap()]
	delete(m.bans, addr.Unmap())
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
	m.bans = map[netip.Addr]Ban{}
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
	addrs := make([]netip.Addr, 0, len(m.bans))
	for a := range m.bans {
		addrs = append(addrs, a)
	}
	m.dirty = false
	m.mu.Unlock()
	slices.SortFunc(addrs, netip.Addr.Compare)
	var b strings.Builder
	b.WriteString("# Banned addresses. Managed by ngmym.\n")
	for _, a := range addrs {
		fmt.Fprintf(&b, "%s 1;\n", a)
	}
	changed := m.writeList(nginx.BotListBans, []byte(b.String()))
	m.saveState()
	return changed
}
