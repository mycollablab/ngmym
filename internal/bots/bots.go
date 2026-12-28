// Package bots keeps the lists that the bot protection of proxy hosts looks
// up in nginx, and does the parts nginx cannot do alone:
//
//   - verified crawlers: the networks search engines and AI crawlers publish,
//     downloaded once a day;
//   - countries: the networks of the countries a host allows or blocks, taken
//     from the IP database of the visitor analytics;
//   - automatic bans: addresses that probe for vulnerabilities, or collect
//     "not found" or "too many requests" answers, learned from the access log;
//   - the challenge page, where a browser solves a small puzzle and gets a
//     cookie that nginx itself checks from then on.
//
// The lists live in nginx.BotsDir, outside the configuration generations.
// Changing one only needs a reload, which the Manager asks for, at most every
// few seconds. Bans and downloaded lists belong to one node; in a cluster
// each node learns from its own traffic.
package bots

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mycollablab/ngmym/internal/enrich"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/store"
)

type Options struct {
	ConfDir string // nginx configuration directory (lists go to nginx.BotsDir)
	DataDir string // ngmym's data directory (state goes to <DataDir>/bots)
	// Reload makes nginx read the lists again. It must not be called from
	// inside an apply (see Prepare).
	Reload func(ctx context.Context) error
	// Geo is the IP database of the visitor analytics; nil when analytics
	// are off. Country rules need it.
	Geo *enrich.GeoDB
	// Sources of the crawler networks; nil means DefaultCrawlers.
	Crawlers []Crawler
	Client   *http.Client
	Log      *slog.Logger
	Now      func() time.Time

	// For tests: how often the background work runs, and the shortest
	// time between two reloads.
	Tick, ReloadGap time.Duration
}

// hostRule is what the Manager needs to know about one host.
type hostRule struct {
	bots   store.BotOptions
	secret string
}

// Manager keeps the bot lists and serves the challenge.
type Manager struct {
	opt   Options
	log   *slog.Logger
	hosts atomic.Pointer[map[uint32]hostRule]

	mu        sync.Mutex
	active    bool            // some enabled host uses bot protection
	exempt    []netip.Prefix  // never banned: trusted proxies and loopback
	countries map[string]bool // countries some host's rule names
	crawlers  crawlerState
	geo       countryState
	bans      map[banKey]Ban
	counts    map[countKey]*counter
	dirty     bool // bans changed since the list was written

	countryMu sync.Mutex // one country list build at a time: it is slow

	reload    chan struct{}
	kickCrawl chan struct{}
}

func New(opt Options) *Manager {
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: 30 * time.Second}
	}
	if opt.Crawlers == nil {
		opt.Crawlers = DefaultCrawlers
	}
	if opt.Tick <= 0 {
		opt.Tick = 30 * time.Second
	}
	if opt.ReloadGap <= 0 {
		opt.ReloadGap = 10 * time.Second
	}
	m := &Manager{opt: opt, log: opt.Log, bans: map[banKey]Ban{}, counts: map[countKey]*counter{},
		reload: make(chan struct{}, 1), kickCrawl: make(chan struct{}, 1)}
	empty := map[uint32]hostRule{}
	m.hosts.Store(&empty)
	m.loadState()
	return m
}

func (m *Manager) stateDir() string { return filepath.Join(m.opt.DataDir, "bots") }

// Prepare takes in the configuration about to be applied and writes the lists
// it needs. The Applier calls it before it renders; it reports whether a list
// changed, in which case nginx must be reloaded even if the configuration
// itself did not change. It runs inside the apply, so it never reloads.
func (m *Manager) Prepare(ctx context.Context, cfg store.Config) bool {
	rules := map[uint32]hostRule{}
	countries := map[string]bool{}
	active := false
	for _, h := range cfg.ProxyHosts {
		b := h.Options.Bots
		if !h.Enabled || !b.Active() {
			continue
		}
		active = true
		rules[uint32(h.ID)] = hostRule{bots: *b, secret: cfg.BotSecret}
		if b.CountryRule() {
			for _, c := range b.Countries {
				countries[c] = true
			}
		}
	}
	exempt := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	for _, s := range cfg.Defaults.RealIPFrom {
		if p, err := netip.ParsePrefix(s); err == nil {
			exempt = append(exempt, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			exempt = append(exempt, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	m.hosts.Store(&rules)

	m.mu.Lock()
	wasActive := m.active
	m.active, m.exempt, m.countries = active, exempt, countries
	m.mu.Unlock()
	if active && !wasActive {
		m.kickCrawlers()
	}
	changed := m.writeCrawlerLists()
	changed = m.writeCountryList(ctx) || changed
	changed = m.writeBanList() || changed
	return changed
}

// Run does the background work until ctx ends: it downloads the crawler
// networks, lifts bans that ran out, rebuilds the country list when a new IP
// database arrives, and reloads nginx when a list changed.
func (m *Manager) Run(ctx context.Context) error {
	tick := time.NewTicker(m.opt.Tick)
	defer tick.Stop()
	var lastReload time.Time
	pending := false
	var gap <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			m.saveState()
			return nil
		case <-m.kickCrawl:
			if m.refreshCrawlers(ctx, true) && m.writeCrawlerLists() {
				pending = true
			}
		case <-tick.C:
			if m.refreshCrawlers(ctx, false) && m.writeCrawlerLists() {
				pending = true
			}
			m.expire()
			m.sweepCounts()
			if m.writeBanList() {
				pending = true
			}
			if m.geoChanged() && m.writeCountryList(ctx) {
				pending = true
			}
		case <-m.reload:
			if m.writeBanList() {
				pending = true
			}
		case <-gap:
			gap = nil
		}
		if pending && gap == nil {
			if wait := m.opt.ReloadGap - time.Since(lastReload); wait > 0 {
				gap = time.After(wait)
				continue
			}
			pending = false
			lastReload = time.Now()
			if err := m.opt.Reload(ctx); err != nil && ctx.Err() == nil {
				m.log.Warn("bot protection: nginx reload failed", "err", err)
			}
		}
	}
}

// listChanged asks Run to write the ban list and reload soon.
func (m *Manager) listChanged() {
	select {
	case m.reload <- struct{}{}:
	default:
	}
}

func (m *Manager) kickCrawlers() {
	select {
	case m.kickCrawl <- struct{}{}:
	default:
	}
}

// Status is what the interface shows about the bot protection of this node.
type Status struct {
	Active    bool            `json:"active"`
	Crawlers  []CrawlerStatus `json:"crawlers"`
	Countries CountryStatus   `json:"countries"`
	Bans      int             `json:"bans"`
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Status{Active: m.active, Bans: len(m.bans), Countries: m.geo.status}
	for _, c := range m.opt.Crawlers {
		st := m.crawlers.status[c.Name]
		st.Name, st.Label = c.Name, c.Label
		st.Networks = len(m.crawlers.nets[c.Name])
		s.Crawlers = append(s.Crawlers, st)
	}
	s.Countries.Wanted = sortedKeys(m.countries)
	s.Countries.Database = m.opt.Geo.Ready()
	return s
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ---- state kept across restarts ----

type savedState struct {
	Bans     []Ban                    `json:"bans"`
	Crawlers map[string][]string      `json:"crawlers"`
	Status   map[string]CrawlerStatus `json:"crawler_status"`
}

func (m *Manager) loadState() {
	b, err := os.ReadFile(filepath.Join(m.stateDir(), "state.json"))
	if err != nil {
		return
	}
	var st savedState
	if json.Unmarshal(b, &st) != nil {
		return
	}
	now := m.opt.Now()
	for _, ban := range st.Bans {
		// Bans saved by older versions name a single address; they keep the
		// host that banned it (manual bans have none: they apply everywhere).
		if p, err := banPrefix(ban.Addr); err == nil && ban.Until.After(now) {
			ban.Addr = prefixString(p)
			m.bans[banKey{p, ban.HostID}] = ban
		}
	}
	m.crawlers.nets = map[string][]netip.Prefix{}
	for name, list := range st.Crawlers {
		for _, s := range list {
			if p, err := netip.ParsePrefix(s); err == nil {
				m.crawlers.nets[name] = append(m.crawlers.nets[name], p)
			}
		}
	}
	m.crawlers.status = st.Status
	m.dirty = true
}

func (m *Manager) saveState() {
	m.mu.Lock()
	st := savedState{Crawlers: map[string][]string{}, Status: m.crawlers.status}
	for _, b := range m.bans {
		st.Bans = append(st.Bans, b)
	}
	for name, nets := range m.crawlers.nets {
		for _, p := range nets {
			st.Crawlers[name] = append(st.Crawlers[name], p.String())
		}
	}
	m.mu.Unlock()
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	if err := os.MkdirAll(m.stateDir(), 0o750); err != nil {
		m.log.Warn("bot protection: cannot keep state", "err", err)
		return
	}
	path := filepath.Join(m.stateDir(), "state.json")
	if err := os.WriteFile(path+".tmp", b, 0o600); err == nil {
		os.Rename(path+".tmp", path)
	}
}

// writeList writes one nginx list and logs a failure.
func (m *Manager) writeList(name string, body []byte) bool {
	changed, err := nginx.WriteBotList(m.opt.ConfDir, name, body)
	if err != nil {
		m.log.Error("bot protection: cannot write a list for nginx", "list", name, "err", err)
		return false
	}
	return changed
}
