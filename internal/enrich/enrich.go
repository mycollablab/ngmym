package enrich

import (
	"sync/atomic"

	"github.com/mycollablab/ngmym/internal/analytics"
)

// Enricher fills in the visitor fields of rows as they are read.
type Enricher struct {
	Salts *Salts
	Geo   *GeoDB // may hold no database: rows then get no location
	short atomic.Bool
}

// SetShortenIPs turns shortening of stored client addresses on or off.
func (e *Enricher) SetShortenIPs(on bool) { e.short.Store(on) }
func (e *Enricher) ShortenIPs() bool      { return e.short.Load() }

// cacheSize bounds each worker's caches. User-Agent and referrer strings
// repeat a lot; when a cache is full it starts over.
const cacheSize = 20000

type refKey struct{ ref, host string }
type refVal struct{ domain, source string }

// Worker returns the function one ingest worker runs on every row. Each
// worker has its own caches, so there is no locking on the hot path.
func (e *Enricher) Worker() func(*analytics.Row) {
	agents := map[string]Agent{}
	refs := map[refKey]refVal{}
	return func(r *analytics.Row) {
		key := r.UserAgent
		if r.CHMobile != "" || r.CHPlatform != "" {
			key += "\x00" + r.CHMobile + "\x00" + r.CHPlatform
		}
		a, ok := agents[key]
		if !ok {
			if len(agents) >= cacheSize {
				clear(agents)
			}
			a = ParseAgent(r.UserAgent, Hints{Mobile: r.CHMobile, Platform: r.CHPlatform})
			agents[key] = a
		}
		r.Browser, r.BrowserVersion, r.OS, r.Device, r.IsBot = a.Browser, a.Version, a.OS, a.Device, a.Bot
		r.PageView = PageView(r.Method, int(r.Status), r.Path, r.FetchDest, r.ContentType)

		rk := refKey{r.Referer, r.Host}
		rv, ok := refs[rk]
		if !ok {
			if len(refs) >= cacheSize {
				clear(refs)
			}
			rv.domain, rv.source = Referrer(r.Referer, r.Host)
			refs[rk] = rv
		}
		r.RefDomain, r.Source = rv.domain, rv.source
		r.UTMSource, r.UTMMedium, r.UTMCampaign = Campaign(r.Query)
		r.Lang = Language(r.AcceptLanguage)
		if e.Salts != nil && r.ClientIP != "" {
			r.Visitor = e.Salts.Visitor(r.TS, r.Host, r.ClientIP, r.UserAgent)
		}
		r.Enriched = analytics.EnrichedBasic

		if p, ok := e.Geo.Lookup(r.ClientIP); ok {
			r.Country, r.Region, r.City, r.ASN, r.ASOrg, r.Datacenter = p.Country, p.Region, p.City, p.ASN, p.ASOrg, p.Datacenter
			r.Enriched |= analytics.EnrichedGeo
		}
		if e.short.Load() && r.ClientIP != "" {
			r.ClientIP = ShortenIP(r.ClientIP)
			r.Enriched |= analytics.EnrichedShortIP
		}
	}
}

// The Enricher also serves the analytics Backfill (analytics.Enrichment),
// so stored rows are filled in by the same rules.

func (e *Enricher) Agent(ua string) (browser, version, os, device string, bot bool) {
	a := ParseAgent(ua, Hints{})
	return a.Browser, a.Version, a.OS, a.Device, a.Bot
}

func (e *Enricher) RefDomain(ref string) (string, string) { return RefDomain(ref) }

func (e *Enricher) Place(ip string) (country, region, city string, asn uint32, asOrg string, datacenter, ok bool) {
	p, ok := e.Geo.Lookup(ip)
	return p.Country, p.Region, p.City, p.ASN, p.ASOrg, p.Datacenter, ok
}

func (e *Enricher) GeoReady() bool             { return e.Geo.Ready() }
func (e *Enricher) ShortenIP(ip string) string { return ShortenIP(ip) }

var _ analytics.Enrichment = (*Enricher)(nil)
