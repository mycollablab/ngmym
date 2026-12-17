package enrich

import (
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Place is what an IP database says about an address.
type Place struct {
	Country    string // ISO 3166-1 alpha-2, such as "DE"
	Region     string // state or province (city databases only)
	City       string // (city databases only)
	ASN        uint32 // the network the address belongs to
	ASOrg      string // its owner, such as "Comcast Cable Communications, LLC"
	Datacenter bool   // the network is a hosting or cloud provider: rarely a person at a browser
}

// GeoDB holds the open IP databases. Readers are swapped as a whole when a
// newer database is downloaded; lookups never wait for that.
type GeoDB struct {
	cur atomic.Pointer[geoReaders]
	gen atomic.Uint64 // counts swaps, so users of the data notice a new database
}

// Generation changes whenever a different database is installed.
func (g *GeoDB) Generation() uint64 {
	if g == nil {
		return 0
	}
	return g.gen.Load()
}

// CountryNetworks calls fn, in address order, for every network of the
// location database whose country is in want. It reads the whole database,
// so it takes a while: callers keep the result.
func (g *GeoDB) CountryNetworks(want map[string]bool, fn func(p netip.Prefix, country string)) error {
	if g == nil {
		return errors.New("no location database is loaded")
	}
	cur := g.cur.Load()
	if cur == nil {
		return errors.New("no location database is loaded")
	}
	// Networks share data records: decode each record once.
	byOffset := map[uintptr]string{}
	for res := range cur.location.Networks() {
		if err := res.Err(); err != nil {
			return err
		}
		off := res.Offset()
		cc, seen := byOffset[off]
		if !seen {
			var iso string
			if err := res.DecodePath(&iso, "country", "iso_code"); err != nil {
				return err
			}
			cc = strings.ToUpper(iso)
			byOffset[off] = cc
		}
		if want[cc] {
			fn(res.Prefix(), cc)
		}
	}
	return nil
}

type geoReaders struct {
	location *maxminddb.Reader // country or city database
	asn      *maxminddb.Reader // may be nil
}

// Ready reports whether a location database is loaded.
func (g *GeoDB) Ready() bool { return g != nil && g.cur.Load() != nil }

// Swap installs new readers (location must not be nil; asn may be). The
// previous ones are closed a little later, once lookups in flight are done.
func (g *GeoDB) Swap(location, asn *maxminddb.Reader) {
	var next *geoReaders
	if location != nil {
		next = &geoReaders{location: location, asn: asn}
	}
	old := g.cur.Swap(next)
	g.gen.Add(1)
	if old != nil {
		time.AfterFunc(time.Minute, func() {
			old.location.Close()
			if old.asn != nil && (next == nil || old.asn != next.asn) {
				old.asn.Close()
			}
		})
	}
}

// The fields of GeoIP2/GeoLite2 and DB-IP databases (same layout).
type locationRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	// The ASN fields live in the same record in combined databases (DB-IP
	// "asn" and IPinfo files).
	ASN   uint32 `maxminddb:"autonomous_system_number"`
	ASOrg string `maxminddb:"autonomous_system_organization"`
}

type asnRecord struct {
	ASN   uint32 `maxminddb:"autonomous_system_number"`
	ASOrg string `maxminddb:"autonomous_system_organization"`
}

// Lookup finds ip. ok is false when no database is loaded or ip is not an
// address.
func (g *GeoDB) Lookup(ip string) (p Place, ok bool) {
	if g == nil {
		return p, false
	}
	r := g.cur.Load()
	if r == nil {
		return p, false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return p, false
	}
	addr = addr.Unmap()
	var loc locationRecord
	if r.location.Lookup(addr).Decode(&loc) == nil {
		p.Country = strings.ToUpper(clip(loc.Country.ISOCode, 2))
		if len(loc.Subdivisions) > 0 {
			p.Region = clip(loc.Subdivisions[0].Names["en"], 100)
		}
		p.City = clip(loc.City.Names["en"], 100)
		p.ASN, p.ASOrg = loc.ASN, loc.ASOrg
	}
	if r.asn != nil {
		var a asnRecord
		if r.asn.Lookup(addr).Decode(&a) == nil && a.ASN != 0 {
			p.ASN, p.ASOrg = a.ASN, a.ASOrg
		}
	}
	p.ASOrg = clip(p.ASOrg, 120)
	p.Datacenter = IsDatacenter(p.ASN, p.ASOrg)
	return p, true
}

// datacenterASNs are networks of cloud and hosting providers. Traffic from
// them is almost always automated (crawlers, monitors, scanners), though a
// person on a VPN can show up here too.
var datacenterASNs = map[uint32]bool{
	16509: true, 14618: true, 8987: true, // Amazon
	15169: true, 396982: true, 19527: true, // Google
	8075: true, 8068: true, // Microsoft
	14061: true,               // DigitalOcean
	24940: true, 213230: true, // Hetzner
	16276: true,              // OVH
	63949: true,              // Linode / Akamai cloud
	20473: true,              // Vultr (Choopa)
	45102: true, 37963: true, // Alibaba
	132203: true, 45090: true, // Tencent
	31898: true,              // Oracle
	51167: true,              // Contabo
	12876: true,              // Scaleway
	60781: true, 28753: true, // Leaseweb
	9009:   true,               // M247
	47583:  true,               // Hostinger
	36352:  true,               // ColoCrossing
	53667:  true,               // FranTech / BuyVM
	62567:  true,               // DigitalOcean (old)
	202425: true, 211252: true, // IP Volume, Delis (scanners)
	398324: true, 398705: true, // Censys
	46606:  true, // Unified Layer
	26496:  true, // GoDaddy
	55286:  true, // B2 Net
	40021:  true, // Contabo US
	135377: true, // UCloud
	44477:  true, // Stark Industries
	210644: true, // AEZA
}

// relayASNs carry people's own browsing: iCloud Private Relay leaves through
// Akamai, Cloudflare and Fastly, and Cloudflare WARP through Cloudflare.
var relayASNs = map[uint32]bool{13335: true, 36183: true, 20940: true, 16625: true, 54113: true}

// IsDatacenter reports whether a network belongs to a hosting or cloud provider.
func IsDatacenter(asn uint32, org string) bool {
	if relayASNs[asn] {
		return false
	}
	if datacenterASNs[asn] {
		return true
	}
	o := strings.ToLower(org)
	for _, w := range []string{"hosting", "datacenter", "data center", "cloud", "server", "vps", "colocation"} {
		if strings.Contains(o, w) {
			return true
		}
	}
	return false
}

// ShortenIP drops the part of an address that identifies a single
// connection: the last byte of an IPv4 address (keeping a /24), and all but
// the first 48 bits of an IPv6 address.
func ShortenIP(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ip
	}
	return p.Addr().String()
}
