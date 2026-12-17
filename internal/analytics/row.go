package analytics

import (
	"fmt"
	"strings"
	"time"
)

// Row is one access log line, ready for the Appender. Empty strings are stored
// as NULL for the optional columns (see Writer.appendRow).
type Row struct {
	TS             int64 // unix microseconds, UTC
	HostID         uint32
	Status         uint16
	UpstreamStatus uint16
	HasUpstream    bool // UpstreamTimeUS and UpstreamStatus are valid
	RequestTimeUS  uint32
	UpstreamTimeUS uint32
	BytesSent      uint64
	BodyBytesSent  uint64
	RequestLength  uint64
	Host           string
	ClientIP       string
	Method         string
	Path           string
	Query          string
	Protocol       string
	Scheme         string
	UpstreamAddr   string
	CacheStatus    string
	TLSProtocol    string
	Referer        string
	UserAgent      string
	RequestID      string

	// Worked out from the fields above when the line is read (package
	// enrich). Enriched says which of those steps were done; rows stored
	// before a step existed are filled in later by the Backfill.
	Browser, BrowserVersion, OS, Device string
	IsBot, PageView                     bool
	Visitor                             uint64 // daily, cookieless visitor id; 0 = none
	RefDomain, Source                   string
	UTMSource, UTMMedium, UTMCampaign   string
	Lang                                string
	Country, Region, City               string
	ASN                                 uint32
	ASOrg                               string
	Datacenter                          bool
	Enriched                            uint8

	// Blocked is why bot protection stopped the request ("" = it did not):
	// banned, fake_crawler, country, probe, bot:<category> or challenge.
	Blocked string

	// Request and response headers read only to work out the above; not stored.
	FetchDest, ContentType, CHMobile, CHPlatform, AcceptLanguage string
}

// The steps recorded in Row.Enriched (the "ev" column).
const (
	EnrichedBasic   = 1 << iota // browser, device, bot, page view, visitor, source, campaign, language
	EnrichedGeo                 // country, network (attempted: an address may be unknown)
	EnrichedShortIP             // client_ip was shortened
)

const dayLayout = "20060102"

// Partition is one daily table. Day is 00:00 UTC of the day it covers.
type Partition struct {
	Day   time.Time
	Table string
}

func (p Partition) End() time.Time { return p.Day.Add(24 * time.Hour) }

func dayOf(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

func tableFor(day time.Time) string { return "access_" + day.Format(dayLayout) }

func partitionFor(day time.Time) Partition { return Partition{Day: day, Table: tableFor(day)} }

var createPartitionSQL = `CREATE TABLE IF NOT EXISTS %s (
  ts               TIMESTAMP NOT NULL,
  host_id          UINTEGER  NOT NULL,
  host             VARCHAR,
  client_ip        VARCHAR,
  method           VARCHAR,
  path             VARCHAR,
  query            VARCHAR,
  protocol         VARCHAR,
  scheme           VARCHAR,
  status           USMALLINT NOT NULL,
  bytes_sent       UBIGINT,
  body_bytes_sent  UBIGINT,
  request_length   UBIGINT,
  request_time_us  UINTEGER,
  upstream_time_us UINTEGER,
  upstream_status  USMALLINT,
  upstream_addr    VARCHAR,
  cache_status     VARCHAR,
  tls_protocol     VARCHAR,
  referer          VARCHAR,
  user_agent       VARCHAR,
  request_id       VARCHAR` + enrichColumnsSQL + `
)`

// enrichColumns were added after the first release. Partitions created
// before have them added (see Writer.upgradePartitions), and since columns
// are added at the end, the order is the same in old and new partitions:
// the Appender relies on that.
var enrichColumns = []struct{ name, typ string }{
	{"browser", "VARCHAR"}, {"browser_version", "VARCHAR"}, {"os", "VARCHAR"}, {"device", "VARCHAR"},
	{"is_bot", "BOOLEAN"}, {"page_view", "BOOLEAN"}, {"visitor", "UBIGINT"},
	{"ref_domain", "VARCHAR"}, {"source", "VARCHAR"},
	{"utm_source", "VARCHAR"}, {"utm_medium", "VARCHAR"}, {"utm_campaign", "VARCHAR"}, {"lang", "VARCHAR"},
	{"country", "VARCHAR"}, {"region", "VARCHAR"}, {"city", "VARCHAR"}, {"asn", "UINTEGER"}, {"as_org", "VARCHAR"},
	{"datacenter", "BOOLEAN"}, {"ev", "UTINYINT"},
	// Added with bot protection: why nginx stopped the request.
	{"blocked", "VARCHAR"},
}

var enrichColumnsSQL = func() string {
	var b strings.Builder
	for _, c := range enrichColumns {
		fmt.Fprintf(&b, ",\n  %-16s %s", c.name, c.typ)
	}
	return b.String()
}()
