package analytics

import "time"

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
}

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

const createPartitionSQL = `CREATE TABLE IF NOT EXISTS %s (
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
  request_id       VARCHAR
)`
