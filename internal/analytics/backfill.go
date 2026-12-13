//go:build !lite

package analytics

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Backfill fills in the visitor fields of rows stored before a step existed
// or was switched on: rows from an older version, rows recorded while the
// IP database was still downloading, and client addresses stored before
// shortening was turned on. It works one hour of one partition at a time,
// newest first, through the Writer, so ingestion only ever waits briefly.
type Backfill struct {
	W    *Writer
	DB   *DB
	E    Enrichment
	Log  *slog.Logger
	Kick <-chan struct{} // start a pass now (a setting changed, a database arrived)

	salts map[string]string // per partition: the salt for visitor ids of rows filled in
}

// Run makes a pass at start, every 15 minutes, and when kicked.
func (b *Backfill) Run(ctx context.Context) error {
	b.salts = map[string]string{}
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		if err := b.pass(ctx); err != nil && ctx.Err() == nil {
			b.Log.Warn("filling in visitor analytics failed; will try again", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-b.Kick:
		}
	}
}

func (b *Backfill) want() uint8 {
	w := uint8(EnrichedBasic)
	if b.E.GeoReady() {
		w |= EnrichedGeo
	}
	if b.E.ShortenIPs() {
		w |= EnrichedShortIP
	}
	return w
}

func (b *Backfill) pass(ctx context.Context) error {
	parts := b.W.Partitions()
	done := 0
	for i := len(parts) - 1; i >= 0; i-- {
		p := parts[i]
		hours, err := b.hoursToDo(ctx, p.Table, b.want())
		if err != nil {
			if strings.Contains(err.Error(), "Catalog Error") {
				continue // dropped meanwhile
			}
			return err
		}
		for _, h := range hours {
			if err := b.hour(ctx, p.Table, h); err != nil {
				return fmt.Errorf("%s %s: %w", p.Table, h.Format("15:04"), err)
			}
			done++
			select { // leave the Writer to the rows for a moment
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	if done > 0 {
		b.Log.Info("filled in visitor analytics for stored requests", "hours", done)
	}
	return nil
}

func (b *Backfill) hoursToDo(ctx context.Context, table string, want uint8) ([]time.Time, error) {
	rows, err := b.DB.Read().QueryContext(ctx, "SELECT DISTINCT date_trunc('hour', ts) AS h FROM "+table+
		" WHERE coalesce(ev, 0) & ? <> ? ORDER BY h DESC", want, want)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []time.Time
	for rows.Next() {
		var h time.Time
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h.UTC())
	}
	return out, rows.Err()
}

// distinct reads the distinct values of expr among the hour's rows still
// missing step.
func (b *Backfill) distinct(ctx context.Context, table, expr string, from time.Time, step uint8) ([]string, error) {
	rows, err := b.DB.Read().QueryContext(ctx, "SELECT DISTINCT "+expr+" FROM "+table+
		" WHERE ts >= ? AND ts < ? AND coalesce(ev, 0) & ? = 0", from, from.Add(time.Hour), step)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s *string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, *s)
		}
	}
	return out, rows.Err()
}

// insert fills a temporary table in chunks.
func insert(exec func(string, ...any) error, table string, cols int, rows [][]any) error {
	const chunk = 100
	tuple := "(" + strings.TrimSuffix(strings.Repeat("?, ", cols), ", ") + ")"
	for len(rows) > 0 {
		n := min(chunk, len(rows))
		args := make([]any, 0, n*cols)
		for _, r := range rows[:n] {
			args = append(args, r...)
		}
		q := "INSERT INTO " + table + " VALUES " + strings.TrimSuffix(strings.Repeat(tuple+", ", n), ", ")
		if err := exec(q, args...); err != nil {
			return err
		}
		rows = rows[n:]
	}
	return nil
}

// pageViewSQL is enrich.LooksLikePage in SQL, for rows logged without the
// headers that tell a page apart (all rows from before they were logged).
const pageViewSQL = `(method = 'GET' AND ((status >= 200 AND status < 300) OR status = 304) AND (
	regexp_matches(lower(coalesce(path, '')), '\.(html|htm|php|asp|aspx|jsp|shtml)$')
	OR (NOT regexp_matches(coalesce(path, ''), '\.[^/]*$') AND NOT starts_with(coalesce(path, ''), '/api/'))))`

func campaignSQL(tag string) string {
	return "nullif(left(lower(trim(url_decode(regexp_extract(coalesce(query, ''), '(?:^|&)" + tag + "=([^&]*)', 1)))), 100), '')"
}

func (b *Backfill) hour(ctx context.Context, table string, from time.Time) error {
	to := from.Add(time.Hour)
	where := " WHERE ts >= ? AND ts < ? AND coalesce(ev, 0) & ? = 0"
	salt, ok := b.salts[table]
	if !ok {
		var r [16]byte
		rand.Read(r[:])
		salt = hex.EncodeToString(r[:])
		b.salts[table] = salt
	}

	// 1. Browser, device, sources, campaigns, page views, visitor ids.
	uas, err := b.distinct(ctx, table, "coalesce(user_agent, '')", from, EnrichedBasic)
	if err != nil {
		return err
	}
	refs, err := b.distinct(ctx, table, "coalesce(referer, '')", from, EnrichedBasic)
	if err != nil {
		return err
	}
	var uaRows, refRows [][]any
	for _, ua := range uas {
		br, ver, os, dev, bot := b.E.Agent(ua)
		uaRows = append(uaRows, []any{ua, br, ver, os, dev, bot})
	}
	for _, ref := range refs {
		d, kind := b.E.RefDomain(ref)
		refRows = append(refRows, []any{ref, d, kind})
	}
	if len(uas) > 0 || len(refs) > 0 {
		err = b.W.Exec(ctx, func(ctx context.Context, exec func(string, ...any) error) error {
			for _, q := range []string{
				"CREATE OR REPLACE TEMP TABLE bf_ua (ua VARCHAR, browser VARCHAR, ver VARCHAR, os VARCHAR, device VARCHAR, bot BOOLEAN)",
				"CREATE OR REPLACE TEMP TABLE bf_ref (ref VARCHAR, domain VARCHAR, kind VARCHAR)",
			} {
				if err := exec(q); err != nil {
					return err
				}
			}
			if err := insert(exec, "bf_ua", 6, uaRows); err != nil {
				return err
			}
			if err := insert(exec, "bf_ref", 3, refRows); err != nil {
				return err
			}
			args := []any{from, to, EnrichedBasic}
			if err := exec(`UPDATE `+table+` t SET browser = nullif(m.browser, ''), browser_version = nullif(m.ver, ''),
				os = nullif(m.os, ''), device = nullif(m.device, ''), is_bot = m.bot
				FROM bf_ua m`+where+` AND coalesce(t.user_agent, '') = m.ua`, args...); err != nil {
				return err
			}
			if err := exec(`UPDATE `+table+` t SET ref_domain = nullif(m.domain, ''),
				source = CASE WHEN m.kind = 'direct' THEN 'direct'
					WHEN m.domain <> '' AND m.domain = regexp_replace(lower(coalesce(t.host, '')), '^www\.', '') THEN 'internal'
					ELSE m.kind END
				FROM bf_ref m`+where+` AND coalesce(t.referer, '') = m.ref`, args...); err != nil {
				return err
			}
			return exec(`UPDATE `+table+` SET page_view = `+pageViewSQL+`,
				visitor = CASE WHEN client_ip IS NULL THEN NULL ELSE hash(?, coalesce(host, ''), client_ip, coalesce(user_agent, '')) >> 1 END,
				utm_source = `+campaignSQL("utm_source")+`, utm_medium = `+campaignSQL("utm_medium")+`,
				utm_campaign = `+campaignSQL("utm_campaign")+`,
				ev = coalesce(ev, 0) | ?`+where, salt, EnrichedBasic, from, to, EnrichedBasic)
		})
		if err != nil {
			return err
		}
	}

	// 2. Country and network.
	if b.E.GeoReady() {
		ips, err := b.distinct(ctx, table, "client_ip", from, EnrichedGeo)
		if err != nil {
			return err
		}
		var geoRows [][]any
		for _, ip := range ips {
			if c, r, city, asn, org, dc, ok := b.E.Place(ip); ok {
				var a any
				if asn != 0 {
					a = asn
				}
				geoRows = append(geoRows, []any{ip, c, r, city, a, org, dc})
			}
		}
		err = b.W.Exec(ctx, func(ctx context.Context, exec func(string, ...any) error) error {
			if err := exec("CREATE OR REPLACE TEMP TABLE bf_geo (ip VARCHAR, country VARCHAR, region VARCHAR, city VARCHAR, asn UINTEGER, org VARCHAR, dc BOOLEAN)"); err != nil {
				return err
			}
			if err := insert(exec, "bf_geo", 7, geoRows); err != nil {
				return err
			}
			if err := exec(`UPDATE `+table+` t SET country = nullif(m.country, ''), region = nullif(m.region, ''),
				city = nullif(m.city, ''), asn = m.asn, as_org = nullif(m.org, ''), datacenter = CASE WHEN m.asn IS NULL THEN NULL ELSE m.dc END
				FROM bf_geo m`+where+` AND t.client_ip = m.ip`, from, to, EnrichedGeo); err != nil {
				return err
			}
			return exec("UPDATE "+table+" SET ev = coalesce(ev, 0) | ?"+where, EnrichedGeo, from, to, EnrichedGeo)
		})
		if err != nil {
			return err
		}
	}

	// 3. Shorten client addresses (after the visitor ids and locations
	// that needed them in full).
	if b.E.ShortenIPs() {
		ips, err := b.distinct(ctx, table, "client_ip", from, EnrichedShortIP)
		if err != nil {
			return err
		}
		var ipRows [][]any
		for _, ip := range ips {
			if s := b.E.ShortenIP(ip); s != ip {
				ipRows = append(ipRows, []any{ip, s})
			}
		}
		err = b.W.Exec(ctx, func(ctx context.Context, exec func(string, ...any) error) error {
			if err := exec("CREATE OR REPLACE TEMP TABLE bf_ip (ip VARCHAR, short VARCHAR)"); err != nil {
				return err
			}
			if err := insert(exec, "bf_ip", 2, ipRows); err != nil {
				return err
			}
			if err := exec(`UPDATE `+table+` t SET client_ip = m.short FROM bf_ip m`+where+` AND t.client_ip = m.ip`,
				from, to, EnrichedShortIP); err != nil {
				return err
			}
			return exec("UPDATE "+table+" SET ev = coalesce(ev, 0) | ?"+where, EnrichedShortIP, from, to, EnrichedShortIP)
		})
		if err != nil {
			return err
		}
	}
	return nil
}
