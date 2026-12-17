//go:build !lite

package analytics

import (
	"context"
	"database/sql/driver"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"
)

// maxBatchFactor bounds how far a batch may grow past FlushRows while the
// Writer is catching up, which also bounds what one failed flush can lose.
const maxBatchFactor = 20

type command struct {
	run  func(ctx context.Context) error
	done chan error
}

// Writer is the only mutator of the DuckDB file. It appends rows, creates and
// drops partitions, trims and checkpoints, all on one dedicated connection.
type Writer struct {
	opt  WriterOptions
	log  *slog.Logger
	conn driver.Conn

	rows     <-chan Row
	commands chan command
	stopped  chan struct{}

	catalog atomic.Pointer[[]Partition]

	// Owned by the Run goroutine.
	day      time.Time
	app      *duckdb.Appender
	pending  int             // rows in the appender since the last flush
	side     map[int64][]Row // rows for a day other than the appender's, by unix day
	sideRows int

	appended, lost, outOfRange, flushes, flushErrs atomic.Uint64
	lastFlushNS                                    atomic.Int64
	rate                                           atomic.Uint64 // rows appended in the last second
}

// NewWriter connects, loads the partition catalog and makes sure today's and
// tomorrow's partitions exist. Run must be called to start consuming rows.
func NewWriter(ctx context.Context, db *DB, rows <-chan Row, opt WriterOptions, log *slog.Logger) (*Writer, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	conn, err := db.writerConn(ctx)
	if err != nil {
		return nil, fmt.Errorf("writer connection: %w", err)
	}
	w := &Writer{
		opt: opt, log: log, conn: conn, rows: rows,
		commands: make(chan command),
		stopped:  make(chan struct{}),
		side:     map[int64][]Row{},
	}
	if err := w.loadCatalog(ctx, db); err != nil {
		conn.Close()
		return nil, err
	}
	if err := w.upgradePartitions(ctx, db); err != nil {
		conn.Close()
		return nil, err
	}
	today := dayOf(opt.Now())
	for _, d := range []time.Time{today, today.Add(24 * time.Hour)} {
		if err := w.ensurePartition(ctx, d); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if err := w.openAppender(today); err != nil {
		conn.Close()
		return nil, err
	}
	return w, nil
}

// Partitions returns the current immutable catalog snapshot, sorted by day.
func (w *Writer) Partitions() []Partition { return *w.catalog.Load() }

func (w *Writer) Stats() WriterStats {
	return WriterStats{
		RowsAppended:   w.appended.Load(),
		RowsLost:       w.lost.Load(),
		RowsOutOfRange: w.outOfRange.Load(),
		Flushes:        w.flushes.Load(),
		FlushErrors:    w.flushErrs.Load(),
		LastFlushMS:    float64(w.lastFlushNS.Load()) / 1e6,
		RowsPerSecond:  float64(w.rate.Load()),
	}
}

// Run consumes rows until the rows channel is closed, then flushes,
// checkpoints and closes the connection. Shutdown is driven by closing the
// channel (after the producers have stopped) so nothing in flight is lost.
func (w *Writer) Run() {
	defer close(w.stopped)
	ctx := context.Background()
	ticker := time.NewTicker(w.opt.FlushInterval)
	defer ticker.Stop()
	rateTick := time.NewTicker(time.Second)
	defer rateTick.Stop()
	var lastCount uint64

	for {
		select {
		case r, ok := <-w.rows:
			if !ok {
				w.flush(ctx)
				if err := w.exec(ctx, "CHECKPOINT"); err != nil {
					w.log.Warn("final checkpoint failed", "err", err)
				}
				if w.app != nil {
					w.app.Close()
				}
				w.conn.Close()
				return
			}
			w.add(r)
			// Group commit: a flush costs one fsync however many rows it
			// carries. When the queue still holds rows (the last flush was
			// slow), keep appending and let the batch grow, up to a bound.
			if n := w.pending + w.sideRows; n >= w.opt.FlushRows && (len(w.rows) == 0 || n >= maxBatchFactor*w.opt.FlushRows) {
				w.flush(ctx)
			}
		case <-ticker.C:
			w.flush(ctx)
			w.rollover(ctx)
		case <-rateTick.C:
			n := w.appended.Load()
			w.rate.Store(n - lastCount)
			lastCount = n
		case cmd := <-w.commands:
			w.flush(ctx)
			cmd.done <- cmd.run(ctx)
		}
	}
}

func (w *Writer) add(r Row) {
	day := time.UnixMicro(r.TS).UTC().Truncate(24 * time.Hour)
	if day.Equal(w.day) && w.app != nil {
		if err := appendRow(w.app, &r); err != nil {
			// A row the appender rejects outright (not a flush failure).
			w.lost.Add(1)
			w.log.Debug("append rejected row", "err", err)
			return
		}
		w.pending++
		return
	}
	k := day.Unix() / 86400
	w.side[k] = append(w.side[k], r)
	w.sideRows++
}

func (w *Writer) flush(ctx context.Context) {
	if w.pending == 0 && w.sideRows == 0 {
		return
	}
	start := time.Now()
	if w.pending > 0 {
		if err := w.app.Flush(); err != nil {
			w.flushFailed(w.pending, w.day, err)
			// Never retry: drop the appender (and its buffered rows) and start clean.
			w.app.Close()
			w.app = nil
			if err := w.openAppender(w.day); err != nil {
				w.log.Error("reopen appender failed", "err", err)
			}
		} else {
			w.appended.Add(uint64(w.pending))
		}
		w.pending = 0
	}
	if w.sideRows > 0 {
		w.flushSide(ctx)
	}
	w.flushes.Add(1)
	w.lastFlushNS.Store(int64(time.Since(start)))
}

// flushSide stores rows that belong to a day other than the appender's: late
// datagrams around midnight, or clock edge cases. Days outside
// [now - retention, tomorrow] are dropped.
func (w *Writer) flushSide(ctx context.Context) {
	now := w.opt.Now()
	oldest := dayOf(now.Add(-w.opt.Retention()))
	newest := dayOf(now).Add(24 * time.Hour)
	for k, rows := range w.side {
		day := time.Unix(k*86400, 0).UTC()
		delete(w.side, k)
		if day.Before(oldest) || day.After(newest) {
			w.outOfRange.Add(uint64(len(rows)))
			continue
		}
		if err := w.appendSide(ctx, day, rows); err != nil {
			w.flushFailed(len(rows), day, err)
			continue
		}
		w.appended.Add(uint64(len(rows)))
	}
	w.sideRows = 0
}

func (w *Writer) appendSide(ctx context.Context, day time.Time, rows []Row) error {
	if day.Equal(w.day) && w.app != nil { // appender was reopened since these were buffered
		for i := range rows {
			if err := appendRow(w.app, &rows[i]); err != nil {
				return err
			}
		}
		return w.app.Flush()
	}
	if err := w.ensurePartition(ctx, day); err != nil {
		return err
	}
	app, err := duckdb.NewAppenderFromConn(w.conn, "", tableFor(day))
	if err != nil {
		return err
	}
	for i := range rows {
		if err := appendRow(app, &rows[i]); err != nil {
			app.Close()
			return err
		}
	}
	return app.Close() // Close flushes
}

func (w *Writer) flushFailed(n int, day time.Time, err error) {
	w.flushErrs.Add(1)
	w.lost.Add(uint64(n))
	w.log.Error("flush failed, batch lost", "rows", n, "partition", tableFor(day), "err", err)
}

// rollover switches the appender at UTC midnight and creates tomorrow's
// partition ahead of time. Called after a flush, so the appender is empty.
func (w *Writer) rollover(ctx context.Context) {
	now := w.opt.Now()
	today := dayOf(now)
	if !today.Equal(w.day) || w.app == nil {
		if w.app != nil {
			w.app.Close()
			w.app = nil
		}
		if err := w.ensurePartition(ctx, today); err != nil {
			w.log.Error("create partition failed", "partition", tableFor(today), "err", err)
			return
		}
		if err := w.openAppender(today); err != nil {
			w.log.Error("open appender failed", "partition", tableFor(today), "err", err)
			return
		}
		w.log.Info("switched partition", "partition", tableFor(today))
	}
	if tomorrow := today.Add(24 * time.Hour); now.After(tomorrow.Add(-time.Hour)) && !w.has(tomorrow) {
		if err := w.ensurePartition(ctx, tomorrow); err != nil {
			w.log.Error("create partition failed", "partition", tableFor(tomorrow), "err", err)
		}
	}
}

func (w *Writer) openAppender(day time.Time) error {
	app, err := duckdb.NewAppenderFromConn(w.conn, "", tableFor(day))
	if err != nil {
		return fmt.Errorf("appender for %s: %w", tableFor(day), err)
	}
	w.app, w.day = app, day
	return nil
}

func appendRow(a *duckdb.Appender, r *Row) error {
	var ut, us driver.Value
	if r.HasUpstream {
		ut, us = r.UpstreamTimeUS, r.UpstreamStatus
	}
	return a.AppendRow(
		time.UnixMicro(r.TS).UTC(), r.HostID,
		opt(r.Host), opt(r.ClientIP), opt(r.Method), opt(r.Path), opt(r.Query), opt(r.Protocol), opt(r.Scheme),
		r.Status, r.BytesSent, r.BodyBytesSent, r.RequestLength, r.RequestTimeUS,
		ut, us,
		opt(r.UpstreamAddr), opt(r.CacheStatus), opt(r.TLSProtocol), opt(r.Referer), opt(r.UserAgent),
		r.RequestID,
		opt(r.Browser), opt(r.BrowserVersion), opt(r.OS), opt(r.Device),
		flag(r.IsBot, r.Enriched&EnrichedBasic != 0), flag(r.PageView, r.Enriched&EnrichedBasic != 0), nonZero(r.Visitor),
		opt(r.RefDomain), opt(r.Source), opt(r.UTMSource), opt(r.UTMMedium), opt(r.UTMCampaign), opt(r.Lang),
		opt(r.Country), opt(r.Region), opt(r.City), nonZero(r.ASN), opt(r.ASOrg),
		flag(r.Datacenter, r.Enriched&EnrichedGeo != 0 && r.ASN != 0), r.Enriched,
		opt(r.Blocked),
	)
}

// flag stores b, or NULL when it was not worked out.
func flag(b, known bool) driver.Value {
	if !known {
		return nil
	}
	return b
}

func nonZero[T uint32 | uint64](n T) driver.Value {
	if n == 0 {
		return nil
	}
	return n
}

func opt(s string) driver.Value {
	if s == "" {
		return nil
	}
	return s
}

// ---- catalog ----

func (w *Writer) loadCatalog(ctx context.Context, db *DB) error {
	rows, err := db.Read().QueryContext(ctx,
		`SELECT table_name FROM information_schema.tables WHERE table_schema = 'main' AND table_name LIKE 'access\_%' ESCAPE '\'`)
	if err != nil {
		return fmt.Errorf("list partitions: %w", err)
	}
	defer rows.Close()
	var parts []Partition
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		day, err := time.Parse(dayLayout, name[len("access_"):])
		if err != nil {
			continue // not one of ours
		}
		parts = append(parts, partitionFor(day))
	}
	w.publish(parts)
	return rows.Err()
}

// upgradePartitions adds the enrichment columns to partitions created by an
// older version. Their rows are filled in by the Backfill. A partition is
// old when it lacks the newest column.
func (w *Writer) upgradePartitions(ctx context.Context, db *DB) error {
	rows, err := db.Read().QueryContext(ctx, `SELECT t.table_name FROM information_schema.tables t
		WHERE t.table_schema = 'main' AND t.table_name LIKE 'access\_%' ESCAPE '\'
		AND NOT EXISTS (SELECT 1 FROM information_schema.columns c
			WHERE c.table_schema = 'main' AND c.table_name = t.table_name AND c.column_name = 'blocked')`)
	if err != nil {
		return fmt.Errorf("find old partitions: %w", err)
	}
	var old []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		old = append(old, name)
	}
	rows.Close()
	for _, t := range old {
		for _, c := range enrichColumns {
			if err := w.exec(ctx, "ALTER TABLE "+t+" ADD COLUMN IF NOT EXISTS "+c.name+" "+c.typ); err != nil {
				return fmt.Errorf("add column %s to %s: %w", c.name, t, err)
			}
		}
	}
	if len(old) > 0 {
		w.log.Info("added the visitor analytics columns to older partitions", "partitions", len(old))
	}
	return nil
}

func (w *Writer) publish(parts []Partition) {
	slices.SortFunc(parts, func(a, b Partition) int { return a.Day.Compare(b.Day) })
	w.catalog.Store(&parts)
}

func (w *Writer) has(day time.Time) bool {
	for _, p := range w.Partitions() {
		if p.Day.Equal(day) {
			return true
		}
	}
	return false
}

func (w *Writer) ensurePartition(ctx context.Context, day time.Time) error {
	if w.catalog.Load() != nil && w.has(day) {
		return nil
	}
	if err := w.exec(ctx, fmt.Sprintf(createPartitionSQL, tableFor(day))); err != nil {
		return fmt.Errorf("create %s: %w", tableFor(day), err)
	}
	w.publish(append(slices.Clone(w.Partitions()), partitionFor(day)))
	return nil
}

func (w *Writer) exec(ctx context.Context, q string, args ...driver.NamedValue) error {
	_, err := w.conn.(driver.ExecerContext).ExecContext(ctx, q, args)
	return err
}

// ---- commands (called from other goroutines) ----

func (w *Writer) do(ctx context.Context, run func(ctx context.Context) error) error {
	cmd := command{run: run, done: make(chan error, 1)}
	select {
	case w.commands <- cmd:
	case <-w.stopped:
		return ErrWriterStopped
	case <-ctx.Done():
		return ctx.Err()
	}
	// Once accepted the command runs to completion; wait for it so callers
	// never race with a mutation they requested.
	return <-cmd.done
}

// DropPartition removes a whole day. Dropping the day being appended to is refused.
func (w *Writer) DropPartition(ctx context.Context, day time.Time) error {
	return w.do(ctx, func(ctx context.Context) error {
		if day.Equal(w.day) {
			return fmt.Errorf("refusing to drop the active partition %s", tableFor(day))
		}
		if err := w.exec(ctx, "DROP TABLE IF EXISTS "+tableFor(day)); err != nil {
			return err
		}
		w.publish(slices.DeleteFunc(slices.Clone(w.Partitions()), func(p Partition) bool { return p.Day.Equal(day) }))
		return nil
	})
}

// TrimPartition deletes rows of one partition with from <= ts < to. Callers
// keep the range to an hour so a single command never holds the Writer long.
func (w *Writer) TrimPartition(ctx context.Context, day, from, to time.Time) error {
	return w.do(ctx, func(ctx context.Context) error {
		if !w.has(day) {
			return nil
		}
		return w.exec(ctx, "DELETE FROM "+tableFor(day)+" WHERE ts >= ? AND ts < ?",
			driver.NamedValue{Ordinal: 1, Value: from.UTC()}, driver.NamedValue{Ordinal: 2, Value: to.UTC()})
	})
}

// Checkpoint runs right after a flush on the Writer's own connection, so the
// appender holds no open transaction. Readers in flight can still make DuckDB
// defer it; the caller simply tries again next cycle.
func (w *Writer) Checkpoint(ctx context.Context) error {
	return w.do(ctx, func(ctx context.Context) error { return w.exec(ctx, "CHECKPOINT") })
}

// Exec runs fn on the Writer's connection, between two flushes. fn gets an
// exec function for statements with positional (?) parameters. Callers keep
// each call short: rows wait in the queue meanwhile.
func (w *Writer) Exec(ctx context.Context, fn func(ctx context.Context, exec func(q string, args ...any) error) error) error {
	return w.do(ctx, func(ctx context.Context) error {
		return fn(ctx, func(q string, args ...any) error {
			nv := make([]driver.NamedValue, len(args))
			for i, a := range args {
				nv[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
			}
			return w.exec(ctx, q, nv...)
		})
	})
}

// Stopped is closed when Run has returned.
func (w *Writer) Stopped() <-chan struct{} { return w.stopped }
