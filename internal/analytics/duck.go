//go:build !lite

// Package analytics owns the DuckDB file: one Writer goroutine performs every
// mutation, dashboard queries go through a small read pool.
package analytics

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"
)

type Options struct {
	Path        string
	MemoryLimit string
	Threads     int
	ReadPool    int
}

// DB bundles the connector (used by the Writer for its dedicated connection)
// and the read pool. Both share one in-process database instance.
type DB struct {
	connector *duckdb.Connector
	read      *sql.DB
}

// Open opens the analytics database. Analytics data is disposable: if the file
// cannot be opened it is moved aside and a fresh one is created.
func Open(ctx context.Context, o Options, log *slog.Logger) (*DB, error) {
	db, err := open(ctx, o)
	if err == nil {
		return db, nil
	}
	// A setting DuckDB refuses (a mistyped memory limit) says nothing about
	// the data: report it and leave the file alone.
	if errors.Is(err, errSetting) {
		return nil, fmt.Errorf("analytics settings: %w", err)
	}
	if _, statErr := os.Stat(o.Path); statErr != nil {
		return nil, fmt.Errorf("open duckdb: %w", err)
	}
	broken := fmt.Sprintf("%s.broken-%s", o.Path, time.Now().UTC().Format("20060102T150405Z"))
	log.Error("analytics database is unusable, moving it aside and starting fresh",
		"path", o.Path, "moved_to", broken, "err", err)
	if err := os.Rename(o.Path, broken); err != nil {
		return nil, fmt.Errorf("move broken duckdb aside: %w", err)
	}
	if err := os.Rename(o.Path+".wal", broken+".wal"); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("move broken duckdb wal aside: %w", err)
	}
	if db, err = open(ctx, o); err != nil {
		return nil, fmt.Errorf("open fresh duckdb: %w", err)
	}
	return db, nil
}

func open(ctx context.Context, o Options) (*DB, error) {
	c, err := duckdb.NewConnector(o.Path, nil)
	if err != nil {
		return nil, err
	}
	read := sql.OpenDB(c)
	read.SetMaxOpenConns(o.ReadPool)
	read.SetMaxIdleConns(o.ReadPool)
	// These are database-wide settings, so one statement each is enough.
	// SET does not take bound parameters; the values come from process
	// config, and memory_limit is quoted as a string literal.
	for _, q := range []string{
		fmt.Sprintf("SET threads = %d", o.Threads),
		fmt.Sprintf("SET memory_limit = '%s'", quoteLiteral(o.MemoryLimit)),
		"SET preserve_insertion_order = false",
	} {
		if _, err := read.ExecContext(ctx, q); err != nil {
			read.Close() // also closes the connector
			return nil, fmt.Errorf("%w: %s: %w", errSetting, q, err)
		}
	}
	return &DB{connector: c, read: read}, nil
}

var errSetting = errors.New("invalid analytics setting")

func quoteLiteral(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			out = append(out, '\'')
		}
		out = append(out, s[i])
	}
	return string(out)
}

// Read returns the read pool. Callers must only run SELECTs on it.
func (d *DB) Read() *sql.DB { return d.read }

func (d *DB) writerConn(ctx context.Context) (driver.Conn, error) { return d.connector.Connect(ctx) }

// Close closes the pool and the database. The Writer must have stopped.
func (d *DB) Close() error { return d.read.Close() }

// Available reports whether this build of ngmym includes the analytics
// database. The "lite" build does not: DuckDB's prebuilt library runs AVX
// instructions as soon as the program is loaded, so a binary that contains
// it cannot even start on a CPU without AVX.
const Available = true
