//go:build lite

// Package analytics, in the "lite" build: the same names, without the
// analytics database behind them. ngmym built this way manages nginx and
// records no traffic. It exists because DuckDB's prebuilt library needs a
// CPU with AVX and crashes the whole program at load time without it.
package analytics

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"
)

// Available reports whether this build includes the analytics database.
const Available = false

// ErrNotBuilt is returned by everything that would need the database.
var ErrNotBuilt = errors.New("this build of ngmym does not include analytics")

type Options struct {
	Path        string
	MemoryLimit string
	Threads     int
	ReadPool    int
}

type DB struct{}

func Open(context.Context, Options, *slog.Logger) (*DB, error) { return nil, ErrNotBuilt }
func (d *DB) Read() *sql.DB                                    { return nil }
func (d *DB) Close() error                                     { return nil }

type Writer struct{}

func NewWriter(context.Context, *DB, <-chan Row, WriterOptions, *slog.Logger) (*Writer, error) {
	return nil, ErrNotBuilt
}
func (w *Writer) Partitions() []Partition                        { return nil }
func (w *Writer) Stats() WriterStats                             { return WriterStats{} }
func (w *Writer) Run()                                           {}
func (w *Writer) Stopped() <-chan struct{}                       { c := make(chan struct{}); close(c); return c }
func (w *Writer) DropPartition(context.Context, time.Time) error { return ErrNotBuilt }
func (w *Writer) TrimPartition(context.Context, time.Time, time.Time, time.Time) error {
	return ErrNotBuilt
}
func (w *Writer) Checkpoint(context.Context) error { return ErrNotBuilt }
func (w *Writer) Exec(context.Context, func(context.Context, func(string, ...any) error) error) error {
	return ErrNotBuilt
}

type Backfill struct {
	W    *Writer
	DB   *DB
	E    Enrichment
	Log  *slog.Logger
	Kick <-chan struct{}
}

func (b *Backfill) Run(context.Context) error { return nil }
