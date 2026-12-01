package analytics

import (
	"errors"
	"time"
)

// What the rest of ngmym needs to know about the Writer, whether or not this
// build includes the analytics database.

type WriterOptions struct {
	FlushRows     int
	FlushInterval time.Duration
	// Retention tells the Writer how far back a late row may still be stored.
	Retention func() time.Duration
	Now       func() time.Time // for tests; defaults to time.Now
}

// WriterStats are cumulative counters, safe to read from any goroutine.
type WriterStats struct {
	RowsAppended   uint64  `json:"rows_appended"`
	RowsLost       uint64  `json:"rows_lost"`         // lost to flush errors
	RowsOutOfRange uint64  `json:"rows_out_of_range"` // timestamp outside retention or in the future
	Flushes        uint64  `json:"flushes"`
	FlushErrors    uint64  `json:"flush_errors"`
	LastFlushMS    float64 `json:"last_flush_ms"`
	RowsPerSecond  float64 `json:"rows_per_second"`
}

var ErrWriterStopped = errors.New("analytics writer has stopped")
