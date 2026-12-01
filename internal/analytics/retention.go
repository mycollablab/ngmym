package analytics

import (
	"context"
	"log/slog"
	"time"
)

// Retention decides what should be removed and asks the Writer to do it. It
// never touches the database itself.
type Retention struct {
	W        *Writer
	Window   func() time.Duration // read fresh each cycle
	Interval time.Duration        // default 10 minutes
	Now      func() time.Time
	Log      *slog.Logger

	trimmed map[time.Time]time.Time // per partition: rows before this are already deleted
}

func (r *Retention) Run(ctx context.Context) error {
	if r.Interval <= 0 {
		r.Interval = 10 * time.Minute
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	t := time.NewTicker(r.Interval)
	defer t.Stop()
	for {
		r.Cycle(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Cycle runs one retention pass.
func (r *Retention) Cycle(ctx context.Context) {
	if r.trimmed == nil {
		r.trimmed = map[time.Time]time.Time{}
	}
	cutoff := r.Now().UTC().Add(-r.Window())
	changed := false
	for _, p := range r.W.Partitions() {
		if ctx.Err() != nil {
			return
		}
		switch {
		case !p.End().After(cutoff): // whole day expired
			if err := r.W.DropPartition(ctx, p.Day); err != nil {
				r.Log.Warn("drop partition failed", "partition", p.Table, "err", err)
				continue
			}
			delete(r.trimmed, p.Day)
			changed = true
			r.Log.Info("dropped expired partition", "partition", p.Table)
		case p.Day.Before(cutoff): // straddles the cutoff: trim whole expired hours
			from, ok := r.trimmed[p.Day]
			if !ok {
				from = p.Day
			}
			for ; !from.Add(time.Hour).After(cutoff); from = from.Add(time.Hour) {
				if err := r.W.TrimPartition(ctx, p.Day, from, from.Add(time.Hour)); err != nil {
					r.Log.Warn("trim partition failed", "partition", p.Table, "err", err)
					break
				}
				changed = true
			}
			r.trimmed[p.Day] = from
		}
	}
	if changed {
		if err := r.W.Checkpoint(ctx); err != nil {
			r.Log.Warn("checkpoint after retention failed", "err", err)
		}
	}
}
