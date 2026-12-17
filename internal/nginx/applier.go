package nginx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mycollablab/ngmym/internal/store"
)

// Source is what the Applier needs from the control-plane database.
type Source interface {
	Snapshot(ctx context.Context) (store.Config, error)
	SaveRevision(ctx context.Context, id int64, hash, status, errText string, userID int64) error
	MaxRevision(ctx context.Context) (int64, error)
	Backup(ctx context.Context, dir string, keep int) (string, error)
}

const (
	StatusApplied      = "applied"
	StatusUnchanged    = "unchanged"
	StatusFailedTest   = "failed_test"
	StatusFailedReload = "failed_reload"
	StatusRolledBack   = "rolled_back"
	// StatusHeld: nginx is held at the generation someone rolled back to;
	// the change is saved but will only go live with an explicit apply.
	StatusHeld = "held"
)

// Result describes one apply. A failed apply is a Result with a failed
// status, not a Go error: nginx keeps serving the previous generation.
type Result struct {
	Generation int64  `json:"generation"` // the generation now live
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	// Skipped lists hosts left out of the live configuration because nginx
	// refused their part of it. Everything else is live.
	Skipped []Skipped `json:"skipped,omitempty"`
}

// Skipped is one host nginx would not load.
type Skipped struct {
	Kind  string `json:"kind"` // proxy, redirect or dead
	ID    int64  `json:"id"`
	Error string `json:"error"`
}

func (k Skipped) key() string { return k.Kind + "_" + strconv.FormatInt(k.ID, 10) }

func (r Result) OK() bool { return r.Status == StatusApplied || r.Status == StatusUnchanged }

type ApplierOptions struct {
	Params       Params
	Runner       Runner
	BackupDir    string // SQLite snapshots before each change; "" disables
	ErrorLog     string // nginx error log, quoted in failure messages
	Debounce     time.Duration
	ProbeTimeout time.Duration
	Keep         int // generations to keep
	// Prepare, when set, sees the configuration before each apply renders
	// it and writes what lives beside the generations (the bot lists). It
	// reports whether it changed anything nginx reads, so that nginx is
	// reloaded even when the configuration itself is unchanged.
	Prepare func(ctx context.Context, cfg store.Config) bool
}

type request struct {
	rollbackTo int64 // 0 = render from the database
	reloadOnly bool
	explicit   bool // "apply what is saved": ends a hold left by a rollback
	userID     int64
	done       chan outcome
}

type outcome struct {
	res Result
	err error
}

// Applier is the only writer of the nginx configuration tree. All applies are
// serialized through one goroutine.
type Applier struct {
	opt   ApplierOptions
	src   Source
	log   *slog.Logger
	probe Probe
	reqs  chan request
	done  chan struct{}

	mu     sync.Mutex
	counts map[string]uint64 // applies by outcome, for metrics
}

// Counts returns how many applies ended in each status since start.
func (a *Applier) Counts() map[string]uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]uint64, len(a.counts))
	for k, v := range a.counts {
		out[k] = v
	}
	return out
}

func NewApplier(src Source, opt ApplierOptions, log *slog.Logger) *Applier {
	if opt.Debounce <= 0 {
		opt.Debounce = 300 * time.Millisecond
	}
	if opt.ProbeTimeout <= 0 {
		opt.ProbeTimeout = 10 * time.Second
	}
	if opt.Keep <= 0 {
		opt.Keep = 10
	}
	return &Applier{opt: opt, src: src, log: log, probe: Probe{Addr: opt.Params.ProbeAddr},
		reqs: make(chan request, 64), done: make(chan struct{}), counts: map[string]uint64{}}
}

func (a *Applier) Probe() Probe { return a.probe }

// EnsureLive makes sure the live symlink resolves, rendering a first
// generation if needed. nginx cannot start (or pass -t) without it, so this
// runs before nginx is hooked up or started. It does not test or reload.
func (a *Applier) EnsureLive(ctx context.Context) error {
	a.recoverInterrupted()
	if _, err := LiveMeta(a.opt.Params.ConfDir); err == nil {
		return nil
	}
	files, hash, err := a.render(ctx, nil)
	if err != nil {
		return err
	}
	id, err := a.nextID(ctx)
	if err != nil {
		return err
	}
	if err := writeGeneration(a.opt.Params, id, files, hash, time.Now()); err != nil {
		return err
	}
	return swapLive(a.opt.Params.ConfDir, id)
}

// Refresh makes the live generation on disk match the database with the
// applier's current parameters, without testing or reloading. It is for the
// installer, which runs before ngmym does: what it writes (for example whether
// nginx logs to ngmym) must be in place for the checks that follow, and
// EnsureLive alone keeps a generation an earlier run left behind.
func (a *Applier) Refresh(ctx context.Context) error {
	if err := a.EnsureLive(ctx); err != nil {
		return err
	}
	files, hash, err := a.render(ctx, nil)
	if err != nil {
		return err
	}
	if live, err := LiveMeta(a.opt.Params.ConfDir); err == nil && live.Hash == hash {
		return nil
	}
	id, err := a.nextID(ctx)
	if err != nil {
		return err
	}
	if err := writeGeneration(a.opt.Params, id, files, hash, time.Now()); err != nil {
		return err
	}
	return swapLive(a.opt.Params.ConfDir, id)
}

// While a candidate generation is live on disk but not yet confirmed, this
// file names the generation to go back to. If ngmym is killed in that window,
// the next start finds it and restores the confirmed generation, so nginx
// is never left to restart on a configuration that was not tested.
func pendingFile(confDir string) string { return filepath.Join(confDir, "pending-apply") }

func (a *Applier) recoverInterrupted() {
	confDir := a.opt.Params.ConfDir
	b, err := os.ReadFile(pendingFile(confDir))
	if err != nil {
		return
	}
	defer os.Remove(pendingFile(confDir))
	prev, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || prev == 0 {
		return
	}
	if _, err := readMeta(genDir(confDir, prev)); err != nil {
		return
	}
	if live, err := LiveMeta(confDir); err == nil && live.ID == prev {
		return
	}
	if err := swapLive(confDir, prev); err != nil {
		a.log.Error("could not restore the generation from before an interrupted apply", "generation", prev, "err", err)
		return
	}
	a.log.Warn("an apply was interrupted; restored the last confirmed generation", "generation", prev)
}

// Run serves apply requests until ctx is cancelled.
func (a *Applier) Run(ctx context.Context) error {
	defer close(a.done)
	for {
		select {
		case <-ctx.Done():
			return nil
		case first := <-a.reqs:
			// Coalesce the requests that arrive within the debounce window
			// into one apply. Rollbacks are explicit and run on their own.
			batch := []request{first}
			if first.rollbackTo == 0 {
				timer := time.NewTimer(a.opt.Debounce)
			collect:
				for {
					select {
					case r := <-a.reqs:
						if r.rollbackTo != 0 {
							a.finish([]request{r}, a.rollback(ctx, r))
							continue
						}
						batch = append(batch, r)
					case <-timer.C:
						break collect
					case <-ctx.Done():
						timer.Stop()
						break collect
					}
				}
				a.finish(batch, a.applyBatch(ctx, batch))
			} else {
				a.finish(batch, a.rollback(ctx, first))
			}
		}
	}
}

func (a *Applier) finish(batch []request, o outcome) {
	status := o.res.Status
	if o.err != nil {
		status = "error"
	}
	a.mu.Lock()
	a.counts[status]++
	a.mu.Unlock()
	for _, r := range batch {
		r.done <- o
	}
}

func (a *Applier) submit(ctx context.Context, r request) (Result, error) {
	r.done = make(chan outcome, 1)
	select {
	case a.reqs <- r:
	case <-a.done:
		return Result{}, errors.New("applier has stopped")
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	select {
	case o := <-r.done:
		return o.res, o.err
	case <-a.done:
		return Result{}, errors.New("applier has stopped")
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

// Apply renders the database state and makes it live, waiting for the result.
func (a *Applier) Apply(ctx context.Context, userID int64) (Result, error) {
	return a.submit(ctx, request{userID: userID})
}

// ApplyNow is Apply asked for by a person as such ("apply the saved
// configuration"). It ends the hold a rollback leaves; see Held.
func (a *Applier) ApplyNow(ctx context.Context, userID int64) (Result, error) {
	return a.submit(ctx, request{userID: userID, explicit: true})
}

// A rollback says "the newest configuration is wrong, serve this older one".
// The database still holds the newer one, so anything that renders it again
// (a restart, a certificate renewal, an unrelated save) would silently undo
// the rollback. Instead the generation rolled back to is held: until someone
// applies explicitly, applies do not render.
func holdFile(confDir string) string { return filepath.Join(confDir, "held-generation") }

// Held returns the generation nginx is held at after a rollback, or 0.
func Held(confDir string) int64 {
	b, err := os.ReadFile(holdFile(confDir))
	if err != nil {
		return 0
	}
	id, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if live, err := LiveMeta(confDir); err != nil || live.ID != id {
		return 0 // stale: something else went live since
	}
	return id
}

// Reload reloads nginx without rendering (certificate renewals).
func (a *Applier) Reload(ctx context.Context) (Result, error) {
	return a.submit(ctx, request{reloadOnly: true})
}

// Rollback makes an existing generation live again. The database is not
// changed, so the next Apply renders the database state again.
func (a *Applier) Rollback(ctx context.Context, generation, userID int64) (Result, error) {
	return a.submit(ctx, request{rollbackTo: generation, userID: userID})
}

// One host that nginx refuses (a backend name that no longer resolves, a
// certificate file that went missing) must not stop every other change. Each
// host is rendered to a file of its own, and nginx names the file it stumbles
// over, so the applier leaves that host out and applies the rest. The hosts
// left out are remembered here, with the hash of the full configuration they
// were found in, so the same failing test is not repeated on every apply.
type skipState struct {
	FullHash string    `json:"full_hash"`
	TestedAt time.Time `json:"tested_at"`
	Skipped  []Skipped `json:"skipped"`
}

// retestSkipped is how long a known-bad configuration is taken as still bad.
// After that the full configuration is tested again, which is how a host
// comes back by itself once its backend name resolves again.
const retestSkipped = 10 * time.Minute

func skipFile(confDir string) string { return filepath.Join(confDir, "skipped.json") }

func loadSkip(confDir string) (st skipState) {
	if b, err := os.ReadFile(skipFile(confDir)); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

// SkippedHosts returns the hosts currently left out of the live configuration.
func SkippedHosts(confDir string) []Skipped { return loadSkip(confDir).Skipped }

var hostFileRE = regexp.MustCompile(`/hosts/(proxy|redirect|dead)_(\d+)\.conf`)

// offender finds the host file nginx blames in a failed test.
func offender(msg string) (Skipped, bool) {
	m := hostFileRE.FindStringSubmatch(msg)
	if m == nil {
		return Skipped{}, false
	}
	id, _ := strconv.ParseInt(m[2], 10, 64)
	line := msg
	for _, l := range strings.Split(msg, "\n") {
		if strings.Contains(l, m[0]) {
			line = strings.TrimSpace(l)
			break
		}
	}
	return Skipped{Kind: m[1], ID: id, Error: line}, true
}

func (a *Applier) render(ctx context.Context, skip []Skipped) (Files, string, error) {
	cfg, err := a.src.Snapshot(ctx)
	if err != nil {
		return nil, "", err
	}
	if len(skip) > 0 {
		out := map[string]bool{}
		for _, k := range skip {
			out[k.key()] = true
		}
		cfg.ProxyHosts = slices.DeleteFunc(slices.Clone(cfg.ProxyHosts), func(h store.ProxyHost) bool { return out["proxy_"+strconv.FormatInt(h.ID, 10)] })
		cfg.Redirections = slices.DeleteFunc(slices.Clone(cfg.Redirections), func(h store.RedirectionHost) bool { return out["redirect_"+strconv.FormatInt(h.ID, 10)] })
		cfg.DeadHosts = slices.DeleteFunc(slices.Clone(cfg.DeadHosts), func(h store.DeadHost) bool { return out["dead_"+strconv.FormatInt(h.ID, 10)] })
	}
	files, err := Render(a.opt.Params, cfg)
	if err != nil {
		return nil, "", err
	}
	return files, Hash(files), nil
}

// Pending reports whether the database holds changes nginx is not serving:
// the rendered configuration differs from the live generation. That is the
// state after a change nginx rejected.
func (a *Applier) Pending(ctx context.Context) (bool, error) {
	_, hash, err := a.render(ctx, loadSkip(a.opt.Params.ConfDir).Skipped)
	if err != nil {
		return false, err
	}
	live, err := LiveMeta(a.opt.Params.ConfDir)
	if err != nil {
		return true, nil
	}
	return live.Hash != hash, nil
}

func (a *Applier) nextID(ctx context.Context) (int64, error) {
	id, err := a.src.MaxRevision(ctx)
	if err != nil {
		return 0, err
	}
	if ids := generationIDs(a.opt.Params.ConfDir); len(ids) > 0 && ids[len(ids)-1] > id {
		id = ids[len(ids)-1]
	}
	return id + 1, nil
}

func (a *Applier) applyBatch(ctx context.Context, batch []request) outcome {
	reloadOnly, wantReload, explicit, userID := true, false, false, int64(0)
	for _, r := range batch {
		reloadOnly = reloadOnly && r.reloadOnly
		wantReload = wantReload || r.reloadOnly
		explicit = explicit || r.explicit
		if r.userID != 0 {
			userID = r.userID
		}
	}
	confDir := a.opt.Params.ConfDir
	live, liveErr := LiveMeta(confDir)

	if reloadOnly && liveErr == nil {
		if err := a.opt.Runner.Reload(ctx); err != nil {
			return outcome{res: Result{Generation: live.ID, Status: StatusFailedReload, Error: err.Error()}}
		}
		return outcome{res: Result{Generation: live.ID, Status: StatusApplied}}
	}

	if explicit {
		os.Remove(holdFile(confDir))
	} else if held := Held(confDir); held != 0 {
		if wantReload {
			if err := a.opt.Runner.Reload(ctx); err != nil {
				a.log.Warn("reload while held after a rollback failed", "err", err)
			}
		}
		return outcome{res: Result{Generation: held, Status: StatusHeld, Error: fmt.Sprintf(
			"nginx is held at generation %d after a rollback, so saved changes are not going live. Use \"Apply saved configuration\" on the nginx page to go live with what is saved.", held)}}
	}

	if a.opt.Prepare != nil {
		if cfg, err := a.src.Snapshot(ctx); err == nil && a.opt.Prepare(ctx, cfg) {
			wantReload = true
		}
	}

	// What nginx is asked to load: everything, unless this very
	// configuration is already known to contain hosts it refuses.
	_, fullHash, err := a.render(ctx, nil)
	if err != nil {
		return outcome{err: err}
	}
	state := loadSkip(confDir)
	var skip []Skipped
	if state.FullHash == fullHash && time.Since(state.TestedAt) < retestSkipped {
		skip = state.Skipped
	}
	var o outcome
	for {
		o = a.attempt(ctx, skip, live, liveErr, wantReload, userID)
		if o.err != nil || o.res.Status != StatusFailedTest || len(skip) >= 8 {
			break
		}
		bad, ok := offender(o.res.Error)
		if !ok || slices.ContainsFunc(skip, func(k Skipped) bool { return k.key() == bad.key() }) {
			break
		}
		a.log.Warn("nginx refuses one host; applying the configuration without it", "kind", bad.Kind, "id", bad.ID, "err", bad.Error)
		skip = append(skip, bad)
	}
	if o.err == nil && o.res.OK() {
		if len(skip) == 0 {
			os.Remove(skipFile(confDir))
		} else {
			tested := state.TestedAt
			if state.FullHash != fullHash || time.Since(tested) >= retestSkipped {
				tested = time.Now()
			}
			if b, err := json.Marshal(skipState{FullHash: fullHash, TestedAt: tested, Skipped: skip}); err == nil {
				os.WriteFile(skipFile(confDir), b, 0o600)
			}
			o.res.Skipped = skip
		}
	}
	return o
}

// attempt renders the database without the skipped hosts and makes the
// result live.
func (a *Applier) attempt(ctx context.Context, skip []Skipped, live Meta, liveErr error, wantReload bool, userID int64) outcome {
	files, hash, err := a.render(ctx, skip)
	if err != nil {
		return outcome{err: err}
	}
	if liveErr == nil && live.Hash == hash {
		// Nothing to change on disk. Still make sure nginx is actually
		// serving it: it may have been restarted on an older tree or never
		// reloaded after an install.
		if got, err := a.probe.Generation(ctx); err == nil && got == live.ID {
			// A reload asked for in the same batch (new certificate files)
			// must still happen.
			if wantReload {
				if err := a.opt.Runner.Reload(ctx); err != nil {
					return outcome{res: Result{Generation: live.ID, Status: StatusFailedReload, Error: err.Error()}}
				}
				return outcome{res: Result{Generation: live.ID, Status: StatusApplied}}
			}
			return outcome{res: Result{Generation: live.ID, Status: StatusUnchanged}}
		}
		return a.activate(ctx, live.ID, live.ID, hash, userID, false)
	}

	id, err := a.nextID(ctx)
	if err != nil {
		return outcome{err: err}
	}
	if a.opt.BackupDir != "" {
		if _, err := a.src.Backup(ctx, a.opt.BackupDir, 20); err != nil {
			a.log.Warn("config database backup failed", "err", err)
		}
	}
	if err := writeGeneration(a.opt.Params, id, files, hash, time.Now()); err != nil {
		return outcome{err: fmt.Errorf("write generation %d: %w", id, err)}
	}
	prev := int64(0)
	if liveErr == nil {
		prev = live.ID
	}
	return a.activate(ctx, id, prev, hash, userID, true)
}

func (a *Applier) rollback(ctx context.Context, r request) outcome {
	confDir := a.opt.Params.ConfDir
	meta, err := readMeta(genDir(confDir, r.rollbackTo))
	if err != nil {
		return outcome{err: fmt.Errorf("generation %d is not available: %w", r.rollbackTo, store.ErrNotFound)}
	}
	prev := int64(0)
	if live, err := LiveMeta(confDir); err == nil {
		prev = live.ID
	}
	o := a.activate(ctx, meta.ID, prev, meta.Hash, r.userID, true)
	if o.err == nil && o.res.OK() && prev != 0 && prev != meta.ID {
		a.src.SaveRevision(ctx, prev, "", StatusRolledBack, "", 0)
	}
	if o.err == nil && o.res.OK() {
		if err := os.WriteFile(holdFile(confDir), []byte(strconv.FormatInt(meta.ID, 10)), 0o600); err != nil {
			a.log.Error("could not record the hold after a rollback", "err", err)
		}
	}
	return o
}

// activate makes generation id live: swap, test, reload, verify. On any
// failure it restores prev and reports a failed Result.
func (a *Applier) activate(ctx context.Context, id, prev int64, hash string, userID int64, record bool) outcome {
	confDir := a.opt.Params.ConfDir
	fail := func(status string, cause error, reload bool) outcome {
		msg := cause.Error()
		if prev != 0 && prev != id {
			if err := swapLive(confDir, prev); err != nil {
				a.log.Error("could not restore the previous generation", "generation", prev, "err", err)
				msg += fmt.Sprintf("\nRestoring generation %d failed: %v", prev, err)
			} else if reload {
				if err := a.opt.Runner.Reload(ctx); err != nil {
					a.log.Error("reload after restoring the previous generation failed", "err", err)
				}
			}
		}
		if record {
			if err := a.src.SaveRevision(ctx, id, hash, status, msg, userID); err != nil {
				a.log.Error("record revision failed", "err", err)
			}
		}
		a.log.Warn("apply failed, previous generation kept", "generation", id, "status", status, "err", msg)
		return outcome{res: Result{Generation: prev, Status: status, Error: msg}}
	}

	// In include mode nginx can only test the real nginx.conf, which points
	// at live. So the candidate becomes live on disk for the duration of the
	// test; nginx itself only rereads configuration when we reload it.
	if prev != 0 && prev != id {
		if err := os.WriteFile(pendingFile(confDir), []byte(strconv.FormatInt(prev, 10)), 0o600); err != nil {
			return outcome{err: err}
		}
		// Every way out of this function has either confirmed the
		// candidate or put prev back.
		defer os.Remove(pendingFile(confDir))
	}
	if err := swapLive(confDir, id); err != nil {
		return outcome{err: err}
	}
	if err := a.opt.Runner.Test(ctx); err != nil {
		return fail(StatusFailedTest, err, false)
	}
	if err := a.opt.Runner.Reload(ctx); err != nil {
		return fail(StatusFailedReload, err, false)
	}
	// Reload is asynchronous and can still fail after -t passed (a port that
	// cannot be bound, a certificate that cannot be read).
	if err := a.probe.Wait(ctx, id, a.opt.ProbeTimeout); err != nil {
		if ctx.Err() != nil {
			// Shutting down mid-apply: do not leave an unconfirmed
			// generation live on disk.
			if prev != 0 && prev != id {
				swapLive(confDir, prev)
			}
			return outcome{err: ctx.Err()}
		}
		if t := tail(a.opt.ErrorLog, 2048); t != "" {
			err = fmt.Errorf("%w\nnginx error log:\n%s", err, t)
		}
		return fail(StatusFailedReload, err, true)
	}
	if record {
		if err := a.src.SaveRevision(ctx, id, hash, StatusApplied, "", userID); err != nil {
			a.log.Error("record revision failed", "err", err)
		}
	}
	prune(confDir, a.opt.Keep, id, prev)
	a.log.Info("nginx configuration applied", "generation", id)
	return outcome{res: Result{Generation: id, Status: StatusApplied}}
}

// PrepareDirs creates the configuration tree.
func PrepareDirs(confDir string) error {
	for _, d := range []string{"generations", "certs", "snippets"} {
		if err := os.MkdirAll(filepath.Join(confDir, d), 0o750); err != nil {
			return err
		}
	}
	return nil
}
