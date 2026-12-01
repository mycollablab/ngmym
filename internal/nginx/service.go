package nginx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Service starts and stops nginx itself. There are two shapes:
//
//   - supervised: ngmym runs nginx as its child ("nginx -g 'daemon off;'"), the
//     container setup. Start and stop act on that child.
//   - external: nginx belongs to the init system or to another container, and
//     ngmym runs the configured commands ("systemctl start nginx", ...).
type Service struct {
	Supervise  bool
	StartCmd   []string // supervised: the foreground command; external: the start command
	StopCmd    []string // external only
	RestartCmd []string // external only; empty means stop then start
	Probe      Probe

	mu       sync.Mutex
	cmd      *exec.Cmd
	exited   chan struct{}
	stopping bool
	died     chan error
}

func (s *Service) init() {
	if s.died == nil {
		s.died = make(chan error, 1)
	}
}

// Died reports a supervised nginx that exited without being asked to. In a
// container that should take ngmym down with it so the runtime restarts both.
func (s *Service) Died() <-chan error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	return s.died
}

// Running reports whether nginx answers on the probe address.
func (s *Service) Running(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := s.Probe.Generation(ctx)
	return err == nil
}

// Start starts nginx and waits until it answers. Starting a running nginx is
// not an error.
func (s *Service) Start(ctx context.Context) error {
	if s.Supervise {
		if err := s.startChild(); err != nil {
			return err
		}
	} else if !s.Running(ctx) {
		if err := (Runner{}).run(ctx, s.StartCmd); err != nil {
			return err
		}
	}
	return s.waitRunning(ctx, true)
}

// Stop stops nginx gracefully and waits until it no longer answers.
func (s *Service) Stop(ctx context.Context) error {
	if s.Supervise {
		return s.stopChild(10 * time.Second)
	}
	if err := (Runner{}).run(ctx, s.StopCmd); err != nil {
		if !s.Running(ctx) {
			return nil // already stopped: stop commands fail without a pid file
		}
		return err
	}
	return s.waitRunning(ctx, false)
}

// Restart is a full stop and start, unlike the Applier's graceful reload.
func (s *Service) Restart(ctx context.Context) error {
	if !s.Supervise && len(s.RestartCmd) > 0 {
		if err := (Runner{}).run(ctx, s.RestartCmd); err != nil {
			return err
		}
		return s.waitRunning(ctx, true)
	}
	if err := s.Stop(ctx); err != nil {
		return err
	}
	return s.Start(ctx)
}

func (s *Service) waitRunning(ctx context.Context, want bool) error {
	deadline := time.Now().Add(10 * time.Second)
	for s.Running(ctx) != want {
		if time.Now().After(deadline) {
			if want {
				return errors.New("nginx was started but does not answer on the probe address")
			}
			return errors.New("nginx still answers after the stop command")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}

func (s *Service) startChild() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if s.cmd != nil {
		return nil // already running
	}
	if len(s.StartCmd) == 0 {
		return errors.New("nginx start command is not configured")
	}
	cmd := exec.Command(s.StartCmd[0], s.StartCmd[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start nginx: %w", err)
	}
	exited := make(chan struct{})
	s.cmd, s.exited, s.stopping = cmd, exited, false
	go func() {
		err := cmd.Wait()
		s.mu.Lock()
		expected := s.stopping
		s.cmd = nil
		s.mu.Unlock()
		close(exited)
		if !expected {
			select {
			case s.died <- fmt.Errorf("nginx exited unexpectedly: %v", err):
			default:
			}
		}
	}()
	return nil
}

func (s *Service) stopChild(grace time.Duration) error {
	s.mu.Lock()
	cmd, exited := s.cmd, s.exited
	s.stopping = true
	s.mu.Unlock()
	if cmd == nil {
		return nil
	}
	cmd.Process.Signal(syscall.SIGQUIT) // graceful: finish open requests
	select {
	case <-exited:
	case <-time.After(grace):
		cmd.Process.Kill()
		<-exited
	}
	return nil
}

// Shutdown stops a supervised nginx when ngmym itself exits. An external nginx
// is left running: it keeps serving without ngmym.
func (s *Service) Shutdown() {
	if s.Supervise {
		s.stopChild(10 * time.Second)
	}
}

// ---- log files ----

// LogFile describes one downloadable nginx log.
type LogFile struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"` // unix seconds
}

// Logs gives access to the nginx log directory. Only plain files directly in
// it whose names look like logs are visible, and a name is always matched
// against that listing, so no request can reach outside the directory.
type Logs struct{ Dir string }

var logName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.log(\.[0-9]+)?(\.gz)?$`)

func (l Logs) List() ([]LogFile, error) {
	entries, err := os.ReadDir(l.Dir)
	if err != nil {
		return nil, err
	}
	out := []LogFile{}
	for _, e := range entries {
		if !e.Type().IsRegular() || !logName.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, LogFile{Name: e.Name(), Size: fi.Size(), Modified: fi.ModTime().Unix()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ErrNoSuchLog is returned for a name that is not in the listing.
var ErrNoSuchLog = errors.New("no such log file")

// Open returns a reader for the named log. With tail > 0 only the last tail
// bytes are returned, starting at a line boundary.
func (l Logs) Open(name string, tail int64) (io.ReadCloser, int64, error) {
	files, err := l.List()
	if err != nil {
		return nil, 0, err
	}
	found := false
	for _, f := range files {
		found = found || f.Name == name
	}
	if !found {
		return nil, 0, ErrNoSuchLog
	}
	f, err := os.Open(filepath.Join(l.Dir, name))
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, 0, ErrNoSuchLog
	}
	size := fi.Size()
	if tail > 0 && tail < size {
		if _, err := f.Seek(size-tail, io.SeekStart); err != nil {
			f.Close()
			return nil, 0, err
		}
		// Skip the partial first line.
		buf := make([]byte, 1)
		skipped := int64(0)
		for skipped < tail {
			n, err := f.Read(buf)
			if n == 0 || err != nil {
				break
			}
			skipped++
			if buf[0] == '\n' {
				break
			}
		}
		return f, -1, nil // length unknown after the skip
	}
	return f, size, nil
}
