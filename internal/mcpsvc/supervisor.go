package mcpsvc

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Supervisor runs "ngmym mcp serve" as a child process of ngmym while the
// MCP service is published, restarts it when it exits, and stops it when the
// service is turned off. Its output goes to ngmym's log.
type Supervisor struct {
	// Want returns the arguments the child should run with, or nil when it
	// should not run. It is asked again after every Kick and every minute.
	Want   func(ctx context.Context) []string
	Binary string // the ngmym binary; default os.Executable()
	Log    *slog.Logger
	// Key is nginx's key (nginx.Params.Key): the child checks it on what
	// nginx sends and shows it on its requests to ngmym's admin socket.
	Key string

	kick    chan struct{}
	restart chan struct{}
	mu      sync.Mutex
	st      Status
}

// Status is what the interface shows about the child.
type Status struct {
	Running   bool      `json:"running"`
	PID       int       `json:"pid,omitempty"`
	Started   time.Time `json:"started,omitzero"`
	Restarts  int       `json:"restarts"`
	LastError string    `json:"last_error,omitempty"`
}

func NewSupervisor(want func(ctx context.Context) []string, log *slog.Logger) *Supervisor {
	return &Supervisor{Want: want, Log: log, kick: make(chan struct{}, 1), restart: make(chan struct{}, 1)}
}

// Kick makes the supervisor look at the settings now.
func (s *Supervisor) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Restart restarts the child (if it should run).
func (s *Supervisor) Restart() {
	s.mu.Lock()
	s.st.LastError = ""
	s.mu.Unlock()
	select {
	case s.restart <- struct{}{}:
	default:
	}
}

func (s *Supervisor) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

func (s *Supervisor) set(f func(*Status)) {
	s.mu.Lock()
	f(&s.st)
	s.mu.Unlock()
}

// Run supervises until ctx ends.
func (s *Supervisor) Run(ctx context.Context) error {
	if s.Binary == "" {
		bin, err := os.Executable()
		if err != nil {
			return err
		}
		s.Binary = bin
	}
	var cur []string // args of the running child
	var cmd *exec.Cmd
	var exited chan error
	backoff := time.Second
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	stop := func() {
		if cmd == nil {
			return
		}
		cmd.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
		cmd, cur = nil, nil
		s.set(func(st *Status) { st.Running, st.PID = false, 0 })
	}
	start := func(args []string) {
		c := exec.Command(s.Binary, args...)
		// If ngmym dies without stopping it (killed hard), the child goes too:
		// an orphan would keep the socket and answer for a stopped service.
		c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		// It faces the internet: give it nothing of ngmym's environment
		// (which may hold an admin password or other secrets).
		c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
		if s.Key != "" {
			c.Env = append(c.Env, KeyEnv+"="+s.Key) // not in the arguments, which anyone can list
		}
		if tz := os.Getenv("TZ"); tz != "" {
			c.Env = append(c.Env, "TZ="+tz)
		}
		out, _ := c.StdoutPipe()
		c.Stderr = c.Stdout
		if err := c.Start(); err != nil {
			s.Log.Error("the MCP service could not start", "err", err)
			s.set(func(st *Status) { st.LastError = err.Error() })
			return
		}
		go s.relay(out)
		cmd, cur = c, args
		exited = make(chan error, 1)
		go func() { exited <- c.Wait() }()
		s.set(func(st *Status) { st.Running, st.PID, st.Started = true, c.Process.Pid, time.Now() })
		s.Log.Info("MCP service started", "pid", c.Process.Pid)
	}
	var retry <-chan time.Time
	for {
		want := s.Want(ctx)
		switch {
		case want == nil:
			stop()
		case cmd == nil && retry == nil:
			start(want)
		case cmd != nil && !slices.Equal(want, cur):
			stop()
			start(want)
		}
		select {
		case <-ctx.Done():
			stop()
			return nil
		case <-s.kick:
		case <-s.restart:
			stop()
			retry = nil
		case <-tick.C:
		case <-retry:
			retry = nil
		case err := <-exitedOrNil(exited, cmd):
			msg := "exited"
			if err != nil {
				msg = err.Error()
			}
			s.Log.Warn("the MCP service stopped; restarting it", "reason", msg, "after", backoff)
			s.set(func(st *Status) { st.Running, st.PID, st.LastError = false, 0, msg; st.Restarts++ })
			cmd, cur = nil, nil
			retry = time.After(backoff)
			backoff = min(backoff*2, time.Minute)
			continue
		}
		if cmd != nil {
			backoff = time.Second
		}
	}
}

func exitedOrNil(ch chan error, cmd *exec.Cmd) chan error {
	if cmd == nil {
		return nil
	}
	return ch
}

// relay copies the child's log lines into ngmym's log, with source=mcp and
// the child's own level and message (it logs in slog's text format).
func (s *Supervisor) relay(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	// Whatever happens to the scanner, keep reading: a child that cannot
	// write its log would block.
	defer io.Copy(io.Discard, r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		level, msg, rest := parseLine(line)
		args := []any{"source", "mcp"}
		if rest != "" {
			args = append(args, "detail", rest)
		}
		s.Log.Log(context.Background(), level, msg, args...)
	}
}

var (
	levelRE = regexp.MustCompile(`\blevel=(DEBUG|INFO|WARN|ERROR)\b`)
	msgRE   = regexp.MustCompile(`\bmsg=("(?:[^"\\]|\\.)*"|\S+)`)
	timeRE  = regexp.MustCompile(`^time=\S+\s*`)
)

// parseLine splits a slog text line; anything else is an INFO message.
func parseLine(line string) (slog.Level, string, string) {
	level := slog.LevelInfo
	if m := levelRE.FindStringSubmatch(line); m != nil {
		level.UnmarshalText([]byte(m[1]))
	}
	m := msgRE.FindStringSubmatchIndex(line)
	if m == nil {
		return level, line, ""
	}
	msg := line[m[2]:m[3]]
	if uq, err := strconv.Unquote(msg); err == nil {
		msg = uq
	}
	rest := strings.TrimSpace(line[m[1]:])
	if levelRE.MatchString(rest) || timeRE.MatchString(rest) {
		rest = ""
	}
	return level, msg, rest
}
