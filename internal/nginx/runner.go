package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Runner executes the test and reload commands. They are argv lists, never
// shell strings, so they work the same for a local nginx, "sudo -n nginx",
// "systemctl reload nginx" or "docker exec <container> nginx".
type Runner struct {
	TestCmd   []string
	ReloadCmd []string
	Timeout   time.Duration
}

func (r Runner) Test(ctx context.Context) error   { return r.run(ctx, r.TestCmd) }
func (r Runner) Reload(ctx context.Context) error { return r.run(ctx, r.ReloadCmd) }

// CommandError carries the command's combined output, which for nginx -t is
// the message the user needs to see.
type CommandError struct {
	Cmd    string
	Output string
	Err    error
}

func (e *CommandError) Error() string {
	if e.Output != "" {
		return e.Output
	}
	return fmt.Sprintf("%s: %v", e.Cmd, e.Err)
}

func (r Runner) run(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		return errors.New("command is not configured")
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if err := cmd.Run(); err != nil {
		return &CommandError{Cmd: strings.Join(argv, " "), Output: strings.TrimSpace(out.String()), Err: err}
	}
	return nil
}

// Probe talks to the probe server every generation contains.
type Probe struct{ Addr string }

func (p Probe) get(ctx context.Context, path string) (string, error) {
	// A fresh connection each time: a kept-alive one would be served by an
	// old worker that still runs the previous configuration.
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext:       (&net.Dialer{Timeout: time.Second}).DialContext,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+p.Addr+path, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("probe %s: HTTP %d", path, resp.StatusCode)
	}
	return string(body), nil
}

// Generation returns the generation nginx is serving.
func (p Probe) Generation(ctx context.Context) (int64, error) {
	body, err := p.get(ctx, "/__ngmym/generation")
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(body), 10, 64)
}

// Wait polls until nginx serves generation want or the timeout passes.
func (p Probe) Wait(ctx context.Context, want int64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for {
		got, err := p.Generation(ctx)
		if err == nil && got == want {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("nginx is serving generation %d", got)
		}
		last = err
		if time.Now().After(deadline) {
			return fmt.Errorf("nginx did not load generation %d within %s: %w", want, timeout, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// LogTest makes nginx write one access log line to the ngmym socket.
func (p Probe) LogTest(ctx context.Context) error {
	_, err := p.get(ctx, "/__ngmym/logtest")
	return err
}

// Status is nginx's stub_status output.
type Status struct {
	Active   int64 `json:"active"`
	Accepts  int64 `json:"accepts"`
	Handled  int64 `json:"handled"`
	Requests int64 `json:"requests"`
	Reading  int64 `json:"reading"`
	Writing  int64 `json:"writing"`
	Waiting  int64 `json:"waiting"`
}

func (p Probe) Status(ctx context.Context) (Status, error) {
	var s Status
	body, err := p.get(ctx, "/__ngmym/status")
	if err != nil {
		return s, err
	}
	_, err = fmt.Sscanf(strings.Join(strings.Fields(body), " "),
		"Active connections: %d server accepts handled requests %d %d %d Reading: %d Writing: %d Waiting: %d",
		&s.Active, &s.Accepts, &s.Handled, &s.Requests, &s.Reading, &s.Writing, &s.Waiting)
	return s, err
}

// tail returns the last n bytes of a file, or "" if it cannot be read.
func tail(path string, n int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > n {
		f.Seek(-n, io.SeekEnd)
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	if i := bytes.IndexByte(b, '\n'); i >= 0 && int64(len(b)) == n {
		b = b[i+1:] // drop the partial first line
	}
	return strings.TrimSpace(string(b))
}
