// Package install implements "ngmym install", "ngmym uninstall" and "ngmym doctor".
package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx/conftok"
)

// Facts is what preflight learns about the host. Nothing is changed while
// gathering it.
type Facts struct {
	NginxBin       string
	NginxVersion   string
	HTTP2Directive bool // nginx >= 1.25.1
	ConfPath       string
	Modules        map[string]bool
	WorkerUser     string
	WorkerGroup    string
	HTTPInMainConf bool   // nginx.conf itself holds the http {} block
	ConfDDir       string // directory included as conf.d/*.conf inside http, "" if none
	Hooked         bool   // the ngmym include is already present
	DefaultServer  string // file that declares a :80 default_server outside ngmym, "" if none
	// Ports nginx already listens on outside ngmym, and which of them have a
	// default_server (port -> file declaring it).
	ListenPorts    map[int]bool
	DefaultServers map[int]string
	StreamModule   bool // the stream module is compiled in or loaded
	StreamDynamic  bool // nginx was built for a loadable stream module (a package provides it)
	StreamInMain   bool // nginx.conf has a top-level stream {} block
	StreamHooked   bool // the ngmym stream include is already present
	Systemd        bool
	Container      string // "lxc", "docker", ... or "" on bare metal / a VM
	IPv6           bool
}

const minNginx = "1.22.0"

func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	// When the installation is interrupted, a running command is asked to
	// stop and given a moment, instead of being killed at once.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

// FindNginx resolves the nginx binary to an absolute path.
func FindNginx(hint string) (string, error) {
	candidates := []string{hint, "nginx", "/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx"}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return filepath.Abs(p)
		}
	}
	return "", errors.New("nginx was not found; install it first or pass --nginx-bin (or --install-nginx)")
}

var (
	versionRE = regexp.MustCompile(`nginx version: [^/]+/(\d+\.\d+\.\d+)`)
	argRE     = regexp.MustCompile(`--([a-z0-9_-]+)(?:=(\S+))?`)
)

// versionAtLeast compares dotted versions numerically.
func versionAtLeast(have, want string) bool {
	h, w := strings.Split(have, "."), strings.Split(want, ".")
	for i := 0; i < len(w); i++ {
		var a, b int
		if i < len(h) {
			a, _ = strconv.Atoi(h[i])
		}
		b, _ = strconv.Atoi(w[i])
		if a != b {
			return a > b
		}
	}
	return true
}

// Preflight inspects nginx and the host.
func Preflight(ctx context.Context, nginxBin, confPath, confDir string) (Facts, error) {
	var f Facts
	var err error
	if f.NginxBin, err = FindNginx(nginxBin); err != nil {
		return f, err
	}
	out, err := run(ctx, f.NginxBin, "-V")
	if err != nil {
		return f, err
	}
	m := versionRE.FindStringSubmatch(out)
	if m == nil {
		return f, fmt.Errorf("cannot read the nginx version from: %s", strings.SplitN(out, "\n", 2)[0])
	}
	f.NginxVersion = m[1]
	if !versionAtLeast(f.NginxVersion, minNginx) {
		return f, fmt.Errorf("nginx %s is too old; ngmym needs %s or newer", f.NginxVersion, minNginx)
	}
	f.HTTP2Directive = versionAtLeast(f.NginxVersion, "1.25.1")
	f.Modules = map[string]bool{}
	f.ListenPorts, f.DefaultServers = map[int]bool{}, map[int]string{}
	args := map[string]string{}
	for _, a := range argRE.FindAllStringSubmatch(out, -1) {
		args[a[1]] = a[2]
		if name, ok := strings.CutPrefix(a[1], "with-"); ok {
			f.Modules[strings.TrimSuffix(name, "_module")] = true
		}
	}
	for _, need := range []string{"http_ssl", "http_v2", "http_stub_status"} {
		if !f.Modules[need] {
			return f, fmt.Errorf("nginx was built without the %s module, which ngmym needs", need)
		}
	}
	f.ConfPath = confPath
	if f.ConfPath == "" {
		f.ConfPath = args["conf-path"]
	}
	if f.ConfPath == "" {
		return f, errors.New("cannot determine nginx.conf; pass --nginx-conf")
	}

	dump, err := run(ctx, f.NginxBin, "-T", "-c", f.ConfPath)
	if err != nil {
		return f, fmt.Errorf("the current nginx configuration does not pass its own test; fix that first:\n%w", err)
	}
	f.WorkerUser, f.WorkerGroup = args["user"], args["group"]
	include := filepath.Join(confDir, "live", "http.conf")
	streamInclude := filepath.Join(confDir, "live", "stream.conf")
	// Built in with --with-stream; as a dynamic module it also needs load_module.
	_, hasStream := args["with-stream"]
	f.StreamModule = hasStream && args["with-stream"] != "dynamic"
	f.StreamDynamic = hasStream && args["with-stream"] == "dynamic"
	for _, file := range conftok.SplitDump(dump) {
		dirs, err := conftok.Parse(file.Body)
		if err != nil {
			return f, fmt.Errorf("cannot parse %s: %w", file.Path, err)
		}
		managed := strings.HasPrefix(file.Path, confDir+"/")
		if file.Path == f.ConfPath {
			if u := conftok.Find(dirs, "user"); len(u) > 0 && len(u[0].Args) > 0 {
				f.WorkerUser, f.WorkerGroup = u[0].Args[0], ""
				if len(u[0].Args) > 1 {
					f.WorkerGroup = u[0].Args[1]
				}
			}
			f.StreamInMain = len(conftok.Find(dirs, "stream")) > 0
			for _, h := range conftok.Find(dirs, "http") {
				f.HTTPInMainConf = true
				for _, inc := range conftok.Find(h.Block, "include") {
					if len(inc.Args) == 1 && filepath.Base(inc.Args[0]) == "*.conf" && filepath.Base(filepath.Dir(inc.Args[0])) == "conf.d" {
						f.ConfDDir = filepath.Dir(inc.Args[0])
						if !filepath.IsAbs(f.ConfDDir) {
							f.ConfDDir = filepath.Join(filepath.Dir(f.ConfPath), f.ConfDDir)
						}
					}
				}
			}
		}
		conftok.Walk(dirs, func(d conftok.Directive, parents []string) {
			switch {
			case d.Name == "include" && len(d.Args) == 1 && d.Args[0] == include:
				f.Hooked = true
			case d.Name == "include" && len(d.Args) == 1 && d.Args[0] == streamInclude:
				f.StreamHooked = true
			case d.Name == "load_module" && len(d.Args) == 1 && strings.Contains(d.Args[0], "ngx_stream_module") && hasStream:
				f.StreamModule = true
			case d.Name == "listen" && !managed && len(parents) > 0 && parents[len(parents)-1] == "server":
				if port, isDefault := listenPort(d.Args); port != 0 {
					f.ListenPorts[port] = true
					if isDefault {
						f.DefaultServers[port] = file.Path
					}
				}
				if isDefault80(d.Args) {
					f.DefaultServer = file.Path
				}
			}
		})
	}
	if f.WorkerUser == "" {
		f.WorkerUser = "nobody"
	}
	if f.WorkerGroup == "" {
		// nginx uses the group named like the user; fall back to its primary group.
		if _, err := user.LookupGroup(f.WorkerUser); err == nil {
			f.WorkerGroup = f.WorkerUser
		} else if u, err := user.Lookup(f.WorkerUser); err == nil {
			if g, err := user.LookupGroupId(u.Gid); err == nil {
				f.WorkerGroup = g.Name
			}
		}
	}
	if f.WorkerGroup == "" {
		return f, fmt.Errorf("cannot determine the group of the nginx worker user %q", f.WorkerUser)
	}

	if fi, err := os.Stat("/run/systemd/system"); err == nil && fi.IsDir() {
		f.Systemd = true
	}
	f.Container = DetectContainer()
	if b, err := os.ReadFile("/proc/net/if_inet6"); err == nil && len(bytes.TrimSpace(b)) > 0 {
		f.IPv6 = true
	}
	return f, nil
}

// listenPort reads the port of a listen directive and whether it declares
// the default server. 0 for a unix socket or anything unreadable.
func listenPort(args []string) (port int, isDefault bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "unix:") {
		return 0, false
	}
	addr := args[0]
	if i := strings.LastIndex(addr, ":"); i >= 0 && !strings.HasSuffix(addr, "]") {
		addr = addr[i+1:]
	}
	n, err := strconv.Atoi(addr)
	if err != nil {
		if net.ParseIP(strings.Trim(args[0], "[]")) == nil {
			return 0, false
		}
		n = 80 // an address without a port listens on 80
	}
	for _, a := range args[1:] {
		isDefault = isDefault || a == "default_server" || a == "default"
	}
	return n, isDefault
}

func isDefault80(args []string) bool {
	if len(args) == 0 {
		return false
	}
	def := false
	for _, a := range args[1:] {
		def = def || a == "default_server" || a == "default"
	}
	addr := args[0]
	return def && (addr == "80" || strings.HasSuffix(addr, ":80"))
}

// DetectContainer names the container runtime ngmym runs in, or "".
func DetectContainer() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman"
	}
	// PID 1's environment is the standard marker; only root can read it.
	if b, err := os.ReadFile("/proc/1/environ"); err == nil {
		for _, kv := range bytes.Split(b, []byte{0}) {
			if v, ok := bytes.CutPrefix(kv, []byte("container=")); ok && len(v) > 0 {
				return string(v)
			}
		}
	}
	if b, err := os.ReadFile("/run/systemd/container"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}
