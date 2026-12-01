package install

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/app"
	"github.com/mycollablab/ngmym/internal/config"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/store"
)

// Doctor checks the things that most often break an installation and prints
// one line per check. It returns the number of failed checks.
func Doctor(ctx context.Context, cfg config.Config, out io.Writer) (failed int) {
	report := func(status, name, detail string) {
		if status == "FAIL" {
			failed++
		}
		fmt.Fprintf(out, "[%-4s] %s", status, name)
		if detail != "" {
			fmt.Fprintf(out, ": %s", detail)
		}
		fmt.Fprintln(out)
	}
	ok := func(name, detail string) { report("ok", name, detail) }
	warn := func(name, detail string) { report("WARN", name, detail) }
	fail := func(name, detail string) { report("FAIL", name, detail) }

	env := "bare metal or VM"
	if c := DetectContainer(); c != "" {
		env = c + " container"
	}
	ok("environment", env)

	// Analytics need a CPU with AVX; everything else does not.
	analyticsOff := app.AnalyticsOff(cfg)
	switch {
	case !analytics.Available:
		ok("CPU", runtime.GOARCH+" (this build of ngmym has no analytics and runs on any CPU)")
	case app.HasAVX():
		ok("CPU", runtime.GOARCH)
	case cfg.Analytics.Disable:
		ok("CPU", runtime.GOARCH+", no AVX (analytics could not run here; they are switched off)")
	default:
		warn("CPU", "no AVX, so ngmym runs without analytics; set analytics.disable: true in the configuration to make that explicit")
	}
	if analyticsOff == "" {
		ok("analytics", "on")
	} else {
		ok("analytics", "off: "+analyticsOff)
	}

	if cfg.Nginx.Disable {
		warn("nginx", "management is disabled in the configuration")
	} else {
		doctorNginx(ctx, cfg, ok, warn, fail)
	}

	// The admin interface as browsers reach it: HTTPS through nginx.
	if st, err := store.Open(ctx, cfg.SQLitePath()); err == nil {
		site, published := st.AdminSite(ctx)
		st.Close()
		if published {
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(site.Port))
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: site.FQDN})
			if err != nil {
				fail("admin interface", fmt.Sprintf("no HTTPS answer on port %d for %s: %v", site.Port, site.FQDN, err))
			} else {
				cert := conn.ConnectionState().PeerCertificates[0]
				conn.Close()
				left := time.Until(cert.NotAfter)
				detail := fmt.Sprintf("https on port %d as %s, certificate valid %d more days", site.Port, site.FQDN, int(left.Hours()/24))
				if left < 14*24*time.Hour {
					warn("admin interface", detail)
				} else {
					ok("admin interface", detail)
				}
			}
		}
	}

	if analyticsOff == "" {
		// Run directory and socket.
		sock := cfg.AccessSocket()
		if fi, err := os.Stat(sock); err != nil {
			warn("access log socket", sock+" does not exist (is ngmym running?)")
		} else {
			detail := fmt.Sprintf("%s mode %04o", sock, fi.Mode().Perm())
			if cfg.SocketGroup == "" {
				warn("access log socket", detail+"; socket_group is not set, so nginx workers must run as the ngmym user")
			} else if fi.Mode().Perm()&0o020 == 0 {
				fail("access log socket", detail+"; the group cannot write to it")
			} else {
				ok("access log socket", detail+", group "+cfg.SocketGroup)
			}
		}

		for _, t := range sysctlTargets {
			have, found := readSysctl(t.key)
			switch {
			case !found:
				warn(t.key, "not available here (set by the container host); log bursts beyond the default buffer are dropped")
			case have < t.want:
				warn(t.key, fmt.Sprintf("%d, recommended %d or more", have, t.want))
			default:
				ok(t.key, fmt.Sprint(have))
			}
		}
	}

	var fs syscall.Statfs_t
	if err := syscall.Statfs(cfg.DataDir, &fs); err != nil {
		fail("data directory", err.Error())
	} else if free := fs.Bavail * uint64(fs.Bsize) >> 20; free < 1024 {
		warn("disk space", fmt.Sprintf("%d MiB free in %s", free, cfg.DataDir))
	} else {
		ok("disk space", fmt.Sprintf("%d MiB free in %s", free, cfg.DataDir))
	}

	// Clock: log timestamps come from nginx's clock, so a wrong clock puts
	// rows in the wrong partition.
	if out, err := run(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value"); err != nil {
		warn("clock sync", "cannot tell (timedatectl is not available)")
	} else if strings.TrimSpace(out) != "yes" {
		warn("clock sync", "the system clock is not NTP-synchronized (inside a container the host keeps time)")
	} else {
		ok("clock sync", "NTP synchronized")
	}
	return failed
}

func doctorNginx(ctx context.Context, cfg config.Config, ok, warn, fail func(name, detail string)) {
	n := cfg.Nginx
	f, err := Preflight(ctx, n.Bin, "", n.ConfDir)
	if err != nil {
		fail("nginx", strings.SplitN(err.Error(), "\n", 2)[0]+" (doctor needs root to read the full nginx configuration)")
		return
	}
	ok("nginx", fmt.Sprintf("%s at %s", f.NginxVersion, f.NginxBin))
	if f.Hooked {
		ok("nginx include", filepath.Join(n.ConfDir, "live", "http.conf")+" is included")
	} else {
		fail("nginx include", "nginx.conf does not include "+filepath.Join(n.ConfDir, "live", "http.conf")+"; run ngmym install")
	}
	if f.DefaultServer != "" && n.ACMEDefaultServer {
		fail("port 80 default_server", "both ngmym and "+f.DefaultServer+" declare it")
	} else if f.DefaultServer != "" {
		warn("port 80 default_server", "owned by "+f.DefaultServer+"; ACME HTTP-01 challenges only work for domains that are ngmym hosts")
	} else {
		ok("port 80 default_server", "owned by ngmym")
	}
	if cfg.SocketGroup != "" && cfg.SocketGroup != f.WorkerGroup {
		fail("socket group", fmt.Sprintf("socket_group is %q but nginx workers run with group %q", cfg.SocketGroup, f.WorkerGroup))
	}

	probe := nginx.Probe{Addr: n.ProbeAddr}
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	live, liveErr := nginx.LiveMeta(n.ConfDir)
	got, err := probe.Generation(pctx)
	switch {
	case liveErr != nil:
		fail("generation", "no live generation in "+n.ConfDir)
	case err != nil:
		fail("generation", "nginx does not answer on the probe address "+n.ProbeAddr+": "+err.Error())
	case got != live.ID:
		fail("generation", fmt.Sprintf("nginx serves generation %d but %d is live on disk; reload nginx", got, live.ID))
	default:
		ok("generation", fmt.Sprintf("nginx serves generation %d", got))
	}
}
