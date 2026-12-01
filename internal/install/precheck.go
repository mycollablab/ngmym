package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/app"
)

// The pre-checks run before anything else. They say what this server can
// run (analytics need a CPU with AVX and a build that includes them) and
// what ngmym needs that is not there yet: nginx, and nginx's stream module
// for TCP/UDP forwarding. What is missing is installed first, by the
// installer when that is agreed to, or by the administrator with the
// command it prints; ngmym is not installed around a gap.

// pkgManager is one way of installing packages, with the names nginx and
// its stream module go by there.
type pkgManager struct {
	bin     string
	install []string // arguments before the package names
	nginx   string
	stream  string
}

var pkgManagers = []pkgManager{
	{"apt-get", []string{"install", "-y"}, "nginx", "libnginx-mod-stream"},
	{"dnf", []string{"install", "-y"}, "nginx", "nginx-mod-stream"},
	{"yum", []string{"install", "-y"}, "nginx", "nginx-mod-stream"},
	{"apk", []string{"add"}, "nginx", "nginx-mod-stream"},
}

// findPkgManager is a variable so tests can pretend.
var findPkgManager = func() *pkgManager {
	for i := range pkgManagers {
		if _, err := exec.LookPath(pkgManagers[i].bin); err == nil {
			return &pkgManagers[i]
		}
	}
	return nil
}

// runPkgInstall is a variable so tests do not install anything.
var runPkgInstall = func(in *installer, pm *pkgManager, pkgs []string) error {
	cmd := exec.CommandContext(in.ctx, pm.bin, append(append([]string{}, pm.install...), pkgs...)...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	// On Ctrl+C the package manager is asked to stop, not killed outright:
	// a killed package manager leaves its database locked and half-written.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 60 * time.Second
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s failed: %w\n%s", pm.bin, err, b)
	}
	return nil
}

// findNginx and preflight are variables for the same reason.
var (
	findNginx = FindNginx
	preflight = Preflight
)

func (in *installer) check(mark, what, detail string) {
	in.say("  [%-7s] %-22s %s", mark, what, detail)
}

// analyticsCheck reports whether analytics can be installed here. It never
// stops the installation: without analytics ngmym still manages nginx.
func (in *installer) analyticsCheck() {
	switch {
	case analytics.Available && app.HasAVX():
		in.check("ok", "analytics", "can be installed (this CPU supports AVX)")
	case analytics.Available:
		in.check("no", "analytics", "cannot be installed: this CPU does not support AVX. ngmym will manage nginx without analytics")
	case app.HasAVX():
		in.check("no", "analytics", "not in this build (ngmym-lite). This CPU supports AVX: install the full build of ngmym to get analytics")
	default:
		in.check("no", "analytics", "cannot be installed: this CPU does not support AVX. ngmym will manage nginx without analytics")
	}
}

// precheck inspects the server, reports, and gets what is missing installed
// before the installation goes on. On success in.f holds the facts.
func (in *installer) precheck() error {
	o := in.opt
	in.say("Checking this server:")
	in.analyticsCheck()

	var missing []string // package names, in the terms of the package manager found
	pm := findPkgManager()
	name := func(pick func(*pkgManager) string, fallback string) string {
		if pm != nil {
			return pick(pm)
		}
		return fallback
	}

	_, nginxErr := findNginx(o.NginxBin)
	haveNginx := nginxErr == nil
	if haveNginx {
		f, err := preflight(in.ctx, o.NginxBin, o.NginxConf, o.ConfDir)
		if err != nil {
			in.check("problem", "nginx", "installed, but it cannot be inspected")
			return err
		}
		in.f = f
		in.check("ok", "nginx", f.NginxVersion+" at "+f.NginxBin)
		switch {
		case f.StreamModule:
			in.check("ok", "nginx stream module", "loaded (TCP/UDP forwarding can be managed)")
		case o.WithoutStreams:
			in.check("skipped", "nginx stream module", "not loaded; going on without TCP/UDP forwarding, as asked")
		case f.StreamDynamic:
			in.check("missing", "nginx stream module", "not installed; it is needed for TCP/UDP forwarding")
			missing = append(missing, name(func(p *pkgManager) string { return p.stream }, "the nginx stream module"))
		default:
			// Nothing a package could add: this nginx was built without it.
			in.check("no", "nginx stream module", "this nginx was built without it; TCP/UDP forwarding will not be available")
		}
	} else {
		in.check("missing", "nginx", "not installed")
		missing = append(missing, name(func(p *pkgManager) string { return p.nginx }, "nginx"))
		if !o.WithoutStreams {
			in.check("missing", "nginx stream module", "not installed; it is needed for TCP/UDP forwarding")
			missing = append(missing, name(func(p *pkgManager) string { return p.stream }, "the nginx stream module"))
		}
	}
	in.say("")
	if len(missing) == 0 {
		return nil
	}

	command := ""
	if pm != nil {
		command = pm.bin + " " + strings.Join(append(append([]string{}, pm.install...), missing...), " ")
	}
	without := ""
	if haveNginx {
		without = "\nTo install ngmym without TCP/UDP forwarding instead, add --without-streams."
	}
	stop := func() error {
		if command == "" {
			return fmt.Errorf("install %s first (no supported package manager was found here: apt-get, dnf, yum, apk), then run the installer again.%s",
				strings.Join(missing, " and "), without)
		}
		return fmt.Errorf("install what is missing first, then run the installer again:\n    sudo %s\nOr let the installer do it: add --install-missing.%s", command, without)
	}
	switch {
	case command == "" || o.DryRun:
		if o.DryRun && haveNginx {
			in.say("Dry run: %s would have to be installed first.\n", strings.Join(missing, " and "))
			return nil
		}
		return stop()
	case o.InstallMissing || (o.InstallNginx && !haveNginx):
		// Agreed to on the command line.
	case o.Yes:
		return stop()
	default:
		in.say("Missing: %s. ngmym needs %s installed before it is set up.", strings.Join(missing, " and "), plural(len(missing)))
		if !in.confirmDefaultYes(fmt.Sprintf("Install now? This runs: %s [Y/n] ", command)) {
			if in.ctx.Err() != nil {
				return ErrCancelled
			}
			return stop()
		}
	}
	in.say("Installing %s with %s...", strings.Join(missing, " and "), pm.bin)
	if err := runPkgInstall(in, pm, missing); err != nil {
		return err
	}
	// Look again: the installation must have closed the gap.
	if _, err := findNginx(o.NginxBin); err != nil {
		return fmt.Errorf("nginx is still not found after installing it: %w", err)
	}
	f, err := preflight(in.ctx, o.NginxBin, o.NginxConf, o.ConfDir)
	if err != nil {
		return err
	}
	in.f = f
	in.check("ok", "nginx", f.NginxVersion+" at "+f.NginxBin)
	switch {
	case f.StreamModule:
		in.check("ok", "nginx stream module", "loaded")
	case o.WithoutStreams:
	default:
		return errors.New("the nginx stream module is still not loaded after installing its package; check that nginx loads it (load_module), or add --without-streams")
	}
	in.say("")
	return nil
}

func plural(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// confirmDefaultYes asks a yes/no question where Enter means yes.
func (in *installer) confirmDefaultYes(prompt string) bool {
	fmt.Fprint(in.opt.Out, prompt)
	line, err := in.readLine()
	a := strings.ToLower(strings.TrimSpace(line))
	if err != nil && a == "" {
		fmt.Fprintln(in.opt.Out)
		return false // no terminal to answer: do not install on a guess
	}
	return a == "" || a == "y" || a == "yes"
}
