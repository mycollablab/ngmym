package upgrade

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Upgrading nginx along with ngmym, on servers where ngmym came from the apt
// package (runApt). Only an nginx that dpkg installed is touched, within what
// the configured repositories offer; nginx and its installed modules are
// upgraded together, so they never mismatch. A package an administrator put
// on hold (apt-mark hold) stays as it is.
//
// A failure here does not undo the ngmym upgrade: nginx keeps running the
// version it had, and the status says what went wrong.

// lookNginx resolves the nginx binary ngmym is configured with.
var lookNginx = func(bin string) (string, error) {
	if bin == "" {
		bin = "nginx"
	}
	p, err := exec.LookPath(bin)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

var hasCmd = func(name string) bool { _, err := exec.LookPath(name); return err == nil }

// nginxVersion is the version of the package that owns the binary, such as
// "1.24.0-2ubuntu7.23": "nginx -v" would hide the distribution's security
// updates, which keep the upstream number.
func nginxVersion(ctx context.Context, pkg string) string {
	out, err := runCmd(ctx, nil, "dpkg-query", "-W", "-f", "${Version}", pkg)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// upgradeNginx upgrades nginx if a package manager owns it. It returns a
// line for people ("nginx 1.24.0 is the newest available", "nginx 1.24.0 →
// 1.26.2"), or an error.
func upgradeNginx(ctx context.Context, bin string, step func(string, ...any)) (string, error) {
	bin, err := lookNginx(bin)
	if err != nil {
		return "", fmt.Errorf("nginx was not found: %w", err)
	}
	owner, pkgs, err := aptNginxPackages(ctx, bin)
	if err != nil {
		return "", err
	}
	if len(pkgs) == 0 {
		return "nginx was left as it is: it was not installed from a package", nil
	}
	before := nginxVersion(ctx, owner)

	step("Upgrading nginx (%s)", strings.Join(pkgs, ", "))
	uctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	// nginx comes from the distribution's or nginx.org's repository:
	// refresh all sources.
	out, err := runCmd(uctx, []string{"LC_ALL=C"}, "apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=120")
	if err != nil {
		return "", fmt.Errorf("apt-get update failed: %v. %s", err, tail(out, 800))
	}
	args := []string{"install", "-y", "-q", "--only-upgrade", "-o", "DPkg::Lock::Timeout=120",
		// Keep the administrator's nginx.conf (it holds ngmym's include line).
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	out, err = runCmd(uctx, []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}, "apt-get", append(args, pkgs...)...)
	if err != nil {
		return "", fmt.Errorf("upgrading nginx failed: %v. %s", err, tail(out, 1200))
	}

	// The package restarts or upgrades nginx in place. Make sure it still
	// accepts the configuration and runs.
	if out, err := runCmd(ctx, nil, bin, "-t"); err != nil {
		return "", fmt.Errorf("the new nginx refuses the configuration: %s", tail(out, 800))
	}
	if hasCmd("systemctl") {
		if out, _ := runCmd(ctx, nil, "systemctl", "is-active", "nginx"); strings.TrimSpace(out) != "active" {
			if out, err := runCmd(ctx, nil, "systemctl", "start", "nginx"); err != nil {
				return "", fmt.Errorf("nginx did not come back after its upgrade: %s", tail(out, 800))
			}
		}
	}
	after := nginxVersion(ctx, owner)
	if after == before {
		return fmt.Sprintf("nginx %s is the newest your package sources offer", after), nil
	}
	return fmt.Sprintf("nginx %s → %s", before, after), nil
}

// aptNginxPackages lists the installed nginx packages, if dpkg owns bin:
// the one with the binary (owner), nginx-common and friends, and the modules.
func aptNginxPackages(ctx context.Context, bin string) (owner string, pkgs []string, err error) {
	out, err := runCmd(ctx, nil, "dpkg-query", "-S", bin)
	if err != nil {
		return "", nil, nil // not from a package
	}
	owner, _, _ = strings.Cut(strings.TrimSpace(out), ":")
	if !validPkg(owner) {
		return "", nil, fmt.Errorf("unexpected owner of %s: %q", bin, owner)
	}
	out, err = runCmd(ctx, nil, "dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\n", "nginx*", "libnginx-mod-*")
	if err != nil && out == "" {
		return "", nil, fmt.Errorf("could not list the nginx packages: %v", err)
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[1] == "ii" && validPkg(f[0]) {
			pkgs = append(pkgs, f[0])
		}
	}
	return owner, pkgs, nil
}

// validPkg keeps package names that look like nginx's own: nothing that
// could pass for an option reaches the package manager.
func validPkg(p string) bool {
	if !strings.HasPrefix(p, "nginx") && !strings.HasPrefix(p, "libnginx-mod-") {
		return false
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '+') {
			return false
		}
	}
	return true
}
