package install

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mycollablab/ngmym/internal/app"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/config"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/nginx/conftok"
	"github.com/mycollablab/ngmym/internal/selfsigned"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/upgrade"
	"github.com/mycollablab/ngmym/internal/validate"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

const (
	binaryPath  = "/usr/local/bin/ngmym"
	sudoersPath = "/etc/sudoers.d/ngmym"
	sysctlPath  = "/etc/sysctl.d/90-ngmym.conf"
	unitPath    = "/etc/systemd/system/ngmym.service"
	serviceUser = "ngmym"

	markerBegin = "# BEGIN ngmym (managed by ngmym install, do not edit)"
	markerEnd   = "# END ngmym"

	streamBegin = "# BEGIN ngmym-stream (managed by ngmym install, do not edit)"
	streamEnd   = "# END ngmym-stream"
)

type Options struct {
	Mode              string // include (managed is not implemented yet)
	NginxBin          string
	NginxConf         string
	ConfDir           string
	DataDir           string
	Listen            string
	RunAs             string // ngmym | root
	AdminEmail        string
	AdminPassword     string // from NGMYM_ADMIN_PASSWORD for unattended installs; otherwise asked or generated
	FQDN              string // name of the admin interface (asked when empty)
	Port              int    // HTTPS port of the admin interface (default 443)
	AdminAccess       string // "private" (default) or "open": who may reach the admin interface; "" keeps what a previous run chose
	Analytics         string // "yes" or "no": record traffic analytics; "" asks (or keeps what a previous run chose)
	ACMEDefaultServer bool
	NoSystemd         bool
	NoSysctl          bool
	InstallNginx      bool
	InstallMissing    bool // install what the pre-checks find missing (nginx, its stream module) without asking
	WithoutStreams    bool // go on without the nginx stream module (no TCP/UDP forwarding)
	DryRun            bool
	Yes               bool
	Out               io.Writer
	In                io.Reader
}

// configPath is where the installer writes ngmym's configuration. A variable
// so tests can point it away from the machine's real file.
var configPath = config.DefaultPath

// ---- manifest ----

// Entry records one change so it can be undone, by a failed install or by
// "ngmym uninstall".
type Entry struct {
	Kind   string `json:"kind"` // dir | file | edit | user | group_member | unit
	Path   string `json:"path,omitempty"`
	Backup string `json:"backup,omitempty"`
	Extra  string `json:"extra,omitempty"`
}

type Manifest struct {
	path    string
	Entries []Entry `json:"entries"`
}

func manifestPath(dataDir string) string { return filepath.Join(dataDir, "install.json") }

// loadManifest reads what an earlier install did. The file lives in the
// data directory, which the service account owns, while install and
// uninstall run as root: it is not followed through a symlink, and entries
// that do not look like something ngmym made are dropped (see ownEntry), so
// a compromised service account cannot make root delete arbitrary files or
// users.
func loadManifest(dataDir string) (*Manifest, error) {
	m := &Manifest{path: manifestPath(dataDir)}
	f, err := os.OpenFile(m.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", m.path, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, err
	}
	kept := m.Entries[:0]
	for _, e := range m.Entries {
		if ownEntry(e) {
			kept = append(kept, e)
		}
	}
	m.Entries = kept
	return m, nil
}

// ownEntry reports whether a manifest entry is something the installer
// records: paths named after ngmym, its own user, and edits whose backup
// sits next to the edited file.
func ownEntry(e Entry) bool {
	clean := func(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }
	named := func(p string) bool {
		for _, part := range strings.Split(p, "/") {
			if strings.Contains(part, "ngmym") {
				return true
			}
		}
		return false
	}
	switch e.Kind {
	case "user":
		return e.Extra == serviceUser
	case "group_member":
		u, _, ok := strings.Cut(e.Extra, ":")
		return ok && u == serviceUser
	case "file", "dir", "unit":
		return clean(e.Path) && named(e.Path) && e.Path != "/"
	case "edit":
		return clean(e.Path) && (e.Backup == "" || filepath.Dir(e.Backup) == filepath.Dir(e.Path) &&
			strings.HasPrefix(filepath.Base(e.Backup), filepath.Base(e.Path)+".ngmym-bak-"))
	}
	return false
}

func (m *Manifest) add(e Entry) error {
	for _, x := range m.Entries {
		if x.Kind == e.Kind && x.Path == e.Path && x.Extra == e.Extra {
			return nil
		}
	}
	m.Entries = append(m.Entries, e)
	return m.save()
}

// save replaces the manifest through a fresh temporary file, never writing
// through a symlink.
func (m *Manifest) save() error {
	b, _ := json.MarshalIndent(m, "", "  ")
	f, err := os.CreateTemp(filepath.Dir(m.path), ".install-*.json")
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return err
	}
	if err := os.Rename(f.Name(), m.path); err != nil {
		os.Remove(f.Name())
		return err
	}
	return nil
}

// ---- install ----

type installer struct {
	ctx    context.Context
	opt    Options
	f      Facts
	m      *Manifest
	start  int // entries before this index predate this run
	uid    int
	reader *bufio.Reader
	// Decided by the wizard.
	createAdmin        bool   // make the administrator account from the answers
	generated          bool   // the password was generated and must be shown once
	adminCreated       bool   // the administrator account was written to the database in this run
	analytics          bool   // record traffic analytics on this server
	analyticsWhy       string // when off: why
	analyticsChosen    bool   // decided in this run (flag or question), not inherited
	analyticsInherited bool   // taken from the existing configuration file
	adminDefault       bool   // the admin interface may be the default server of its port
	adminSiteExists    bool   // a re-run: nginx already serves the admin port for us
	setupToken         string
	gid                int
	// The binary the service runs: /usr/local/bin/ngmym, where the
	// installer copies itself, or the apt package's /usr/bin/ngmym.
	bin      string
	packaged bool
}

func (in *installer) say(format string, a ...any) { fmt.Fprintf(in.opt.Out, format+"\n", a...) }

// Run performs the installation. It is idempotent: a second run finds
// everything in place and changes nothing.
func Run(ctx context.Context, opt Options) error {
	in := &installer{ctx: ctx, opt: opt, bin: binaryPath}
	if upgrade.Packaged() {
		in.bin, in.packaged = upgrade.PackagedPath, true
	}
	if opt.Mode != "include" {
		return errors.New("only --mode include is implemented so far")
	}
	if a := opt.AdminAccess; a != "" && a != "private" && a != "open" {
		return errors.New("--admin-access must be private or open")
	}
	if opt.RunAs != serviceUser && opt.RunAs != "root" {
		return errors.New("--run-as must be ngmym or root")
	}
	if opt.AdminEmail != "" {
		if _, err := validate.Email(opt.AdminEmail); err != nil {
			return err
		}
	}
	if os.Geteuid() != 0 {
		return errors.New("ngmym install must run as root")
	}

	// 1. Pre-checks: what this server can run and what it is missing. Read
	// only, unless something is missing and installing it is agreed to.
	in.reader = newReader(opt)
	if err := in.precheck(); err != nil {
		return err
	}
	var err error
	if in.f.ConfDDir == "" && !in.f.HTTPInMainConf && !in.f.Hooked {
		return fmt.Errorf("cannot find the http {} block in %s (is it in an included file?).\nAdd this line inside it by hand, then run install again:\n    include %s;",
			in.f.ConfPath, filepath.Join(opt.ConfDir, "live", "http.conf"))
	}
	in.printDetected()
	in.adminSiteExists = in.f.Hooked
	if err := in.wizard(); err != nil {
		return err
	}
	opt = in.opt // the wizard filled in what was not given
	useSystemd := in.f.Systemd && !opt.NoSystemd
	if !serviceRunning(ctx, useSystemd) {
		if ln, err := net.Listen("tcp", opt.Listen); err != nil {
			return fmt.Errorf("the admin address %s is not free: %w", opt.Listen, err)
		} else {
			ln.Close()
		}
	}

	// 2. Show the plan.
	in.printPlan(useSystemd)
	if opt.DryRun {
		in.say("\nDry run: nothing was changed.")
		return nil
	}
	if !opt.Yes && !in.confirm("\nProceed? [y/N] ") {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		return errors.New("aborted")
	}

	if err := os.MkdirAll(opt.DataDir, 0o700); err != nil {
		return err
	}
	fresh := !fileExists(manifestPath(opt.DataDir))
	if in.m, err = loadManifest(opt.DataDir); err != nil {
		return fmt.Errorf("read install manifest: %w", err)
	}
	in.start = len(in.m.Entries)
	if fresh {
		in.m.add(Entry{Kind: "dir", Path: opt.DataDir})
	}

	steps := []struct {
		name string
		fn   func() error
	}{
		{"install binary", in.stepBinary},
		{"create user and directories", in.stepUserAndDirs},
		{"set up the admin interface", in.stepAdminSite},
		{"render the initial nginx generation", in.stepInitialGeneration},
		{"hook into nginx", in.stepHook},
		{"tune kernel settings", in.stepSysctl},
		{"grant nginx test and reload rights", in.stepSudoers},
		{"prepare the database", in.stepDatabase},
		{"install the service", func() error { return in.stepService(useSystemd) }},
		{"verify", func() error { return in.stepVerify(useSystemd) }},
	}
	for _, s := range steps {
		if err := s.fn(); err != nil {
			interrupted := ctx.Err() != nil
			if interrupted {
				in.say("\nInterrupted during %q.\nRolling back the changes made by this run...", s.name)
			} else {
				in.say("\nFAILED: %s: %v\nRolling back the changes made by this run...", s.name, err)
			}
			// The rollback must run to the end even though the installation
			// was interrupted: it gets a context of its own.
			undo(context.WithoutCancel(ctx), in.m, in.start, in.f.NginxBin, opt.Out)
			// The database survives the rollback, and with it the account
			// just created. Its generated password is shown nowhere else.
			if in.adminCreated && in.generated {
				in.say("\nThe administrator account %s was created before the failure and is kept.\nIts generated password: %s", in.opt.AdminEmail, in.opt.AdminPassword)
			}
			if interrupted {
				return fmt.Errorf("%w during %q. The changes of this run were rolled back; %s and %s are kept (remove them with: ngmym uninstall --purge)",
					ErrCancelled, s.name, opt.DataDir, opt.ConfDir)
			}
			return fmt.Errorf("install failed at %q", s.name)
		}
	}
	// Moving from get.sh to the package: the old copy is removed only now.
	// Until the service unit pointed at the packaged binary and the whole
	// path was verified, a rollback could leave the unit pointing at it.
	if in.packaged {
		if err := in.dropUnpackagedBinary(); err != nil {
			in.say("  warning: could not remove %s: %v", binaryPath, err)
		}
	}
	in.report(useSystemd)
	return nil
}

func (in *installer) printDetected() {
	f := in.f
	in.say("Detected:")
	in.say("  nginx %s at %s, config %s", f.NginxVersion, f.NginxBin, f.ConfPath)
	in.say("  worker user %s, group %s", f.WorkerUser, f.WorkerGroup)
	env := "bare metal or VM"
	if f.Container != "" {
		env = f.Container + " container"
	}
	in.say("  environment: %s, systemd: %v, IPv6: %v", env, f.Systemd, f.IPv6)
}

func (in *installer) printPlan(useSystemd bool) {
	f, o := in.f, in.opt
	in.say("\nPlan:")
	if in.packaged {
		in.say("  - run the binary installed by the apt package (%s); apt upgrades it, from the shell or from the web interface", in.bin)
		if fileExists(binaryPath) {
			in.say("  - remove %s if an earlier installation without the package put it there", binaryPath)
		}
	} else {
		in.say("  - copy this binary to %s", binaryPath)
	}
	if o.RunAs == serviceUser {
		in.say("  - create system user %q and add it to group %q", serviceUser, f.WorkerGroup)
	}
	in.say("  - create %s, %s and %s", o.ConfDir, o.DataDir, configPath)
	in.say("  - publish the admin interface at %s (HTTPS only, self-signed certificate)", in.siteURL(o.FQDN))
	switch o.AdminAccess {
	case "open":
		in.say("  - let any address reach the admin interface, as asked (--admin-access open)")
	default:
		in.say("  - limit the admin interface to private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and this server itself")
	}
	if !in.adminDefault {
		in.say("    note: %s already declares the default server for port %d, so by IP address the\n    interface answers on this machine's own addresses only", f.DefaultServers[o.Port], o.Port)
	}
	if in.createAdmin {
		in.say("  - create the administrator account %s", o.AdminEmail)
	}
	switch {
	case f.Hooked:
		in.say("  - nginx already includes %s/live/http.conf (no change)", o.ConfDir)
	case f.ConfDDir != "":
		in.say("  - add %s (one include line; nginx.conf is not edited)", filepath.Join(f.ConfDDir, "00-ngmym.conf"))
	default:
		in.say("  - back up %s and add one include line inside its http {} block", f.ConfPath)
	}
	if in.acmeDefault() {
		in.say("  - ngmym will own the port 80 default_server (for ACME HTTP-01 challenges)")
	} else if f.DefaultServer != "" {
		in.say("  - port 80 default_server stays with %s; ACME challenges are answered on ngmym hosts only", f.DefaultServer)
	}
	switch {
	case f.StreamHooked:
	case f.StreamModule:
		in.say("  - back up %s and add a stream include, so TCP/UDP forwarding can be managed", f.ConfPath)
	default:
		in.say("  - TCP/UDP streams stay off: the nginx stream module is not loaded (on Debian/Ubuntu: apt install libnginx-mod-stream, then run install again)")
	}
	if in.analytics {
		in.say("  - record traffic analytics from nginx's access log")
	} else {
		in.say("  - traffic analytics stay off: %s", in.analyticsWhy)
	}
	if !o.NoSysctl && in.analytics {
		in.say("  - raise net.core.rmem_max and net.unix.max_dgram_qlen in %s where the host allows it", sysctlPath)
	}
	if o.RunAs == serviceUser {
		in.say("  - allow user %q to test, reload, start and stop nginx through sudo (%s), to read its logs,", serviceUser, sudoersPath)
		if in.packaged {
			in.say("    and to upgrade the ngmym package through apt when an administrator asks for one")
		} else {
			in.say("    and to start an upgrade of ngmym from its GitHub releases when an administrator asks for one")
		}
	}
	if useSystemd {
		in.say("  - install and start %s", unitPath)
	} else {
		in.say("  - no systemd: the service is not installed; the run command is printed at the end")
	}
	in.say("  - reload nginx and verify the whole path, including one test log line")
}

func (in *installer) acmeDefault() bool {
	return in.opt.ACMEDefaultServer || in.f.DefaultServer == ""
}

func (in *installer) confirm(prompt string) bool {
	fmt.Fprint(in.opt.Out, prompt)
	line, _ := in.readLine()
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

func serviceRunning(ctx context.Context, systemd bool) bool {
	if !systemd {
		return false
	}
	_, err := run(ctx, "systemctl", "is-active", "--quiet", "ngmym")
	return err == nil
}

// writeNew writes a file and records it, unless it already has that content.
func (in *installer) writeNew(path string, body []byte, mode os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, body) {
		return nil
	}
	existed := fileExists(path)
	if err := os.WriteFile(path, body, mode); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	in.say("  wrote %s", path)
	if existed {
		return nil // not ours to remove on uninstall
	}
	return in.m.add(Entry{Kind: "file", Path: path})
}

func (in *installer) mkdir(path string, mode os.FileMode) error {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return nil
	}
	// Record the topmost directory we create, so undo removes all of it.
	top := path
	for p := filepath.Dir(path); !fileExists(p); p = filepath.Dir(p) {
		top = p
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	return in.m.add(Entry{Kind: "dir", Path: top})
}

func (in *installer) stepBinary() error {
	if in.packaged {
		return nil // the earlier copy, if any, goes once everything worked
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self == binaryPath {
		return nil
	}
	body, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(binaryPath); err == nil && bytes.Equal(old, body) {
		return nil
	}
	existed := fileExists(binaryPath)
	// Write beside the target and rename: replacing a running binary in
	// place fails with "text file busy".
	tmp := binaryPath + ".new"
	if err := os.WriteFile(tmp, body, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, binaryPath); err != nil {
		return err
	}
	in.say("  installed %s", binaryPath)
	if existed {
		return nil
	}
	return in.m.add(Entry{Kind: "file", Path: binaryPath})
}

// dropUnpackagedBinary removes the copy an installation without the package
// left in /usr/local/bin: it is on PATH before /usr/bin and would shadow the
// packaged binary. Only a copy the installer itself put there goes. Run
// after a successful installation only.
func (in *installer) dropUnpackagedBinary() error {
	kept := in.m.Entries[:0]
	found, before := false, 0
	for i, e := range in.m.Entries {
		if e.Kind == "file" && e.Path == binaryPath {
			found = true
			if i < in.start {
				before++
			}
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		if fileExists(binaryPath) {
			in.say("  note: %s was not installed by ngmym and is left alone; it shadows %s on PATH", binaryPath, in.bin)
		}
		return nil
	}
	in.m.Entries = kept
	in.start -= before // the rollback of this run must not reach older entries
	for _, p := range []string{binaryPath, binaryPath + ".previous"} {
		if err := os.Remove(p); err == nil {
			in.say("  removed %s: the apt package's %s takes over", p, in.bin)
		}
	}
	return in.m.save()
}

func (in *installer) stepUserAndDirs() error {
	o, f := in.opt, in.f
	if o.RunAs == serviceUser {
		if _, err := user.Lookup(serviceUser); err != nil {
			nologin := "/usr/sbin/nologin"
			if !fileExists(nologin) {
				nologin = "/sbin/nologin"
			}
			if _, err := run(in.ctx, "useradd", "--system", "--user-group", "--home-dir", o.DataDir, "--no-create-home", "--shell", nologin, serviceUser); err != nil {
				return err
			}
			in.say("  created user %s", serviceUser)
			if err := in.m.add(Entry{Kind: "user", Extra: serviceUser}); err != nil {
				return err
			}
		}
		for _, grp := range in.groups() {
			if !inGroup(serviceUser, grp) {
				if _, err := run(in.ctx, "usermod", "-aG", grp, serviceUser); err != nil {
					return err
				}
				in.say("  added %s to group %s", serviceUser, grp)
				if err := in.m.add(Entry{Kind: "group_member", Extra: serviceUser + ":" + grp}); err != nil {
					return err
				}
			}
		}
		u, err := user.Lookup(serviceUser)
		if err != nil {
			return err
		}
		in.uid, _ = strconv.Atoi(u.Uid)
	}
	g, err := user.LookupGroup(f.WorkerGroup)
	if err != nil {
		return err
	}
	in.gid, _ = strconv.Atoi(g.Gid)

	if err := in.mkdir(o.ConfDir, 0o750); err != nil {
		return err
	}
	if err := nginx.PrepareDirs(o.ConfDir); err != nil {
		return err
	}
	if err := in.mkdir(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}
	// Executable DNS plugins go here. Root owns it: whoever can write to this
	// directory can run code as the service user.
	if err := in.mkdir(filepath.Join(config.Default().PluginsDir, "dns"), 0o755); err != nil {
		return err
	}
	detected := in.configFile()
	// What the installer detected last time is remembered beside the file.
	// It tells a setting the owner edited (keep it) from one that only
	// differs because the machine changed, such as a module installed since
	// (update it).
	lastPath := filepath.Join(filepath.Dir(configPath), ".installed.json")
	var last map[string]any
	if b, err := os.ReadFile(lastPath); err == nil {
		json.Unmarshal(b, &last)
	}
	remember := func() error {
		b, err := json.MarshalIndent(detected, "", "  ")
		if err != nil {
			return err
		}
		return in.writeNew(lastPath, b, 0o644)
	}
	// A configuration file that is already there belongs to its owner: a
	// re-run keeps every setting they changed.
	if old, err := os.ReadFile(configPath); err == nil {
		var existing map[string]any
		if err := yaml.Unmarshal(old, &existing); err != nil {
			return fmt.Errorf("%s is not valid YAML (%v); fix or remove it and run the installer again", configPath, err)
		}
		if existing == nil {
			existing = map[string]any{}
		}
		changed := mergeDetected(existing, detected, last)
		// An answer given in this run (a flag, or the wizard's question)
		// is a decision, not a detection: it replaces what the file says.
		if in.analyticsChosen {
			a, _ := existing["analytics"].(map[string]any)
			if a == nil {
				a = map[string]any{}
				existing["analytics"] = a
			}
			if cur, _ := a["disable"].(bool); cur != !in.analytics {
				a["disable"], changed = !in.analytics, true
			}
		}
		if err := remember(); err != nil {
			return err
		}
		if !changed {
			return nil // the file stays byte for byte
		}
		keep := configPath + ".before-" + time.Now().UTC().Format("20060102T150405Z")
		if err := os.WriteFile(keep, old, 0o644); err != nil {
			return err
		}
		in.say("  updated %s with what changed on this machine (the previous file is kept as %s)", configPath, keep)
		cfg, err := yaml.Marshal(existing)
		if err != nil {
			return err
		}
		return in.writeNew(configPath, append([]byte(configHeader), cfg...), 0o644)
	}
	cfg, err := yaml.Marshal(detected)
	if err != nil {
		return err
	}
	if err := remember(); err != nil {
		return err
	}
	return in.writeNew(configPath, append([]byte(configHeader), cfg...), 0o644)
}

const configHeader = "# Written by ngmym install. Edit freely; restart ngmym afterwards.\n"

// mergeDetected brings dst (the configuration file as it is) up to date with
// what the installer detects now, without touching what its owner changed:
// a setting missing from dst is added, and a setting that still has the
// value the installer wrote last time takes the newly detected value. A
// setting whose value differs from what the installer wrote was edited and
// stays. It reports whether dst changed.
func mergeDetected(dst, detected, last map[string]any) (changed bool) {
	same := func(a, b any) bool {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return string(x) == string(y)
	}
	for k, v := range detected {
		have, ok := dst[k]
		if !ok {
			dst[k], changed = v, true
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			if haveSub, ok := have.(map[string]any); ok {
				lastSub, _ := last[k].(map[string]any)
				if mergeDetected(haveSub, sub, lastSub) {
					changed = true
				}
			}
			continue
		}
		if was, ok := last[k]; ok && same(have, was) && !same(have, v) {
			dst[k], changed = v, true
		}
	}
	return changed
}

func inGroup(username, group string) bool {
	u, err := user.Lookup(username)
	if err != nil {
		return false
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return false
	}
	ids, _ := u.GroupIds()
	for _, id := range ids {
		if id == g.Gid {
			return true
		}
	}
	return false
}

// configFile is what goes into /etc/ngmym/ngmym.yaml: only detected values, so
// defaults can still change with upgrades.
func (in *installer) configFile() map[string]any {
	o, f := in.opt, in.f
	n := map[string]any{
		"bin":                  f.NginxBin,
		"conf_dir":             o.ConfDir,
		"http2_directive":      f.HTTP2Directive,
		"ipv6":                 f.IPv6,
		"acme_default_server":  in.acmeDefault(),
		"admin_default_server": in.adminDefault,
		"streams":              f.StreamModule,
	}
	for key, argv := range in.nginxCommands() {
		if o.RunAs == serviceUser {
			argv = append([]string{"sudo", "-n"}, argv...)
		}
		n[key] = argv
	}
	return map[string]any{
		"data_dir":     o.DataDir,
		"listen":       o.Listen,
		"socket_group": f.WorkerGroup,
		"nginx":        n,
		"analytics":    map[string]any{"disable": !in.analytics},
	}
}

func (in *installer) params() nginx.Params {
	d := config.Default()
	return nginx.Params{
		ConfDir: in.opt.ConfDir, RunDir: d.RunDir, LogDir: d.Nginx.LogDir, CacheDir: d.Nginx.CacheDir,
		ProbeAddr: d.Nginx.ProbeAddr, IPv6: in.f.IPv6, HTTP2Directive: in.f.HTTP2Directive,
		HTTPPort: d.Nginx.HTTPPort, HTTPSPort: d.Nginx.HTTPSPort, WorkerGID: in.gid,
		ACMEDefaultServer: in.acmeDefault(),
		AdminUpstream:     app.AdminUpstream(d.RunDir), AdminDefaultServer: in.adminDefault, AdminIPs: app.AdminIPs(),
		NoAnalytics: !in.analytics, Key: in.nginxKey(),
	}
}

// nginxKey is the key the service will use (it reads the same file), so
// the first configuration already carries it.
func (in *installer) nginxKey() string {
	k, err := nginx.LoadKey(in.opt.DataDir)
	if err != nil {
		in.say("  warning: %v", err)
	}
	return k
}

// stepInitialGeneration must come before the hook: the include would
// otherwise point at a path that does not exist and nginx -t would fail.
func (in *installer) stepInitialGeneration() error {
	st, err := store.Open(in.ctx, filepath.Join(in.opt.DataDir, "config.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	a := nginx.NewApplier(st, nginx.ApplierOptions{Params: in.params()}, discardLogger())
	// Not only "make sure there is one": a re-run may change what the
	// configuration must say (analytics switched on or off).
	return a.Refresh(in.ctx)
}

func (in *installer) stepHook() error {
	f, o := in.f, in.opt
	include := "include " + filepath.Join(o.ConfDir, "live", "http.conf") + ";"
	switch {
	case f.Hooked:
	case f.ConfDDir != "":
		body := "# Managed by ngmym install. Remove with: ngmym uninstall\n" + include + "\n"
		if err := in.writeNew(filepath.Join(f.ConfDDir, "00-ngmym.conf"), []byte(body), 0o644); err != nil {
			return err
		}
	default:
		if err := in.editMainConf(include); err != nil {
			return err
		}
	}
	if f.StreamModule && !f.StreamHooked {
		if err := in.editStream(); err != nil {
			return err
		}
	}
	if out, err := run(in.ctx, f.NginxBin, "-t", "-c", f.ConfPath); err != nil {
		return fmt.Errorf("nginx rejects the configuration with ngmym hooked in:\n%s", strings.TrimSpace(out))
	}
	return nil
}

// editStream hooks TCP/UDP forwarding in. Stream servers live in a top-level
// stream {} block, which conf.d does not reach, so this always edits
// nginx.conf: inside the existing stream block if there is one, otherwise by
// appending a block of its own.
func (in *installer) editStream() error {
	path := in.f.ConfPath
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if bytes.Contains(src, []byte(streamBegin)) {
		return nil
	}
	include := "include " + filepath.Join(in.opt.ConfDir, "live", "stream.conf") + ";"
	dirs, err := conftok.Parse(string(src))
	if err != nil {
		return err
	}
	var out []byte
	if blocks := conftok.Find(dirs, "stream"); len(blocks) == 1 {
		at := blocks[0].BlockClose
		block := "    " + streamBegin + "\n    " + include + "\n    " + streamEnd + "\n"
		if at > 0 && src[at-1] != '\n' {
			block = "\n" + block
		}
		out = append(append(append([]byte{}, src[:at]...), block...), src[at:]...)
	} else if len(blocks) == 0 {
		block := streamBegin + "\nstream {\n    " + include + "\n}\n" + streamEnd + "\n"
		if len(src) > 0 && src[len(src)-1] != '\n' {
			block = "\n" + block
		}
		out = append(append([]byte{}, src...), block...)
	} else {
		return fmt.Errorf("%s has %d stream {} blocks; add this line inside one by hand:\n    %s", path, len(blocks), include)
	}
	backup := path + ".ngmym-bak-stream-" + time.Now().UTC().Format("20060102T150405Z")
	if err := os.WriteFile(backup, src, 0o600); err != nil {
		return err
	}
	fi, _ := os.Stat(path)
	if err := os.WriteFile(path, out, fi.Mode().Perm()); err != nil {
		return err
	}
	in.say("  edited %s for TCP/UDP streams (backup: %s)", path, backup)
	return in.m.add(Entry{Kind: "edit", Path: path, Backup: backup, Extra: "stream"})
}

// editMainConf inserts the include just before the closing brace of the
// http block, located with the tokenizer so comments, quotes and nested
// braces cannot mislead it.
func (in *installer) editMainConf(include string) error {
	path := in.f.ConfPath
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if bytes.Contains(src, []byte(markerBegin)) {
		return nil
	}
	dirs, err := conftok.Parse(string(src))
	if err != nil {
		return err
	}
	blocks := conftok.Find(dirs, "http")
	if len(blocks) != 1 {
		return fmt.Errorf("expected one http {} block in %s, found %d; add this line inside it by hand:\n    %s", path, len(blocks), include)
	}
	at := blocks[0].BlockClose
	block := "    " + markerBegin + "\n    " + include + "\n    " + markerEnd + "\n"
	if at > 0 && src[at-1] != '\n' {
		block = "\n" + block
	}
	backup := path + ".ngmym-bak-" + time.Now().UTC().Format("20060102T150405Z")
	if err := os.WriteFile(backup, src, 0o600); err != nil {
		return err
	}
	fi, _ := os.Stat(path)
	out := append(append(append([]byte{}, src[:at]...), block...), src[at:]...)
	if err := os.WriteFile(path, out, fi.Mode().Perm()); err != nil {
		return err
	}
	in.say("  edited %s (backup: %s)", path, backup)
	return in.m.add(Entry{Kind: "edit", Path: path, Backup: backup})
}

// removeMarkerBlock deletes the marker block from src, if present.
func removeMarkerBlock(src []byte) ([]byte, bool) {
	out, a := removeBlock(src, streamBegin, streamEnd)
	out, b := removeBlock(out, markerBegin, markerEnd)
	return out, a || b
}

func removeBlock(src []byte, begin, endMarker string) ([]byte, bool) {
	i := bytes.Index(src, []byte(begin))
	if i < 0 {
		return src, false
	}
	j := bytes.Index(src[i:], []byte(endMarker))
	if j < 0 {
		return src, false
	}
	start := bytes.LastIndexByte(src[:i], '\n') + 1
	end := i + j + len(endMarker)
	if end < len(src) && src[end] == '\n' {
		end++
	}
	return append(append([]byte{}, src[:start]...), src[end:]...), true
}

var sysctlTargets = []struct {
	key  string
	want int
}{
	{"net.core.rmem_max", 16 << 20},
	{"net.unix.max_dgram_qlen", 4096},
}

func sysctlFile(key string) string { return "/proc/sys/" + strings.ReplaceAll(key, ".", "/") }

func readSysctl(key string) (int, bool) {
	b, err := os.ReadFile(sysctlFile(key))
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return n, err == nil
}

// stepSysctl only ever raises values. Keys the host does not expose (inside
// containers net.core.rmem_max belongs to the host) are skipped with a note.
func (in *installer) stepSysctl() error {
	// The settings only matter for the access-log socket.
	if !in.analytics {
		return nil
	}
	if in.opt.NoSysctl {
		return nil
	}
	var lines []string
	for _, t := range sysctlTargets {
		have, ok := readSysctl(t.key)
		switch {
		case !ok:
			in.say("  note: %s is not available here (set by the container host); bursts above the default buffer may drop log lines", t.key)
		case have >= t.want:
		default:
			if err := os.WriteFile(sysctlFile(t.key), []byte(strconv.Itoa(t.want)), 0o644); err != nil {
				in.say("  note: cannot raise %s from %d to %d here: %v", t.key, have, t.want, err)
				continue
			}
			in.say("  raised %s from %d to %d", t.key, have, t.want)
			lines = append(lines, fmt.Sprintf("%s = %d", t.key, t.want))
		}
	}
	if len(lines) == 0 {
		return nil
	}
	// Keep settings a previous run persisted.
	if old, err := os.ReadFile(sysctlPath); err == nil {
		for _, l := range strings.Split(string(old), "\n") {
			if l != "" && !strings.HasPrefix(l, "#") && !containsKey(lines, l) {
				lines = append(lines, l)
			}
		}
	}
	body := "# Managed by ngmym install: socket limits for the access log path.\n" + strings.Join(lines, "\n") + "\n"
	return in.writeNew(sysctlPath, []byte(body), 0o644)
}

func containsKey(lines []string, line string) bool {
	key := strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
	for _, l := range lines {
		if strings.TrimSpace(strings.SplitN(l, "=", 2)[0]) == key {
			return true
		}
	}
	return false
}

func (in *installer) stepSudoers() error {
	if in.opt.RunAs != serviceUser {
		return nil
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		return errors.New("sudo is not installed; install it or use --run-as root")
	}
	what := "# and start an upgrade of itself from its GitHub releases.\n"
	if in.packaged {
		what = "# and start an upgrade of its package through apt.\n"
	}
	body := "# Managed by ngmym install. Lets the ngmym service test, reload, start and stop nginx,\n" +
		what +
		"# Note: ngmym also writes configuration that nginx's root process loads, so the\n" +
		"# ngmym account should be protected like an administrator account.\n" +
		serviceUser + " ALL=(root) NOPASSWD: " + strings.Join(in.sudoCommands(), ", ") + "\n"
	if old, err := os.ReadFile(sudoersPath); err == nil && string(old) == body {
		return nil
	}
	// Validate before it goes live: a broken sudoers file locks sudo.
	tmp, err := os.CreateTemp("", "ngmym-sudoers-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.WriteString(body)
	tmp.Close()
	if _, err := run(in.ctx, "visudo", "-cf", tmp.Name()); err != nil {
		return err
	}
	return in.writeNew(sudoersPath, []byte(body), 0o440)
}

func (in *installer) stepDatabase() error {
	o := in.opt
	st, err := store.Open(in.ctx, filepath.Join(o.DataDir, "config.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	n, err := st.CountUsers(in.ctx)
	if err != nil {
		return err
	}
	switch {
	case n > 0:
	case in.createAdmin:
		email, _ := validate.Email(o.AdminEmail)
		if err := validate.Password(o.AdminPassword); err != nil {
			return err
		}
		hash, err := auth.HashPassword(o.AdminPassword)
		if err != nil {
			return err
		}
		if _, err := st.CreateFirstUser(in.ctx, email, email, hash); err != nil {
			return err
		}
		in.say("  created the administrator account %s", email)
		in.adminCreated = true
	default:
		token, err := app.NewSetupToken(in.ctx, st)
		if err != nil {
			return err
		}
		in.setupToken = token
	}
	st.Close()
	// Everything under the data and conf dirs belongs to the service user.
	// In the conf dir the nginx worker group may pass through directories
	// and read the files workers need (htpasswd files, error pages, static
	// files); the configuration itself, with nginx's key and the bot
	// challenge secret, stays with ngmym's own group (nginx's master, root,
	// reads it). The workers' group may be shared with PHP or CGI.
	if in.opt.RunAs == serviceUser {
		for _, root := range []string{o.DataDir, o.ConfDir} {
			err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				gid := in.uidGroup()
				if root == o.ConfDir && (d.IsDir() || workerFile(p)) {
					gid = in.gid
				}
				return os.Lchown(p, in.uid, gid)
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (in *installer) uidGroup() int {
	if g, err := user.LookupGroup(serviceUser); err == nil {
		n, _ := strconv.Atoi(g.Gid)
		return n
	}
	return in.gid
}

func randomPassword() string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 20)
	rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func (in *installer) stepService(useSystemd bool) error {
	o := in.opt
	if !useSystemd {
		return nil
	}
	d := config.Default()
	var b bytes.Buffer
	t := template.Must(template.ParseFS(templateFS, "templates/ngmym.service.tmpl"))
	group := serviceUser
	if o.RunAs == "root" {
		group = "root"
	}
	err := t.Execute(&b, map[string]any{
		"User": o.RunAs, "Group": group, "Binary": in.bin, "Config": configPath,
		"Sandbox": o.RunAs == "root" && in.f.Container == "",
		"ConfDir": o.ConfDir, "DataDir": o.DataDir, "LogDir": d.Nginx.LogDir, "CacheDir": d.Nginx.CacheDir,
		"Light": lightSandboxWorks(in.ctx),
	})
	if err != nil {
		return err
	}
	changed := true
	if old, err := os.ReadFile(unitPath); err == nil && bytes.Equal(old, b.Bytes()) {
		changed = false
	}
	if changed {
		existed := fileExists(unitPath)
		if err := os.WriteFile(unitPath, b.Bytes(), 0o644); err != nil {
			return err
		}
		in.say("  wrote %s", unitPath)
		if !existed {
			if err := in.m.add(Entry{Kind: "unit", Path: unitPath}); err != nil {
				return err
			}
		}
		if _, err := run(in.ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	if _, err := run(in.ctx, "systemctl", "enable", "ngmym"); err != nil {
		return err
	}
	// A re-run may bring a new binary, new settings or a new address for the
	// admin interface: a running service is always restarted to pick them up.
	_ = changed
	verb := "start"
	if serviceRunning(in.ctx, true) {
		verb = "restart"
	}
	if _, err := run(in.ctx, "systemctl", verb, "ngmym"); err != nil {
		logs, _ := run(in.ctx, "journalctl", "-u", "ngmym", "-n", "20", "--no-pager")
		return fmt.Errorf("%w\n%s", err, logs)
	}
	return nil
}

// stepVerify proves the whole path end to end: nginx serves ngmym's
// generation, ngmym answers, and a log line written by nginx reaches DuckDB
// (socket permissions, group membership, sysctls).
func (in *installer) stepVerify(useSystemd bool) error {
	f, o := in.f, in.opt
	if _, err := run(in.ctx, f.NginxBin, "-s", "reload"); err != nil {
		return err
	}
	probe := nginx.Probe{Addr: config.Default().Nginx.ProbeAddr}
	live, err := nginx.LiveMeta(o.ConfDir)
	if err != nil {
		return err
	}
	if err := probe.Wait(in.ctx, live.ID, 10*time.Second); err != nil {
		return err
	}
	in.say("  nginx serves ngmym generation %d", live.ID)
	if !useSystemd {
		in.say("\n  systemd is not in use here, so the service was not installed. Run ngmym with:\n    %s serve --config %s", in.bin, configPath)
		return nil
	}
	before, err := waitHealthy(in.ctx, o.Listen, 15*time.Second)
	if err != nil {
		logs, _ := run(in.ctx, "journalctl", "-u", "ngmym", "-n", "20", "--no-pager")
		return fmt.Errorf("ngmym did not become healthy: %w\n%s", err, logs)
	}
	in.say("  ngmym answers on http://%s", o.Listen)
	if err := in.verifyHTTPS(); err != nil {
		return err
	}
	in.say("  the admin interface answers over HTTPS at %s", in.siteURL(o.FQDN))
	if !in.analytics {
		in.say("  traffic analytics are off, so there is no log delivery to check")
		return nil
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := probe.LogTest(in.ctx); err != nil {
			return err
		}
		time.Sleep(1500 * time.Millisecond) // longer than the flush interval
		if now, err := rowsAppended(in.ctx, o.Listen); err == nil && now > before {
			in.say("  a test request logged by nginx reached the analytics database")
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("nginx could not deliver a log line to ngmym (check that the nginx worker user can write to /run/ngmym/access.sock)")
		}
	}
}

func rowsAppended(ctx context.Context, listen string) (uint64, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listen+"/healthz", nil)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var h struct {
		Status string `json:"status"`
		Rows   uint64 `json:"rows_appended"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil || h.Status != "ok" {
		return 0, fmt.Errorf("unexpected /healthz response (HTTP %d)", resp.StatusCode)
	}
	return h.Rows, nil
}

func waitHealthy(ctx context.Context, listen string, timeout time.Duration) (uint64, error) {
	deadline := time.Now().Add(timeout)
	for {
		n, err := rowsAppended(ctx, listen)
		if err == nil {
			return n, nil
		}
		if time.Now().After(deadline) {
			return 0, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// nginxCommands are the commands ngmym runs against nginx, without sudo. Where
// nginx is a systemd service, starting and stopping go through systemd so
// its view of the service stays correct.
func (in *installer) nginxCommands() map[string][]string {
	bin := in.f.NginxBin
	cmds := map[string][]string{
		"test_cmd":   {bin, "-t"},
		"reload_cmd": {bin, "-s", "reload"},
		"start_cmd":  {bin},
		"stop_cmd":   {bin, "-s", "quit"},
	}
	if systemctl, err := exec.LookPath("systemctl"); err == nil && in.f.Systemd {
		if _, err := run(in.ctx, systemctl, "cat", "nginx.service"); err == nil {
			cmds["start_cmd"] = []string{systemctl, "start", "nginx"}
			cmds["stop_cmd"] = []string{systemctl, "stop", "nginx"}
			cmds["restart_cmd"] = []string{systemctl, "restart", "nginx"}
		}
	}
	return cmds
}

// sudoCommands is the exact command list of the sudoers rule. A command
// without arguments is written with "" so that sudo allows no arguments.
func (in *installer) sudoCommands() []string {
	var out []string
	for _, argv := range in.nginxCommands() {
		if len(argv) == 1 {
			out = append(out, argv[0]+` ""`)
		} else {
			out = append(out, strings.Join(argv, " "))
		}
	}
	// Starting an upgrade from the web interface. The arguments are fixed:
	// the helper downloads from the project's releases only.
	if in.f.Systemd {
		out = append(out, upgrade.SudoCommands(in.packaged)...)
	}
	sort.Strings(out)
	return out
}

// groups are the groups the service user joins: the nginx worker group (to
// hand it the log socket) and, where the nginx logs are not world-readable,
// the group that owns them (to offer them for download).
func (in *installer) groups() []string {
	out := []string{in.f.WorkerGroup}
	logDir := config.Default().Nginx.LogDir
	for _, name := range []string{"error.log", "access.log"} {
		fi, err := os.Stat(filepath.Join(logDir, name))
		if err != nil || fi.Mode().Perm()&0o004 != 0 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && fi.Mode().Perm()&0o040 != 0 {
			if g, err := user.LookupGroupId(strconv.Itoa(int(st.Gid))); err == nil && g.Name != in.f.WorkerGroup && g.Name != "root" {
				out = append(out, g.Name)
				break
			}
		}
	}
	return out
}

// report is the last thing the installer prints: where to go and what to
// expect there.
func (in *installer) report(useSystemd bool) {
	o := in.opt
	in.say("\nngmym is installed.\n")
	if o.AdminAccess != "open" {
		in.say("  The admin interface answers private networks only (10.0.0.0/8, 172.16.0.0/12,")
		in.say("  192.168.0.0/16) and this server itself. Change that under Settings, or on this")
		in.say("  server with: sudo ngmym admin-access open\n")
	}
	if !in.analytics {
		in.say("  Traffic analytics are off: %s.", in.analyticsWhy)
		in.say("  ngmym manages nginx; the Analytics and Requests pages are not shown.\n")
	}
	in.say("  Open:  %s", in.siteURL(o.FQDN))
	for _, ip := range app.AdminIPs() {
		if ip != "127.0.0.1" && ip != o.FQDN {
			in.say("    or:  %s", in.siteURL(ip))
		}
	}
	if info, err := selfsigned.Read(in.adminCertDir()); err == nil {
		in.say("\n  The certificate is self-signed, so your browser will warn the first time.")
		in.say("  Check that the fingerprint it shows is this one before you accept it:")
		in.say("    SHA-256 %s", info.Fingerprint)
		in.say("  A trusted certificate can be set up later, under Settings.")
	}
	switch {
	case in.createAdmin && in.generated:
		in.say("\n  Sign in as %s with this password, shown only once:\n    %s", o.AdminEmail, o.AdminPassword)
	case in.createAdmin:
		in.say("\n  Sign in as %s with the password you chose.", o.AdminEmail)
	case in.setupToken != "":
		in.say("\n  No administrator account was created. The first visit asks for this one-time setup token:\n    %s", in.setupToken)
	}
	in.say("\n  If a firewall protects this server, allow TCP port %d.", o.Port)
	if !useSystemd {
		in.say("\n  systemd is not in use here, so start ngmym yourself:\n    %s serve --config %s", in.bin, configPath)
	}
	in.say("\n  Undo with: ngmym uninstall")
}

// lightSandboxWorks reports whether this host's systemd can give a service a
// private /tmp and read-only control groups. Inside some containers it
// cannot, and a unit asking for them would not start.
func lightSandboxWorks(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err := run(ctx, "systemd-run", "--wait", "--quiet", "--collect", "-p", "PrivateTmp=yes", "-p", "ProtectControlGroups=yes", "true")
	return err == nil
}

// workerFile reports whether nginx's workers (not only its master) read a
// file in the conf dir: see nginx.workerReadable.
func workerFile(p string) bool {
	for _, dir := range []string{"/errors/", "/access/", "/static/"} {
		if strings.Contains(p, dir) {
			return true
		}
	}
	return false
}
