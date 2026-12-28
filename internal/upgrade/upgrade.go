// Package upgrade replaces the installed ngmym with a newer build from the
// project's GitHub releases.
//
// A server installed with the Debian/Ubuntu package is upgraded through apt
// instead (see runApt): dpkg owns /usr/bin/ngmym, so the helper asks apt for
// the new version of the package rather than replacing the file, and then
// upgrades nginx with apt too (nginx.go). "sudo apt upgrade" works just as
// well; both end in the package's own scripts.
//
// The service itself cannot do that: it does not run as root and cannot
// survive its own restart. So the work is done by "ngmym upgrade", run as
// root in a systemd unit of its own. The service may start it through one
// narrow sudo rule whose arguments are fixed; the helper takes no address or
// file from its caller. It downloads from this repository only, checks the
// file against the release's checksums, tries the new binary, and lets the
// new binary's own installer put itself in place. If that fails, the
// previous binary is put back.
package upgrade

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Repo is where builds come from. It is fixed on purpose.
const Repo = "mycollablab/ngmym"

const (
	BinaryPath = "/usr/local/bin/ngmym"
	// PackagedPath is where the Debian/Ubuntu package puts the binary. apt
	// owns that file, so ngmym never replaces it itself: apt upgrades it.
	PackagedPath = "/usr/bin/ngmym"
	Unit         = "ngmym-upgrade"
	statusFile   = "upgrade.json"
)

// Overridden in tests.
var (
	binaryPath     = BinaryPath
	restartService = func(ctx context.Context) error {
		if out, err := exec.CommandContext(ctx, "systemctl", "restart", "ngmym").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl restart ngmym: %v %s", err, tail(string(out), 300))
		}
		return nil
	}
	apiBase      = "https://api.github.com"
	downloadBase = "https://github.com"
	client       = &http.Client{Timeout: 10 * time.Minute}
	// nginxUpgrade runs after a successful ngmym upgrade (see nginx.go).
	nginxUpgrade = upgradeNginx
	// packaged says whether the running binary is the apt package's.
	packaged = func() bool { return running() == PackagedPath }
	// runCmd runs a command for the apt path and returns its output.
	runCmd = func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	aptSources = "/etc/apt/sources.list.d"
)

// Channels: numbered releases, or the newest build of main.
const (
	Stable = "stable"
	Edge   = "edge"
)

func ValidChannel(c string) bool { _, ok := channelArg(c); return ok }

// channelArg returns the channel as one of the package's own constants.
// What reaches a command line is then never text a caller supplied, only
// one of two fixed words.
func channelArg(c string) (string, bool) {
	switch c {
	case Stable:
		return Stable, true
	case Edge:
		return Edge, true
	}
	return "", false
}

// ChannelOf says which channel a running version came from.
func ChannelOf(version string) string {
	if strings.HasPrefix(version, "edge-") {
		return Edge
	}
	return Stable
}

// Release is a build on offer.
type Release struct {
	Channel   string `json:"channel"`
	Version   string `json:"version"` // what the build reports as its version: v0.1.1, or edge-1a2b3c4
	Tag       string `json:"-"`
	Published int64  `json:"published"` // unix seconds
	URL       string `json:"url"`       // the release's page
}

var (
	tagRE = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
	shaRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Latest asks GitHub for the newest build of a channel.
func Latest(ctx context.Context, channel string) (Release, error) {
	path := "/repos/" + Repo + "/releases/latest"
	if channel == Edge {
		path = "/repos/" + Repo + "/releases/tags/edge"
	} else if channel != Stable {
		return Release{}, fmt.Errorf("unknown channel %q", channel)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+path, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ngmym-upgrade")
	resp, err := client.Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("GitHub could not be reached: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
			return Release{}, errors.New("GitHub is limiting requests from this address; try again in an hour")
		}
		return Release{}, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var r struct {
		TagName   string    `json:"tag_name"`
		Target    string    `json:"target_commitish"`
		HTMLURL   string    `json:"html_url"`
		Published time.Time `json:"published_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return Release{}, fmt.Errorf("GitHub's answer could not be read: %w", err)
	}
	out := Release{Channel: channel, Tag: r.TagName, Published: r.Published.Unix(), URL: "https://github.com/" + Repo + "/releases/tag/" + r.TagName}
	switch {
	case channel == Edge && r.TagName == "edge" && shaRE.MatchString(r.Target):
		out.Version = "edge-" + r.Target[:7]
	case channel == Stable && tagRE.MatchString(r.TagName):
		out.Version = r.TagName
	default:
		return Release{}, fmt.Errorf("unexpected release %q from GitHub", r.TagName)
	}
	return out, nil
}

// Newer reports whether a release should be offered to a server running
// current. Numbered releases compare by number. An edge build is the newest
// by definition, so any other build is behind it; and moving between
// channels is always on offer.
func Newer(current string, r Release) bool {
	if current == r.Version {
		return false
	}
	if r.Channel == Stable && tagRE.MatchString(current) {
		return compareVersions(r.Version, current) > 0
	}
	return true
}

func compareVersions(a, b string) int {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := range 3 {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}

// AssetName is the release file for this machine. A server on the build
// without analytics stays on it.
func AssetName(lite bool) string {
	name := "ngmym"
	if lite {
		name += "-lite"
	}
	return name + "-linux-" + runtime.GOARCH
}

func fetch(ctx context.Context, url string, w io.Writer, limit int64) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "ngmym-upgrade")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("%s: larger than expected", url)
	}
	return err
}

// Download fetches the release's binary for this machine into dir and checks
// it against the release's SHA256SUMS, whose signature it checks first (see
// signing.go). It returns the path of the file.
func Download(ctx context.Context, r Release, lite bool, dir string) (string, error) {
	asset := AssetName(lite)
	base := downloadBase + "/" + Repo + "/releases/download/" + r.Tag + "/"
	var sums, sig strings.Builder
	if err := fetch(ctx, base+"SHA256SUMS", &sums, 1<<20); err != nil {
		return "", fmt.Errorf("download the checksums: %w", err)
	}
	if err := fetch(ctx, base+"SHA256SUMS.asc", &sig, 1<<16); err != nil {
		return "", fmt.Errorf("download the signature of the checksums (releases before 0.1.12 have none): %w", err)
	}
	if err := verify(ctx, []byte(sums.String()), []byte(sig.String())); err != nil {
		return "", err
	}
	want := ""
	sc := bufio.NewScanner(strings.NewReader(sums.String()))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset {
			want = strings.ToLower(f[0])
		}
	}
	if len(want) != 64 {
		return "", fmt.Errorf("this release has no build named %s", asset)
	}
	path := filepath.Join(dir, "ngmym")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	err = fetch(ctx, base+asset, io.MultiWriter(f, h), 1<<30)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("download %s: %w", asset, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("the downloaded %s does not match its checksum (expected %s, got %s); nothing was installed", asset, want, got)
	}
	return path, nil
}

// ---- status, shared between the helper and the service ----

// Status is what the helper reports while it works and when it is done.
type Status struct {
	State   string `json:"state"` // running, done, failed
	Channel string `json:"channel"`
	From    string `json:"from"`
	To      string `json:"to,omitempty"`
	Step    string `json:"step,omitempty"`
	Error   string `json:"error,omitempty"`
	// Nginx says what happened to nginx after ngmym was upgraded; Warning
	// is set when that failed (ngmym is upgraded all the same).
	Nginx    string `json:"nginx,omitempty"`
	Warning  string `json:"warning,omitempty"`
	Started  int64  `json:"started"`
	Finished int64  `json:"finished,omitempty"`
}

func statusPath(dataDir string) string { return filepath.Join(dataDir, statusFile) }

// ReadStatus returns the last upgrade's status, if there was one.
func ReadStatus(dataDir string) (Status, bool) {
	var s Status
	raw, err := os.ReadFile(statusPath(dataDir))
	if err != nil || json.Unmarshal(raw, &s) != nil || s.State == "" {
		return Status{}, false
	}
	return s, true
}

// writeStatus replaces the status file. The worker runs as root in a
// directory the service account owns, so it never writes through a path
// that account could have turned into a symlink: a fresh temporary file
// (created exclusively) is renamed over the old one.
func writeStatus(dataDir string, s Status) {
	raw, _ := json.Marshal(s)
	f, err := os.CreateTemp(dataDir, ".upgrade-status-*")
	if err != nil {
		return
	}
	_, werr := f.Write(raw)
	f.Chmod(0o644)
	if cerr := f.Close(); werr != nil || cerr != nil {
		os.Remove(f.Name())
		return
	}
	if os.Rename(f.Name(), statusPath(dataDir)) != nil {
		os.Remove(f.Name())
	}
}

// ---- the helper ----

// Options of one run of the helper.
type Options struct {
	Channel string
	Current string // the running version
	Lite    bool
	DataDir string
	// NginxBin is the nginx ngmym manages (config nginx.bin). On an apt
	// installation it is upgraded with apt after ngmym, when apt owns it.
	NginxBin string
	Out      io.Writer
	// Install puts the downloaded binary in place. The default runs the new
	// binary's own "install --yes". Tests replace it.
	Install func(ctx context.Context, newBinary string) (string, error)
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = "..." + s[len(s)-n:]
	}
	return s
}

// Run performs the upgrade and records how it went. It must run as root, in
// a unit of its own (see Detach): the service is restarted on the way.
func Run(ctx context.Context, o Options) error {
	if !ValidChannel(o.Channel) {
		return fmt.Errorf("unknown channel %q", o.Channel)
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	if packaged() {
		return runApt(ctx, o)
	}
	st := Status{State: "running", Channel: o.Channel, From: o.Current, Started: time.Now().Unix()}
	step := func(format string, a ...any) {
		st.Step = fmt.Sprintf(format, a...)
		fmt.Fprintln(o.Out, st.Step)
		writeStatus(o.DataDir, st)
	}
	fail := func(err error) error {
		st.State, st.Error, st.Finished = "failed", err.Error(), time.Now().Unix()
		writeStatus(o.DataDir, st)
		return err
	}

	step("Asking GitHub for the newest %s build", o.Channel)
	rel, err := Latest(ctx, o.Channel)
	if err != nil {
		return fail(err)
	}
	st.To = rel.Version
	// Never down: "latest" could point at an older release (a mistake, or
	// someone who can edit releases), and an older binary may not read the
	// data a newer one wrote.
	if o.Channel == Stable && tagRE.MatchString(o.Current) && tagRE.MatchString(rel.Version) && compareVersions(rel.Version, o.Current) < 0 {
		return fail(fmt.Errorf("the newest release (%s) is older than this one (%s); not installing it", rel.Version, o.Current))
	}
	if rel.Version == o.Current {
		st.State, st.Step, st.Finished = "done", "Already on "+rel.Version, time.Now().Unix()
		fmt.Fprintln(o.Out, st.Step)
		writeStatus(o.DataDir, st)
		return nil
	}

	dir, err := os.MkdirTemp("", "ngmym-upgrade-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(dir)
	step("Downloading %s", rel.Version)
	newBin, err := Download(ctx, rel, o.Lite, dir)
	if err != nil {
		return fail(err)
	}

	// The new build must at least run here: a build for another kind of
	// processor would not, and must never replace one that does.
	step("Trying the new build")
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	out, err := exec.CommandContext(tctx, newBin, "version").CombinedOutput()
	cancel()
	if err != nil {
		return fail(fmt.Errorf("the new build does not run on this server (%v); nothing was changed. %s", err, tail(string(out), 300)))
	}
	if got := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "ngmym")); got != rel.Version {
		return fail(fmt.Errorf("the download reports version %q, not %s; nothing was changed", got, rel.Version))
	}

	// Keep what runs now, to go back to.
	previous := binaryPath + ".previous"
	if err := copyFile(binaryPath, previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(fmt.Errorf("keep a copy of the current build: %w", err))
	}

	step("Installing %s and restarting ngmym", rel.Version)
	install := o.Install
	if install == nil {
		install = func(ctx context.Context, bin string) (string, error) {
			ictx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ictx, bin, "install", "--yes").CombinedOutput()
			return string(out), err
		}
	}
	if out, err := install(ctx, newBin); err != nil {
		fmt.Fprintln(o.Out, out)
		msg := fmt.Sprintf("installing %s failed: %v. %s", rel.Version, err, tail(out, 1200))
		if rerr := restore(ctx, previous); rerr != nil {
			return fail(fmt.Errorf("%s\nPutting %s back also failed: %v. Run the installer of a working build from the shell", msg, o.Current, rerr))
		}
		return fail(fmt.Errorf("%s\n%s was put back and is running", msg, o.Current))
	}
	st.State, st.Step, st.Finished = "done", "Now running "+rel.Version, time.Now().Unix()
	fmt.Fprintln(o.Out, st.Step)
	writeStatus(o.DataDir, st)
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// restore puts the previous binary back and restarts the service on it.
func restore(ctx context.Context, previous string) error {
	if _, err := os.Stat(previous); err != nil {
		return err
	}
	if err := copyFile(previous, binaryPath); err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return restartService(rctx)
}

// ErrPackagedEdge: the apt repository only carries numbered releases.
var ErrPackagedEdge = errors.New("ngmym was installed with apt, and the apt repository only carries numbered releases: choose Releases")

// Detach starts the helper in a systemd unit of its own, so that restarting
// the ngmym service does not take the upgrade down with it. It returns as
// soon as the unit is started.
func Detach(ctx context.Context, channel string) error {
	channel, ok := channelArg(channel)
	if !ok {
		return errors.New("unknown channel")
	}
	if packaged() && channel != Stable {
		return ErrPackagedEdge
	}
	if os.Geteuid() != 0 {
		return errors.New("must run as root")
	}
	out, err := exec.CommandContext(ctx, "systemd-run", "--unit="+Unit, "--collect", "--quiet",
		"--description=ngmym upgrade", self(), "upgrade", "--worker", channel).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "already") {
			return errors.New("an upgrade is already running")
		}
		return fmt.Errorf("start the upgrade: %v %s", err, tail(string(out), 300))
	}
	return nil
}

// SudoCommands are the exact commands the service account may run as root
// to start an upgrade. The channel is the only thing that varies; an apt
// installation only has numbered releases.
func SudoCommands(packaged bool) []string {
	if packaged {
		return []string{PackagedPath + " upgrade --detached " + Stable}
	}
	return []string{BinaryPath + " upgrade --detached " + Edge, BinaryPath + " upgrade --detached " + Stable}
}

// self is the binary the helper runs as: the apt package's or the
// installer's.
func self() string {
	if packaged() {
		return PackagedPath
	}
	return BinaryPath
}

// Supported says whether this server can be upgraded from the web
// interface, and if not, why.
func Supported(ctx context.Context) (bool, string) {
	bin := running()
	if bin != BinaryPath && bin != PackagedPath {
		return false, "ngmym was not set up by its installer on this server (it does not run from " + BinaryPath + ")"
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false, "this server does not use systemd"
	}
	if bin == PackagedPath {
		if _, err := exec.LookPath("apt-get"); err != nil {
			return false, "apt-get is not available"
		}
	}
	if os.Geteuid() == 0 {
		return true, ""
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := exec.CommandContext(cctx, "sudo", "-n", "-l", bin, "upgrade", "--detached", Stable).Run(); err != nil {
		if bin == PackagedPath {
			return false, "this installation predates upgrades from the web interface. Upgrade once with sudo apt update && sudo apt upgrade; after that it works from here too"
		}
		return false, "this installation predates upgrades from the web interface. Upgrade once from the shell (download the new build and run its installer); after that it works from here"
	}
	return true, ""
}

// PackagedHint says how a packaged installation is upgraded from the shell.
const PackagedHint = "ngmym was installed with apt on this server: upgrade it with sudo apt update && sudo apt upgrade (or sudo ngmym upgrade, which does the same)"

// running is the path of the running binary, symlinks resolved, or "".
func running() string {
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return ""
	}
	return self
}

// Packaged says whether the running binary is the one the apt package
// installed.
func Packaged() bool { return packaged() }

// Start asks for an upgrade from inside the service: directly as root, or
// through the sudo rule.
func Start(ctx context.Context, channel string) error {
	channel, ok := channelArg(channel)
	if !ok {
		return errors.New("unknown channel")
	}
	if packaged() && channel != Stable {
		return ErrPackagedEdge
	}
	name, args := self(), []string{"upgrade", "--detached", channel}
	if os.Geteuid() != 0 {
		name, args = "sudo", append([]string{"-n", self()}, args...)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, name, args...).CombinedOutput(); err != nil {
		msg := tail(strings.TrimPrefix(strings.TrimSpace(string(out)), "ngmym: "), 300)
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// ---- the apt path ----

// aptRepo identifies the project's apt repository in a sources file.
const aptRepo = "mycollablab.github.io/ngmym"

// runApt upgrades an installation made with the Debian/Ubuntu package: it
// refreshes the project's apt source, installs exactly the newest release
// with apt, and checks that the new binary runs. The package's postinst runs
// the new installer and restarts the service, as for "sudo apt upgrade". If
// apt fails, dpkg keeps the installed version.
func runApt(ctx context.Context, o Options) error {
	st := Status{State: "running", Channel: o.Channel, From: o.Current, Started: time.Now().Unix()}
	step := func(format string, a ...any) {
		st.Step = fmt.Sprintf(format, a...)
		fmt.Fprintln(o.Out, st.Step)
		writeStatus(o.DataDir, st)
	}
	fail := func(err error) error {
		st.State, st.Error, st.Finished = "failed", err.Error(), time.Now().Unix()
		writeStatus(o.DataDir, st)
		return err
	}
	if o.Channel != Stable {
		return fail(ErrPackagedEdge)
	}

	step("Asking GitHub for the newest release")
	rel, err := Latest(ctx, Stable)
	if err != nil {
		return fail(err)
	}
	st.To = rel.Version
	// Never down: "latest" could point at an older release (a mistake, or
	// someone who can edit releases), and an older binary may not read the
	// data a newer one wrote.
	if o.Channel == Stable && tagRE.MatchString(o.Current) && tagRE.MatchString(rel.Version) && compareVersions(rel.Version, o.Current) < 0 {
		return fail(fmt.Errorf("the newest release (%s) is older than this one (%s); not installing it", rel.Version, o.Current))
	}
	if rel.Version == o.Current {
		st.State, st.Step, st.Finished = "done", "Already on "+rel.Version, time.Now().Unix()
		fmt.Fprintln(o.Out, st.Step)
		writeStatus(o.DataDir, st)
		return nil
	}

	// Which package owns the binary: ngmym or ngmym-lite.
	out, err := runCmd(ctx, nil, "dpkg-query", "-S", PackagedPath)
	pkg, _, _ := strings.Cut(strings.TrimSpace(out), ":")
	if err != nil || (pkg != "ngmym" && pkg != "ngmym-lite") {
		return fail(fmt.Errorf("could not tell which package installed %s: %v %s", PackagedPath, err, tail(out, 300)))
	}

	// Refresh only the project's source when it can be found: a broken
	// third-party repository must not stop this upgrade.
	step("Asking the apt repository for %s", rel.Version)
	// Wait for the dpkg lock rather than fail while unattended-upgrades runs.
	lock := []string{"-o", "DPkg::Lock::Timeout=120"}
	args := append([]string{"update", "-q"}, lock...)
	if src := findAptSource(); src != "" {
		args = append(args, "-o", "Dir::Etc::sourcelist="+src, "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0")
	}
	uctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	out, err = runCmd(uctx, []string{"LC_ALL=C"}, "apt-get", args...)
	cancel()
	if err != nil {
		return fail(fmt.Errorf("apt-get update failed: %v. %s", err, tail(out, 1200)))
	}

	// The exact version: never something else apt happens to offer.
	debver := strings.TrimPrefix(rel.Version, "v")
	step("Installing %s with apt and restarting ngmym", rel.Version)
	ictx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	install := append([]string{"install", "-y", "-q", "--only-upgrade"}, lock...)
	install = append(install, "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", pkg+"="+debver)
	out, err = runCmd(ictx, []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}, "apt-get", install...)
	cancel()
	fmt.Fprintln(o.Out, out)
	installOut := out
	if err != nil {
		if strings.Contains(out, "was not found") {
			return fail(fmt.Errorf("the apt repository does not offer %s yet; it is updated a few minutes after a release. Try again later. Nothing was changed", rel.Version))
		}
		return fail(fmt.Errorf("apt could not install %s: %v. %s\nUntil this is fixed, %s keeps running", rel.Version, err, tail(out, 1200), o.Current))
	}

	vctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	out, err = runCmd(vctx, nil, PackagedPath, "version")
	cancel()
	if got := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "ngmym")); err != nil || got != rel.Version {
		return fail(fmt.Errorf("apt finished, but %s reports %q instead of %s: %v", PackagedPath, got, rel.Version, err))
	}
	// The package's postinst runs the new installer but never fails apt
	// (the sites keep serving); look for its message instead.
	if i := strings.Index(installOut, "FAILED:"); i >= 0 || strings.Contains(installOut, "setting up the new version failed") {
		detail := ""
		if i >= 0 {
			detail, _, _ = strings.Cut(installOut[i:], "\n")
			detail = " (" + strings.TrimSpace(detail) + ")"
		}
		st.Warning = fmt.Sprintf("%s is installed, but setting it up failed%s; ngmym runs with its previous settings. Fix the cause and run: sudo ngmym install", rel.Version, detail)
		fmt.Fprintln(o.Out, st.Warning)
	}
	withNginx(ctx, &st, o, step)
	st.State, st.Step, st.Finished = "done", "Now running "+rel.Version, time.Now().Unix()
	fmt.Fprintln(o.Out, st.Step)
	writeStatus(o.DataDir, st)
	return nil
}

// findAptSource returns the sources file that names the project's apt
// repository, or "".
func findAptSource() string {
	entries, err := os.ReadDir(aptSources)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !(strings.HasSuffix(name, ".list") || strings.HasSuffix(name, ".sources")) {
			continue
		}
		path := filepath.Join(aptSources, name)
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), aptRepo) {
			// Dir::Etc::sourcelist takes one-line-style files only.
			if strings.HasSuffix(name, ".list") {
				return path
			}
		}
	}
	return ""
}

// withNginx upgrades nginx after ngmym and records the outcome.
func withNginx(ctx context.Context, st *Status, o Options, step func(string, ...any)) {
	note, err := nginxUpgrade(ctx, o.NginxBin, step)
	if err != nil {
		w := "ngmym was upgraded, but nginx was not: " + err.Error()
		if st.Warning != "" {
			w = st.Warning + "\n" + w
		}
		st.Warning = w
		fmt.Fprintln(o.Out, w)
		return
	}
	st.Nginx = note
	if note != "" {
		fmt.Fprintln(o.Out, note)
	}
}
