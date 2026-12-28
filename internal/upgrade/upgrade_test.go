package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// github stands in for the API and the download host. The binary on offer is
// a shell script that answers "version" the way ngmym does.
func github(t *testing.T, version string, tamper bool) {
	t.Helper()
	script := []byte("#!/bin/sh\necho ngmym " + version + "\n")
	sum := sha256.Sum256(script)
	served := script
	if tamper {
		served = []byte("#!/bin/sh\necho ngmym " + version + "\n# something else\n")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/"+Repo+"/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"tag_name":"v0.3.0","target_commitish":"main","published_at":"2026-12-01T10:00:00Z"}`)
	})
	mux.HandleFunc("GET /repos/"+Repo+"/releases/tags/edge", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"tag_name":"edge","target_commitish":"0123456789abcdef0123456789abcdef01234567","published_at":"2026-12-02T10:00:00Z"}`)
	})
	mux.HandleFunc("GET /"+Repo+"/releases/download/{tag}/{file}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("file") {
		case "SHA256SUMS":
			fmt.Fprintf(w, "%s  %s\n%s  ngmym-other\n", hex.EncodeToString(sum[:]), AssetName(false), strings.Repeat("0", 64))
		case "SHA256SUMS.asc":
			fmt.Fprint(w, "signed by the release key")
		case AssetName(false):
			w.Write(served)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	oldAPI, oldDL, oldVerify := apiBase, downloadBase, verify
	apiBase, downloadBase = srv.URL, srv.URL
	// The real check is in signing_test.go; here a signature is good when
	// it says so.
	verify = func(_ context.Context, _, sig []byte) error {
		if string(sig) != "signed by the release key" {
			return errors.New("bad signature")
		}
		return nil
	}
	t.Cleanup(func() { srv.Close(); apiBase, downloadBase, verify = oldAPI, oldDL, oldVerify })
}

func TestLatestAndNewer(t *testing.T) {
	github(t, "v0.3.0", false)
	ctx := context.Background()
	stable, err := Latest(ctx, Stable)
	if err != nil || stable.Version != "v0.3.0" || stable.Tag != "v0.3.0" || stable.Published == 0 {
		t.Fatalf("stable: %+v %v", stable, err)
	}
	edge, err := Latest(ctx, Edge)
	if err != nil || edge.Version != "edge-0123456" || edge.Tag != "edge" {
		t.Fatalf("edge: %+v %v", edge, err)
	}
	if _, err := Latest(ctx, "nightly"); err == nil {
		t.Error("an unknown channel was accepted")
	}
	for _, c := range []struct {
		current string
		rel     Release
		want    bool
	}{
		{"v0.2.9", stable, true}, {"v0.3.0", stable, false}, {"v0.10.0", stable, false}, {"v0.3.1", stable, false},
		{"edge-aaaaaaa", stable, true}, // moving to numbered releases is always on offer
		{"edge-0123456", edge, false}, {"edge-aaaaaaa", edge, true}, {"v0.3.0", edge, true},
	} {
		if got := Newer(c.current, c.rel); got != c.want {
			t.Errorf("Newer(%s, %s) = %v, want %v", c.current, c.rel.Version, got, c.want)
		}
	}
	if ChannelOf("edge-abc1234") != Edge || ChannelOf("v0.1.0") != Stable {
		t.Error("ChannelOf")
	}
}

func TestDownloadChecksTheChecksum(t *testing.T) {
	ctx := context.Background()
	github(t, "v0.3.0", false)
	rel, _ := Latest(ctx, Stable)
	path, err := Download(ctx, rel, false, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("downloaded file: %v %v", fi, err)
	}
	// The lite build is not in this release's checksums: refused by name.
	if _, err := Download(ctx, rel, true, t.TempDir()); err == nil || !strings.Contains(err.Error(), "no build named") {
		t.Errorf("a build missing from the checksums: %v", err)
	}
	// A file that differs from its checksum is never handed on.
	github(t, "v0.3.0", true)
	if _, err := Download(ctx, rel, false, t.TempDir()); err == nil || !strings.Contains(err.Error(), "does not match its checksum") {
		t.Errorf("a tampered download: %v", err)
	}
}

func TestRun(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	// The "installed" binary lives in a scratch directory, and restarting
	// the service is only counted.
	oldPath, oldRestart := binaryPath, restartService
	binaryPath = filepath.Join(t.TempDir(), "ngmym")
	restarts := 0
	restartService = func(context.Context) error { restarts++; return nil }
	t.Cleanup(func() { binaryPath, restartService = oldPath, oldRestart })
	os.WriteFile(binaryPath, []byte("the build that works"), 0o755)
	installed := ""
	opts := func(current string) Options {
		return Options{Channel: Stable, Current: current, DataDir: data, Install: func(_ context.Context, bin string) (string, error) {
			installed = bin
			return "installed", nil
		}}
	}

	github(t, "v0.3.0", false)
	// Never down to an older release.
	if err := Run(ctx, opts("v0.4.0")); err == nil || !strings.Contains(err.Error(), "older") || installed != "" {
		t.Fatalf("downgrade: %v, installed %q", err, installed)
	}
	// Already there: nothing is downloaded or installed.
	if err := Run(ctx, opts("v0.3.0")); err != nil || installed != "" {
		t.Fatalf("already current: %v, installed %q", err, installed)
	}
	if st, ok := ReadStatus(data); !ok || st.State != "done" || st.To != "v0.3.0" {
		t.Errorf("status: %+v", st)
	}
	// An upgrade: downloaded, tried, installed.
	if err := Run(ctx, opts("v0.2.0")); err != nil || installed == "" {
		t.Fatalf("upgrade: %v, installed %q", err, installed)
	}
	if st, _ := ReadStatus(data); st.State != "done" || st.From != "v0.2.0" || st.To != "v0.3.0" || st.Finished == 0 {
		t.Errorf("status: %+v", st)
	}

	// The download is a different version than the release claims: refused
	// before anything is touched.
	installed = ""
	github(t, "v9.9.9", false)
	err := Run(ctx, opts("v0.2.0"))
	if err == nil || installed != "" || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("a build reporting another version: %v, installed %q", err, installed)
	}
	if st, _ := ReadStatus(data); st.State != "failed" || st.Error == "" {
		t.Errorf("status: %+v", st)
	}
	// A tampered download never reaches the installer either.
	github(t, "v0.3.0", true)
	if err := Run(ctx, opts("v0.2.0")); err == nil || installed != "" {
		t.Errorf("a tampered download: %v, installed %q", err, installed)
	}
	if restarts != 0 {
		t.Errorf("the service was restarted %d times by upgrades that went well or never started", restarts)
	}
	// The installer replaces the binary and then fails: what it said is
	// reported, and the build that worked is put back and restarted.
	github(t, "v0.3.0", false)
	o := opts("v0.2.0")
	o.Install = func(context.Context, string) (string, error) {
		os.WriteFile(binaryPath, []byte("a broken build"), 0o755)
		return "nginx: test failed", errors.New("exit status 1")
	}
	err = Run(ctx, o)
	if err == nil || !strings.Contains(err.Error(), "nginx: test failed") || !strings.Contains(err.Error(), "was put back") {
		t.Errorf("a failing installer: %v", err)
	}
	if now, _ := os.ReadFile(binaryPath); string(now) != "the build that works" || restarts != 1 {
		t.Errorf("after a failed install the binary is %q and the service was restarted %d times", now, restarts)
	}
	if _, err := os.Stat(filepath.Join(data, statusFile)); err != nil {
		t.Error(err)
	}
	if err := Run(ctx, Options{Channel: "nightly", DataDir: data}); err == nil {
		t.Error("an unknown channel was accepted")
	}
}

func TestSudoCommandsAreExact(t *testing.T) {
	for _, c := range SudoCommands(false) {
		if strings.ContainsAny(c, "*?[") || !strings.HasPrefix(c, BinaryPath+" upgrade --detached ") {
			t.Errorf("sudo command %q must name every argument", c)
		}
	}
	if got := SudoCommands(true); len(got) != 1 || got[0] != PackagedPath+" upgrade --detached stable" {
		t.Errorf("packaged sudo commands: %q", got)
	}
}

// fakeApt records the commands of the apt path and answers them like a
// server where apt installs the new version.
type fakeApt struct {
	calls     []string
	installed string // what /usr/bin/ngmym reports
	missing   bool   // the repository does not have the version yet
	failWith  string
	setupFail bool // the package's postinst reports a failed setup (apt still succeeds)
}

func (f *fakeApt) run(_ context.Context, env []string, name string, args ...string) (string, error) {
	call := strings.TrimSpace(strings.Join(env, " ") + " " + name + " " + strings.Join(args, " "))
	f.calls = append(f.calls, call)
	switch {
	case name == "dpkg-query":
		return "ngmym-lite: /usr/bin/ngmym\n", nil
	case name == "apt-get" && args[0] == "install":
		if f.missing {
			return "E: Version '0.3.0' for 'ngmym-lite' was not found\n", errors.New("exit status 100")
		}
		if f.failWith != "" {
			return f.failWith, errors.New("exit status 100")
		}
		f.installed = "v0.3.0"
		if f.setupFail {
			return "Setting up ngmym-lite (0.3.0) ...\nFAILED: verify: nginx could not deliver a log line to ngmym\nngmym: setting up the new version failed (see above).\n", nil
		}
		return "Setting up ngmym-lite (0.3.0) ...\n", nil
	case name == PackagedPath:
		return "ngmym " + f.installed + "\n", nil
	}
	return "", nil
}

func TestRunApt(t *testing.T) {
	github(t, "v0.3.0", false)
	dir := t.TempDir()
	src := filepath.Join(dir, "sources")
	os.MkdirAll(src, 0o755)
	os.WriteFile(filepath.Join(src, "other.list"), []byte("deb http://deb.debian.org/debian bookworm main\n"), 0o644)
	os.WriteFile(filepath.Join(src, "ngmym.list"), []byte("deb [signed-by=/etc/apt/keyrings/ngmym.asc] https://mycollablab.github.io/ngmym/apt stable main\n"), 0o644)
	oldPackaged, oldRun, oldSrc, oldNginx := packaged, runCmd, aptSources, nginxUpgrade
	t.Cleanup(func() { packaged, runCmd, aptSources, nginxUpgrade = oldPackaged, oldRun, oldSrc, oldNginx })
	packaged, aptSources = func() bool { return true }, src
	nginxCalls := 0
	nginxUpgrade = func(context.Context, string, func(string, ...any)) (string, error) {
		nginxCalls++
		return "nginx 1.24.0 → 1.26.2", nil
	}
	ctx := context.Background()

	f := &fakeApt{installed: "v0.2.0"}
	runCmd = f.run
	if err := Run(ctx, Options{Channel: Edge, Current: "v0.2.0", DataDir: dir}); !errors.Is(err, ErrPackagedEdge) {
		t.Fatalf("edge on an apt installation: %v", err)
	}
	if err := Run(ctx, Options{Channel: Stable, Current: "v0.2.0", DataDir: dir}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"apt-get update -q -o DPkg::Lock::Timeout=120 -o Dir::Etc::sourcelist=" + filepath.Join(src, "ngmym.list") + " -o Dir::Etc::sourceparts=-",
		"DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get install -y -q --only-upgrade",
		"ngmym-lite=0.3.0",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if st, _ := ReadStatus(dir); st.State != "done" || st.To != "v0.3.0" || st.Nginx != "nginx 1.24.0 → 1.26.2" || nginxCalls != 1 {
		t.Errorf("status: %+v (nginx upgrades: %d)", st, nginxCalls)
	}
	// nginx failing does not undo or fail the ngmym upgrade.
	nginxUpgrade = func(context.Context, string, func(string, ...any)) (string, error) {
		return "", errors.New("the new nginx refuses the configuration")
	}
	f = &fakeApt{installed: "v0.2.0"}
	runCmd = f.run
	if err := Run(ctx, Options{Channel: Stable, Current: "v0.2.0", DataDir: dir}); err != nil {
		t.Fatal(err)
	}
	if st, _ := ReadStatus(dir); st.State != "done" || !strings.Contains(st.Warning, "refuses the configuration") {
		t.Errorf("status after an nginx failure: %+v", st)
	}
	// The package's own setup failing is reported, though apt succeeded.
	f = &fakeApt{installed: "v0.2.0", setupFail: true}
	runCmd = f.run
	if err := Run(ctx, Options{Channel: Stable, Current: "v0.2.0", DataDir: dir}); err != nil {
		t.Fatal(err)
	}
	if st, _ := ReadStatus(dir); st.State != "done" || !strings.Contains(st.Warning, "setting it up failed (FAILED: verify:") || !strings.Contains(st.Warning, "nginx was not") {
		t.Errorf("status after a failed setup: %+v", st)
	}
	nginxCalls = 0

	// Not in the repository yet: a clear message, nothing changed.
	f = &fakeApt{installed: "v0.2.0", missing: true}
	runCmd = f.run
	err := Run(ctx, Options{Channel: Stable, Current: "v0.2.0", DataDir: dir})
	if err == nil || !strings.Contains(err.Error(), "does not offer v0.3.0 yet") {
		t.Fatalf("missing version: %v", err)
	}
	if nginxCalls != 0 {
		t.Fatal("nginx was upgraded although ngmym was not")
	}
	// apt fails otherwise: its output is reported.
	f = &fakeApt{installed: "v0.2.0", failWith: "E: dpkg was interrupted"}
	runCmd = f.run
	if err := Run(ctx, Options{Channel: Stable, Current: "v0.2.0", DataDir: dir}); err == nil || !strings.Contains(err.Error(), "dpkg was interrupted") {
		t.Fatalf("apt failure: %v", err)
	}
	if st, _ := ReadStatus(dir); st.State != "failed" {
		t.Errorf("status after a failure: %+v", st)
	}
	// Already current: apt is not touched.
	f = &fakeApt{installed: "v0.3.0"}
	runCmd = f.run
	if err := Run(ctx, Options{Channel: Stable, Current: "v0.3.0", DataDir: dir}); err != nil || len(f.calls) != 0 {
		t.Fatalf("already current: %v %v", err, f.calls)
	}
}

func TestUpgradeNginx(t *testing.T) {
	oldRun, oldLook, oldHas := runCmd, lookNginx, hasCmd
	t.Cleanup(func() { runCmd, lookNginx, hasCmd = oldRun, oldLook, oldHas })
	lookNginx = func(string) (string, error) { return "/usr/sbin/nginx", nil }
	hasCmd = func(string) bool { return true }
	ctx := context.Background()

	var calls []string
	owned, version, active := true, "1.24.0-2ubuntu7.21", "inactive"
	runCmd = func(_ context.Context, env []string, name string, args ...string) (string, error) {
		call := name + " " + strings.Join(args, " ")
		calls = append(calls, call)
		switch {
		case call == "dpkg-query -S /usr/sbin/nginx":
			if !owned {
				return "dpkg-query: no path found", errors.New("exit status 1")
			}
			return "nginx-core: /usr/sbin/nginx", nil
		case call == "dpkg-query -W -f ${Version} nginx-core":
			return version, nil
		case strings.HasPrefix(call, "dpkg-query -W"):
			return "nginx ii\nnginx-common ii\nnginx-doc un\nlibnginx-mod-stream ii\nnginx;evil ii\n", nil
		case strings.HasPrefix(call, "apt-get install"):
			version = "1.24.0-2ubuntu7.23"
		case call == "systemctl is-active nginx":
			return active + "\n", nil
		}
		return "", nil
	}
	note, err := upgradeNginx(ctx, "nginx", func(string, ...any) {})
	if err != nil || note != "nginx 1.24.0-2ubuntu7.21 → 1.24.0-2ubuntu7.23" {
		t.Fatalf("got %q %v", note, err)
	}
	all := strings.Join(calls, "\n")
	if !strings.Contains(all, "--only-upgrade") || !strings.Contains(all, "--force-confold nginx nginx-common libnginx-mod-stream") ||
		strings.Contains(all, "nginx-doc") || strings.Contains(all, "evil") {
		t.Errorf("calls:\n%s", all)
	}
	if !strings.Contains(all, "/usr/sbin/nginx -t") || !strings.Contains(all, "systemctl start nginx") {
		t.Errorf("nginx was not checked and started again:\n%s", all)
	}

	// An nginx that dpkg does not own is left alone.
	calls, owned = nil, false
	note, err = upgradeNginx(ctx, "nginx", func(string, ...any) {})
	if err != nil || !strings.Contains(note, "not installed from a package") || strings.Contains(strings.Join(calls, "\n"), "apt-get") {
		t.Fatalf("unowned nginx: %q %v %v", note, err, calls)
	}
}
