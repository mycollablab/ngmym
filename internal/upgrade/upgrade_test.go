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
		case AssetName(false):
			w.Write(served)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	oldAPI, oldDL := apiBase, downloadBase
	apiBase, downloadBase = srv.URL, srv.URL
	t.Cleanup(func() { srv.Close(); apiBase, downloadBase = oldAPI, oldDL })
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
	for _, c := range SudoCommands() {
		if strings.ContainsAny(c, "*?[") || !strings.HasPrefix(c, BinaryPath+" upgrade --detached ") {
			t.Errorf("sudo command %q must name every argument", c)
		}
	}
}
