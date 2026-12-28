package install

import (
	"bytes"
	"context"
	"errors"
	"github.com/mycollablab/ngmym/internal/analytics"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx/conftok"
)

const mainConf = `user www-data;
events { worker_connections 768; }
http {
    # tricky: a } in a comment and "}" in a string
    log_format x '{"a":"$b"}';
    server { listen 80; location / { return 200 "}"; } }
}
stream { }
`

func TestEditMainConfAndRemove(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.conf")
	os.WriteFile(path, []byte(mainConf), 0o644)
	dataDir := filepath.Join(dir, "data")
	os.MkdirAll(dataDir, 0o700)
	m, _ := loadManifest(dataDir)
	in := &installer{ctx: context.Background(), opt: Options{Out: io.Discard}, f: Facts{ConfPath: path}, m: m}

	include := "include /etc/nginx/ngmym/live/http.conf;"
	if err := in.editMainConf(include); err != nil {
		t.Fatal(err)
	}
	edited, _ := os.ReadFile(path)

	// The include must sit inside the http block, as its last statement,
	// and the file must still parse.
	dirs, err := conftok.Parse(string(edited))
	if err != nil {
		t.Fatalf("edited file does not parse: %v\n%s", err, edited)
	}
	http := conftok.Find(dirs, "http")[0]
	last := http.Block[len(http.Block)-1]
	if last.Name != "include" || last.Args[0] != "/etc/nginx/ngmym/live/http.conf" {
		t.Errorf("include is not the last statement of http: %+v\n%s", last, edited)
	}
	if len(conftok.Find(dirs, "include")) != 0 || len(conftok.Find(dirs, "stream")) != 1 {
		t.Errorf("include leaked outside http:\n%s", edited)
	}

	// Running again finds the markers and changes nothing.
	if err := in.editMainConf(include); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(path)
	if !bytes.Equal(edited, again) || bytes.Count(again, []byte(markerBegin)) != 1 {
		t.Error("a second edit changed the file")
	}
	if len(m.Entries) != 1 || m.Entries[0].Kind != "edit" || !fileExists(m.Entries[0].Backup) {
		t.Fatalf("manifest: %+v", m.Entries)
	}
	backup, _ := os.ReadFile(m.Entries[0].Backup)
	if string(backup) != mainConf {
		t.Error("backup differs from the original")
	}

	// Undo removes exactly our block, even if the file changed since.
	os.WriteFile(path, append(again, []byte("# added later by the admin\n")...), 0o644)
	undoEntries(context.Background(), m, 0, "", false, io.Discard)
	restored, _ := os.ReadFile(path)
	if string(restored) != mainConf+"# added later by the admin\n" {
		t.Errorf("after undo:\n%s", restored)
	}
	if fileExists(m.Entries[0].Backup) {
		t.Error("backup not cleaned up")
	}
}

func TestEditRefusesWhenHTTPBlockIsElsewhere(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.conf")
	os.WriteFile(path, []byte("events {}\ninclude /etc/nginx/http-part.conf;\n"), 0o644)
	m, _ := loadManifest(dir)
	in := &installer{ctx: context.Background(), opt: Options{Out: io.Discard}, f: Facts{ConfPath: path}, m: m}
	err := in.editMainConf("include /x;")
	if err == nil || !strings.Contains(err.Error(), "by hand") {
		t.Errorf("expected a refusal that tells the admin what to add, got %v", err)
	}
	if got, _ := os.ReadFile(path); !strings.HasPrefix(string(got), "events {}") || len(m.Entries) != 0 {
		t.Error("the file or manifest was touched")
	}
}

func TestManifestUndoKeepsForeignFilesAndData(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ngmym") // entries must be named after ngmym (ownEntry)
	dataDir := filepath.Join(dir, "data")
	os.MkdirAll(dataDir, 0o700)
	m, _ := loadManifest(dataDir)
	in := &installer{ctx: context.Background(), opt: Options{Out: io.Discard}, m: m}

	// A file that existed before is rewritten but never recorded, so undo
	// leaves it alone.
	foreign := filepath.Join(dir, "foreign.conf")
	os.WriteFile(foreign, []byte("old"), 0o644)
	if err := in.writeNew(foreign, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	ours := filepath.Join(dir, "ours.conf")
	in.writeNew(ours, []byte("x"), 0o640)
	in.writeNew(ours, []byte("x"), 0o640) // idempotent: recorded once
	conf := filepath.Join(dir, "a", "b", "conf")
	if err := in.mkdir(conf, 0o750); err != nil {
		t.Fatal(err)
	}
	in.m.add(Entry{Kind: "dir", Path: dataDir})
	os.WriteFile(filepath.Join(dataDir, "config.db"), []byte("precious"), 0o600)
	if len(m.Entries) != 3 {
		t.Fatalf("manifest entries: %+v", m.Entries)
	}

	// The manifest survives a reload from disk.
	m2, err := loadManifest(dataDir)
	if err != nil || len(m2.Entries) != 3 {
		t.Fatalf("reloaded manifest: %+v %v", m2, err)
	}
	os.Remove(filepath.Join(dir, "a", "b", "conf")) // empty leaf, as after a purge of its content
	kept := undoEntries(context.Background(), m2, 0, "", false, io.Discard)
	if !fileExists(foreign) || fileExists(ours) {
		t.Error("undo removed a foreign file or kept one of ours")
	}
	if !fileExists(filepath.Join(dataDir, "config.db")) || len(kept) == 0 {
		t.Errorf("data must be kept without purge; kept=%v", kept)
	}
}

func TestSmallHelpers(t *testing.T) {
	for _, tc := range []struct {
		have, want string
		ok         bool
	}{{"1.24.0", "1.22.0", true}, {"1.22.0", "1.22.0", true}, {"1.21.6", "1.22.0", false}, {"1.25.1", "1.25.1", true},
		{"1.25.0", "1.25.1", false}, {"2.0.0", "1.25.1", true}, {"1.9.15", "1.22.0", false}} {
		if got := versionAtLeast(tc.have, tc.want); got != tc.ok {
			t.Errorf("versionAtLeast(%s, %s) = %v", tc.have, tc.want, got)
		}
	}
	for args, want := range map[string]bool{
		"80 default_server": true, "[::]:80 default_server": true, "0.0.0.0:80 default_server reuseport": true,
		"80": false, "443 ssl default_server": false, "8080 default_server": false, "127.0.0.1:8080 default_server": false,
	} {
		if got := isDefault80(strings.Fields(args)); got != want {
			t.Errorf("isDefault80(%q) = %v", args, got)
		}
	}
	if !containsKey([]string{"net.core.rmem_max = 1"}, "net.core.rmem_max=16777216") || containsKey([]string{"a = 1"}, "b = 2") {
		t.Error("containsKey")
	}
	src := []byte("a;\n    " + markerBegin + "\n    include x;\n    " + markerEnd + "\nb;\n")
	if out, ok := removeMarkerBlock(src); !ok || string(out) != "a;\nb;\n" {
		t.Errorf("removeMarkerBlock: %q", out)
	}
	if _, ok := removeMarkerBlock([]byte("nothing here")); ok {
		t.Error("removeMarkerBlock found a block in a file without one")
	}
	if p := randomPassword(); len(p) != 20 || p == randomPassword() {
		t.Error("randomPassword")
	}
}

func TestUnitTemplate(t *testing.T) {
	tmpl := template.Must(template.ParseFS(templateFS, "templates/ngmym.service.tmpl"))
	render := func(sandbox bool, user string) string {
		var b bytes.Buffer
		if err := tmpl.Execute(&b, map[string]any{"User": user, "Group": user, "Binary": binaryPath, "Config": configPath,
			"Sandbox": sandbox, "ConfDir": "/etc/nginx/ngmym", "DataDir": "/var/lib/ngmym", "LogDir": "/var/log/nginx"}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	unit := render(false, "ngmym")
	for _, want := range []string{"User=ngmym", "ExecStart=/usr/local/bin/ngmym serve --config /etc/ngmym/ngmym.yaml", "RuntimeDirectory=ngmym", "WantedBy=multi-user.target"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	// sudo cannot work under NoNewPrivileges, so it must be absent here.
	if strings.Contains(unit, "NoNewPrivileges") || strings.Contains(unit, "ProtectSystem") {
		t.Errorf("the dedicated-user unit must not sandbox:\n%s", unit)
	}
	if root := render(true, "root"); !strings.Contains(root, "NoNewPrivileges=yes") || !strings.Contains(root, "ReadWritePaths=/etc/nginx/ngmym /var/lib/ngmym") {
		t.Errorf("root unit lacks hardening:\n%s", root)
	}
}

// TestPreflightAgainstSystemNginx reads the real nginx on this machine. It is
// skipped where nginx is missing or its configuration needs root to read.
func TestPreflightAgainstSystemNginx(t *testing.T) {
	bin, err := FindNginx("")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	f, err := Preflight(context.Background(), bin, "", "/etc/nginx/ngmym")
	if err != nil {
		t.Skipf("cannot inspect the system nginx without root: %v", strings.SplitN(err.Error(), "\n", 2)[0])
	}
	if f.NginxVersion == "" || f.ConfPath == "" || f.WorkerUser == "" || f.WorkerGroup == "" || !f.Modules["http_ssl"] {
		t.Errorf("incomplete facts: %+v", f)
	}
	t.Logf("nginx %s, conf %s, worker %s:%s, conf.d %q, default_server %q, hooked %v, container %q",
		f.NginxVersion, f.ConfPath, f.WorkerUser, f.WorkerGroup, f.ConfDDir, f.DefaultServer, f.Hooked, f.Container)
}

func wizardInstaller(t *testing.T, answers string, o Options) (*installer, *strings.Builder) {
	t.Helper()
	var out strings.Builder
	o.In, o.Out = strings.NewReader(answers), &out
	if o.DataDir == "" {
		o.DataDir = t.TempDir()
	}
	if o.Listen == "" {
		o.Listen = "127.0.0.1:8181"
	}
	// Not this machine's /etc/ngmym/ngmym.yaml: a re-run reads its choices from there.
	real := configPath
	configPath = filepath.Join(t.TempDir(), "ngmym.yaml")
	t.Cleanup(func() { configPath = real })
	in := &installer{ctx: context.Background(), opt: o, f: Facts{ListenPorts: map[int]bool{80: true, 443: true}, DefaultServers: map[int]string{}}}
	in.reader = newReader(in.opt)
	return in, &out
}

func TestWizard(t *testing.T) {
	// Accept the defaults for name and port, then an account. A wrong
	// email and a mismatched password are asked again.
	in, out := wizardInstaller(t, "ngmym.example.com\n\nnot-an-email\nadmin@example.com\nshort\na long password\ndifferent password\na long password\na long password\n", Options{Analytics: "yes"})
	if err := in.wizard(); err != nil {
		t.Fatalf("wizard: %v\n%s", err, out)
	}
	if in.opt.FQDN != "ngmym.example.com" || in.opt.Port != 443 || in.opt.AdminEmail != "admin@example.com" ||
		in.opt.AdminPassword != "a long password" || !in.createAdmin || in.generated || !in.adminDefault {
		t.Errorf("answers: %+v createAdmin=%v", in.opt, in.createAdmin)
	}
	for _, want := range []string{"Server name (FQDN)", "HTTPS port [443]", "not a valid email", "at least 10 characters", "The two passwords differ"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the wizard never said %q", want)
		}
	}
	if strings.Contains(out.String(), "a long password") {
		t.Error("the wizard echoed the password")
	}

	// Bad ports are explained and asked again; an address works as the name.
	in, out = wizardInstaller(t, "192.0.2.10\nabc\n192.0.2.10\n80\n192.0.2.10\n8181\n192.0.2.10\n443\nadmin@example.com\na long password\na long password\n", Options{Analytics: "yes"})
	if err := in.wizard(); err != nil {
		t.Fatalf("wizard: %v\n%s", err, out)
	}
	if in.opt.FQDN != "192.0.2.10" || in.opt.Port != 443 {
		t.Errorf("name %q port %d", in.opt.FQDN, in.opt.Port)
	}
	for _, want := range []string{`"abc" is not a port number`, "port 80 is taken by plain HTTP", "port 8181 is taken by ngmym's internal listener"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the wizard never said %q:\n%s", want, out)
		}
	}

	// Input that ends early is an error, not a silent default.
	in, _ = wizardInstaller(t, "ngmym.example.com\n", Options{})
	if err := in.wizard(); err == nil {
		t.Error("the wizard accepted input that ended before the questions did")
	}

	// --yes asks nothing. With an email it makes an account and generates
	// the password, unless one is supplied; without, no account.
	in, out = wizardInstaller(t, "", Options{Yes: true, FQDN: "ngmym.example.com", Port: 8443, AdminEmail: "admin@example.com"})
	if err := in.wizard(); err != nil || !in.createAdmin || !in.generated || len(in.opt.AdminPassword) < 16 || out.Len() != 0 {
		t.Errorf("--yes with an email: err=%v createAdmin=%v generated=%v output=%q", err, in.createAdmin, in.generated, out)
	}
	in, _ = wizardInstaller(t, "", Options{Yes: true, FQDN: "ngmym.example.com", AdminEmail: "admin@example.com", AdminPassword: "given by environment"})
	if err := in.wizard(); err != nil || in.generated || in.opt.AdminPassword != "given by environment" || in.opt.Port != 443 {
		t.Errorf("--yes with a password: %v %+v", err, in.opt)
	}
	in, _ = wizardInstaller(t, "", Options{Yes: true, FQDN: "ngmym.example.com"})
	if err := in.wizard(); err != nil || in.createAdmin {
		t.Errorf("--yes without an email: err=%v createAdmin=%v", err, in.createAdmin)
	}
	in, _ = wizardInstaller(t, "", Options{Yes: true, FQDN: "not a name!", Port: 443})
	if err := in.wizard(); err == nil {
		t.Error("--yes accepted an invalid name")
	}

	// Another server already declares the default for the port: the admin
	// interface must not claim it too (nginx would refuse the configuration).
	in, _ = wizardInstaller(t, "", Options{Yes: true, FQDN: "ngmym.example.com", Port: 443})
	in.f.DefaultServers[443] = "/etc/nginx/sites-enabled/shop"
	if err := in.wizard(); err != nil || in.adminDefault {
		t.Errorf("default server already taken: err=%v adminDefault=%v", err, in.adminDefault)
	}
}

func TestListenPort(t *testing.T) {
	for args, want := range map[string]struct {
		port int
		def  bool
	}{
		"80":                              {80, false},
		"443 ssl default_server":          {443, true},
		"[::]:443 ssl":                    {443, false},
		"0.0.0.0:8443 ssl default":        {8443, true},
		"127.0.0.1":                       {80, false},
		"unix:/run/x.sock default_server": {0, false},
		"localhost:8080":                  {8080, false},
	} {
		if port, def := listenPort(strings.Fields(args)); port != want.port || def != want.def {
			t.Errorf("listenPort(%q) = %d, %v; want %d, %v", args, port, def, want.port, want.def)
		}
	}
}

func TestMergeDetectedKeepsEdits(t *testing.T) {
	// What the installer wrote last time, what the file holds now (the owner
	// changed listen and the HTTPS port and added log_level), and what the
	// installer detects today (the stream module arrived, a new key exists).
	last := map[string]any{"listen": "127.0.0.1:8181", "nginx": map[string]any{"https_port": 443, "streams": false, "bin": "/usr/sbin/nginx"}}
	existing := map[string]any{"listen": "127.0.0.1:9000", "log_level": "debug", "nginx": map[string]any{"https_port": 8443, "streams": false, "bin": "/usr/sbin/nginx"}}
	detected := map[string]any{"listen": "127.0.0.1:8181", "socket_group": "www-data", "nginx": map[string]any{"https_port": 443, "streams": true, "bin": "/usr/sbin/nginx"}}
	if !mergeDetected(existing, detected, last) {
		t.Fatal("nothing changed")
	}
	n := existing["nginx"].(map[string]any)
	if existing["listen"] != "127.0.0.1:9000" || existing["log_level"] != "debug" || n["https_port"] != 8443 {
		t.Errorf("edited settings were replaced: %v", existing)
	}
	if existing["socket_group"] != "www-data" || n["streams"] != true {
		t.Errorf("a new setting or a changed detection was not taken over: %v", existing)
	}
	if mergeDetected(existing, detected, detected) {
		t.Error("a second run changed something")
	}
	// Without a record of the last run nothing is overwritten.
	old := map[string]any{"nginx": map[string]any{"streams": false}}
	if mergeDetected(old, detected, nil); old["nginx"].(map[string]any)["streams"] != false {
		t.Error("a setting was overwritten without knowing whether it was edited")
	}
}

// The wizard's question about analytics, and everything that answers it
// without asking.
func TestWizardAnalytics(t *testing.T) {
	account := "admin@example.com\na long password\na long password\n"
	site := "ngmym.example.com\n\n"
	if !analytics.Available {
		in, out := wizardInstaller(t, site+account, Options{Analytics: "yes"})
		if err := in.wizard(); err != nil || in.analytics || !strings.Contains(out.String(), "does not include analytics") {
			t.Fatalf("a build without analytics: err=%v analytics=%v\n%s", err, in.analytics, out)
		}
		return
	}
	// Asked, default yes; "maybe" is asked again; "no" switches it off.
	in, out := wizardInstaller(t, site+"\n"+account, Options{})
	if err := in.wizard(); err != nil || !in.analytics || !strings.Contains(out.String(), "Record traffic analytics?") {
		t.Fatalf("default answer: err=%v analytics=%v\n%s", err, in.analytics, out)
	}
	in, out = wizardInstaller(t, site+"maybe\nno\n"+account, Options{})
	if err := in.wizard(); err != nil || in.analytics || !strings.Contains(out.String(), "Please answer yes or no") {
		t.Fatalf("answering no: err=%v analytics=%v\n%s", err, in.analytics, out)
	}
	if cfg := in.configFile()["analytics"].(map[string]any); cfg["disable"] != true {
		t.Errorf("the choice is not written to the configuration: %v", cfg)
	}
	if !in.params().NoAnalytics {
		t.Error("nginx would still be told to log to ngmym")
	}
	// A flag answers it; nothing is asked.
	in, out = wizardInstaller(t, site+account, Options{Analytics: "no"})
	if err := in.wizard(); err != nil || in.analytics || strings.Contains(out.String(), "Record traffic analytics?") {
		t.Fatalf("--analytics no: err=%v analytics=%v\n%s", err, in.analytics, out)
	}
	in, _ = wizardInstaller(t, "", Options{Yes: true, FQDN: "ngmym.example.com", Analytics: "sometimes"})
	if err := in.wizard(); err == nil {
		t.Error("--analytics sometimes was accepted")
	}
	// --yes without a flag: on.
	in, _ = wizardInstaller(t, "", Options{Yes: true, FQDN: "ngmym.example.com"})
	if err := in.wizard(); err != nil || !in.analytics {
		t.Errorf("--yes: err=%v analytics=%v", err, in.analytics)
	}
	// A re-run keeps what the configuration file says, without asking.
	in, out = wizardInstaller(t, site+account, Options{})
	os.WriteFile(configPath, []byte("analytics:\n  disable: true\n"), 0o644)
	if err := in.wizard(); err != nil || in.analytics || strings.Contains(out.String(), "Record traffic analytics?") {
		t.Fatalf("re-run over a file with analytics off: err=%v analytics=%v\n%s", err, in.analytics, out)
	}
	// A CPU that cannot run the analytics database: off, whatever was asked for.
	t.Setenv("NGMYM_ASSUME_NO_AVX", "1")
	in, out = wizardInstaller(t, site+account, Options{Analytics: "yes"})
	if err := in.wizard(); err != nil || in.analytics || !strings.Contains(out.String(), "AVX") {
		t.Fatalf("no AVX: err=%v analytics=%v\n%s", err, in.analytics, out)
	}
}

// The pre-checks: what is reported, what stops the installation, and what
// gets installed when that is agreed to. Nothing real is installed here.
func TestPrecheck(t *testing.T) {
	type world struct {
		nginx, stream bool // installed
		dynamic       bool // nginx can load a stream module from a package
		pm            *pkgManager
		installed     [][]string
	}
	run := func(w *world, answers string, o Options) (error, string) {
		t.Helper()
		realFind, realPre, realPM, realRun := findNginx, preflight, findPkgManager, runPkgInstall
		t.Cleanup(func() { findNginx, preflight, findPkgManager, runPkgInstall = realFind, realPre, realPM, realRun })
		findNginx = func(string) (string, error) {
			if !w.nginx {
				return "", errors.New("nginx not found")
			}
			return "/usr/sbin/nginx", nil
		}
		preflight = func(context.Context, string, string, string) (Facts, error) {
			return Facts{NginxBin: "/usr/sbin/nginx", NginxVersion: "1.24.0", StreamModule: w.stream, StreamDynamic: w.dynamic}, nil
		}
		findPkgManager = func() *pkgManager { return w.pm }
		runPkgInstall = func(_ *installer, _ *pkgManager, pkgs []string) error {
			w.installed = append(w.installed, pkgs)
			for _, p := range pkgs {
				w.nginx = w.nginx || p == "nginx"
				w.stream = w.stream || strings.Contains(p, "stream")
			}
			return nil
		}
		var out strings.Builder
		o.In, o.Out = strings.NewReader(answers), &out
		in := &installer{ctx: context.Background(), opt: o}
		in.reader = newReader(in.opt)
		return in.precheck(), out.String()
	}
	apt := &pkgManagers[0]

	// Everything there: nothing to do, and it says so.
	err, out := run(&world{nginx: true, stream: true, dynamic: true, pm: apt}, "", Options{Yes: true})
	if err != nil || !strings.Contains(out, "nginx stream module") || !strings.Contains(out, "analytics") || strings.Contains(out, "missing") {
		t.Fatalf("all present: %v\n%s", err, out)
	}

	// The stream module is missing: unattended, the installer stops and names the command.
	w := &world{nginx: true, dynamic: true, pm: apt}
	err, out = run(w, "", Options{Yes: true})
	if err == nil || !strings.Contains(err.Error(), "sudo apt-get install -y libnginx-mod-stream") || !strings.Contains(err.Error(), "--without-streams") || len(w.installed) != 0 {
		t.Fatalf("stream module missing with --yes: %v, installed %v\n%s", err, w.installed, out)
	}
	// Asked, and declined: the same stop. Nothing is installed.
	w = &world{nginx: true, dynamic: true, pm: apt}
	if err, _ = run(w, "n\n", Options{}); err == nil || len(w.installed) != 0 {
		t.Fatalf("declined: %v, installed %v", err, w.installed)
	}
	// Asked with nobody to answer (no terminal): not installed on a guess.
	w = &world{nginx: true, dynamic: true, pm: apt}
	if err, _ = run(w, "", Options{}); err == nil || len(w.installed) != 0 {
		t.Fatalf("no answer: %v, installed %v", err, w.installed)
	}
	// Asked, Enter: it is installed, and the installation goes on.
	w = &world{nginx: true, dynamic: true, pm: apt}
	err, out = run(w, "\n", Options{})
	if err != nil || len(w.installed) != 1 || len(w.installed[0]) != 1 || w.installed[0][0] != "libnginx-mod-stream" || !strings.Contains(out, "Install now? This runs: apt-get install -y libnginx-mod-stream") {
		t.Fatalf("accepted: %v, installed %v\n%s", err, w.installed, out)
	}
	// Going on without it is a choice one can make.
	w = &world{nginx: true, dynamic: true, pm: apt}
	if err, out = run(w, "", Options{Yes: true, WithoutStreams: true}); err != nil || len(w.installed) != 0 || !strings.Contains(out, "going on without") {
		t.Fatalf("--without-streams: %v\n%s", err, out)
	}
	// An nginx built without the module cannot be helped by a package: reported, not a stop.
	w = &world{nginx: true, pm: apt}
	if err, out = run(w, "", Options{Yes: true}); err != nil || !strings.Contains(out, "built without it") {
		t.Fatalf("nginx without stream support: %v\n%s", err, out)
	}

	// nginx itself is missing: both are asked for; --install-missing installs both.
	w = &world{dynamic: true, pm: apt}
	if err, _ = run(w, "", Options{Yes: true}); err == nil || !strings.Contains(err.Error(), "apt-get install -y nginx libnginx-mod-stream") {
		t.Fatalf("nginx missing with --yes: %v", err)
	}
	w = &world{dynamic: true, pm: apt}
	if err, out = run(w, "", Options{Yes: true, InstallMissing: true}); err != nil || len(w.installed) != 1 || strings.Join(w.installed[0], " ") != "nginx libnginx-mod-stream" {
		t.Fatalf("--install-missing: %v, installed %v\n%s", err, w.installed, out)
	}
	// Another distribution's package names.
	w = &world{dynamic: true, pm: &pkgManagers[1]}
	if err, _ = run(w, "", Options{Yes: true}); err == nil || !strings.Contains(err.Error(), "dnf install -y nginx nginx-mod-stream") {
		t.Fatalf("dnf: %v", err)
	}
	// No package manager we know: it says what to install, and installs nothing.
	w = &world{dynamic: true}
	if err, _ = run(w, "\n", Options{InstallMissing: true}); err == nil || !strings.Contains(err.Error(), "no supported package manager") || len(w.installed) != 0 {
		t.Fatalf("no package manager: %v", err)
	}
	// A dry run changes nothing either way.
	w = &world{nginx: true, dynamic: true, pm: apt}
	if err, out = run(w, "", Options{DryRun: true, InstallMissing: true}); err != nil || len(w.installed) != 0 || !strings.Contains(out, "would have to be installed first") {
		t.Fatalf("dry run: %v, installed %v\n%s", err, w.installed, out)
	}
}

// Ctrl+C while the wizard waits for an answer ends it, at any question.
func TestWizardCanBeInterrupted(t *testing.T) {
	for name, typed := range map[string]string{
		"at the first question":     "",
		"at the analytics question": "ngmymym.example.com\n\n",
		"at the email":              "ngmymym.example.com\n\nyes\n",
		"at the password":           "ngmymym.example.com\n\nyes\nadmin@example.com\n",
	} {
		// Input that never ends: after what was "typed", the read blocks, as
		// it does on a terminal nobody is typing at.
		pr, pw := io.Pipe()
		t.Cleanup(func() { pw.Close() })
		go pw.Write([]byte(typed))
		ctx, cancel := context.WithCancel(context.Background())
		real := configPath
		configPath = filepath.Join(t.TempDir(), "ngmym.yaml")
		var out strings.Builder
		in := &installer{ctx: ctx, opt: Options{In: pr, Out: &out, DataDir: t.TempDir(), Listen: "127.0.0.1:8181"},
			f: Facts{ListenPorts: map[int]bool{80: true, 443: true}, DefaultServers: map[int]string{}}}
		in.reader = newReader(in.opt)
		done := make(chan error, 1)
		go func() { done <- in.wizard() }()
		time.Sleep(150 * time.Millisecond) // let it reach the question it will block on
		select {
		case err := <-done:
			t.Fatalf("%s: the wizard returned before it was interrupted: %v", name, err)
		default:
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, ErrCancelled) {
				t.Errorf("%s: %v, want ErrCancelled", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: the wizard ignored the interruption", name)
		}
		configPath = real
	}
}

// With the apt package, apt upgrades ngmym: the sudo rule allows only the
// packaged helper on the stable channel (which runs apt), and an old copy in
// /usr/local/bin that the manifest records is dropped from it (the rollback
// index follows).
func TestPackagedInstall(t *testing.T) {
	in := &installer{ctx: context.Background(), f: Facts{Systemd: true, NginxBin: "/usr/sbin/nginx"}, packaged: true, bin: "/usr/bin/ngmym"}
	var upgrades []string
	for _, c := range in.sudoCommands() {
		if strings.Contains(c, "upgrade") {
			upgrades = append(upgrades, c)
		}
	}
	if len(upgrades) != 1 || upgrades[0] != "/usr/bin/ngmym upgrade --detached stable" {
		t.Errorf("packaged sudo rule upgrade commands: %q", upgrades)
	}
	in.packaged = false
	found := false
	for _, c := range in.sudoCommands() {
		found = found || strings.Contains(c, "upgrade")
	}
	if !found {
		t.Error("unpackaged sudo rule lacks the upgrade helper")
	}

	dir := t.TempDir()
	m, err := loadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	m.add(Entry{Kind: "dir", Path: dir})
	m.add(Entry{Kind: "file", Path: binaryPath})
	m.add(Entry{Kind: "unit", Path: "/nonexistent/ngmym.service"})
	in = &installer{opt: Options{Out: io.Discard}, m: m, start: 3, packaged: true, bin: "/usr/bin/ngmym"}
	if os.Geteuid() == 0 {
		t.Skip("would remove the real " + binaryPath)
	}
	if err := in.dropUnpackagedBinary(); err != nil {
		t.Fatal(err)
	}
	if len(in.m.Entries) != 2 || in.start != 2 {
		t.Fatalf("entries %+v, start %d", in.m.Entries, in.start)
	}
	for _, e := range in.m.Entries {
		if e.Path == binaryPath {
			t.Error("binary entry kept")
		}
	}
}

// The manifest is in a directory the service account owns: entries that do
// not look like the installer's own are ignored, so a tampered file cannot
// make root delete other files or users.
func TestManifestDropsForeignEntries(t *testing.T) {
	for e, want := range map[Entry]bool{
		{Kind: "file", Path: "/etc/sudoers.d/ngmym"}:                                               true,
		{Kind: "dir", Path: "/var/lib/ngmym"}:                                                      true,
		{Kind: "unit", Path: "/etc/systemd/system/ngmym.service"}:                                  true,
		{Kind: "user", Extra: "ngmym"}:                                                             true,
		{Kind: "group_member", Extra: "ngmym:www-data"}:                                            true,
		{Kind: "edit", Path: "/etc/nginx/nginx.conf", Backup: "/etc/nginx/nginx.conf.ngmym-bak-x"}: true,
		{Kind: "file", Path: "/etc/shadow"}:                                                        false,
		{Kind: "dir", Path: "/"}:                                                                   false,
		{Kind: "file", Path: "/etc/ngmym/../shadow"}:                                               false,
		{Kind: "user", Extra: "root"}:                                                              false,
		{Kind: "group_member", Extra: "alice:sudo"}:                                                false,
		{Kind: "edit", Path: "/etc/nginx/nginx.conf", Backup: "/etc/passwd"}:                       false,
		{Kind: "unit", Path: "/etc/systemd/system/sshd.service"}:                                   false,
	} {
		if got := ownEntry(e); got != want {
			t.Errorf("ownEntry(%+v) = %v, want %v", e, got, want)
		}
	}
	// Not read through a symlink.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "elsewhere.json"), []byte(`{"entries":[]}`), 0o600)
	os.Symlink(filepath.Join(dir, "elsewhere.json"), manifestPath(dir))
	if _, err := loadManifest(dir); err == nil {
		t.Error("a symlinked manifest was read")
	}
}
