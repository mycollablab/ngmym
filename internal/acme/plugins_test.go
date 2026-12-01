package acme

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mycollablab/ngmym/internal/store"
)

func writePlugin(t *testing.T, dir, name, manifest string, mode os.FileMode) {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, name+".sh"), []byte("#!/bin/sh\nexit 0\n"), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(dir, name+".sh"), mode) // WriteFile is subject to the umask
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBuiltinPlugins(t *testing.T) {
	r := NewRegistry("")
	var types []string
	for _, p := range r.List() {
		types = append(types, p.Type)
	}
	if got := strings.Join(types, ","); got != "route53,webhook" {
		t.Fatalf("built-in plugins: %s", got)
	}

	// Route 53: the stored values reach lego's provider. Nothing is
	// contacted; constructing the provider only assembles the client.
	r53, _ := r.Get("route53")
	if _, err := r53.New(map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "secret", "hosted_zone_id": "Z1"}); err != nil {
		t.Errorf("route53 with keys: %v", err)
	}
	if _, err := r53.New(map[string]string{}); err != nil {
		t.Errorf("route53 with the host's credentials: %v", err)
	}
	if _, err := r53.New(map[string]string{"access_key_id": "AKIAEXAMPLE"}); err == nil {
		t.Error("route53 accepted half a key pair")
	}
	if err := r53.Validate(map[string]string{"api_token": "x"}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("unknown field: %v", err)
	}

	hook, _ := r.Get("webhook")
	if err := hook.Validate(map[string]string{}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("missing required endpoint: %v", err)
	}
	if _, err := hook.New(map[string]string{"endpoint": "https://hook.example/dns"}); err != nil {
		t.Errorf("webhook: %v", err)
	}
	for _, bad := range []string{"ftp://x", "hook.example", ""} {
		if _, err := hook.New(map[string]string{"endpoint": bad}); err == nil {
			t.Errorf("webhook accepted endpoint %q", bad)
		}
	}
	// The secret flag is what tells the UI to mask a field.
	secrets := 0
	for _, p := range r.List() {
		for _, f := range p.Fields {
			if f.Secret {
				secrets++
			}
		}
	}
	if secrets != 2 {
		t.Errorf("expected two secret fields across the built-ins, found %d", secrets)
	}
}

func TestExecPluginLoading(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dns")
	writePlugin(t, dir, "good", `{"type":"good","label":"Good","command":"good.sh","fields":[{"name":"api_token","label":"Token","secret":true,"required":true}]}`, 0o755)
	writePlugin(t, dir, "writable", `{"type":"writable","label":"W","command":"writable.sh"}`, 0o777)
	writePlugin(t, dir, "notexec", `{"type":"notexec","label":"N","command":"notexec.sh"}`, 0o644)
	writePlugin(t, dir, "escape", `{"type":"escape","label":"E","command":"../../bin/sh"}`, 0o755)
	writePlugin(t, dir, "clash", `{"type":"route53","label":"Fake Route 53","command":"clash.sh"}`, 0o755)
	writePlugin(t, dir, "badname", `{"type":"Bad Name","label":"B","command":"badname.sh"}`, 0o755)
	writePlugin(t, dir, "badfield", `{"type":"badfield","label":"B","command":"badfield.sh","fields":[{"name":"PATH","label":"x"}]}`, 0o755)
	writePlugin(t, dir, "unknownkey", `{"type":"unknownkey","label":"U","command":"unknownkey.sh","run_as_root":true}`, 0o755)
	os.WriteFile(filepath.Join(dir, "missing.json"), []byte(`{"type":"missing","label":"M","command":"nothere.sh"}`), 0o644)
	os.Symlink("/bin/sh", filepath.Join(dir, "link.sh"))
	os.WriteFile(filepath.Join(dir, "link.json"), []byte(`{"type":"link","label":"L","command":"link.sh"}`), 0o644)

	r := NewRegistry(root)
	if _, ok := r.Get("good"); !ok {
		t.Fatalf("the good plugin was not loaded; problems: %v", r.Problems())
	}
	if p, _ := r.Get("route53"); p.Source != "builtin" {
		t.Error("a plugin replaced the built-in route53")
	}
	problems := strings.Join(r.Problems(), "\n")
	for _, bad := range []string{"writable", "notexec", "escape", "badname", "badfield", "unknownkey", "missing", "link"} {
		if _, ok := r.Get(bad); ok {
			t.Errorf("plugin %q should have been refused", bad)
		}
		if !strings.Contains(problems, bad+".json") {
			t.Errorf("no problem reported for %s:\n%s", bad, problems)
		}
	}
	if !strings.Contains(problems, "already taken") {
		t.Errorf("the route53 clash was not reported:\n%s", problems)
	}

	good, _ := r.Get("good")
	if err := good.Validate(map[string]string{}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("required field of an exec plugin: %v", err)
	}
	if len(good.Fields) != 1 || !good.Fields[0].Secret || good.Source != "exec" {
		t.Errorf("manifest fields: %+v", good)
	}

	// A new plugin appears after Reload, without a restart.
	writePlugin(t, dir, "later", `{"type":"later","label":"Later","command":"later.sh"}`, 0o755)
	if _, ok := r.Get("later"); ok {
		t.Error("plugin visible before Reload")
	}
	r.Reload()
	if _, ok := r.Get("later"); !ok {
		t.Error("plugin not visible after Reload")
	}

	// A plugins directory others can write to is refused as a whole.
	os.Chmod(dir, 0o777)
	r.Reload()
	if _, ok := r.Get("good"); ok || len(r.Problems()) != 1 {
		t.Errorf("a world-writable plugins directory was accepted: %v", r.Problems())
	}
	if _, ok := r.Get("webhook"); !ok {
		t.Error("built-ins must survive a bad plugins directory")
	}
}

func TestStoreCustomCertificate(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	certs := filepath.Join(t.TempDir(), "certs")
	chain, key := selfSigned(t, "upload.example.com")
	_, otherKey := selfSigned(t, "other.example.com")

	c, err := StoreCustomCertificate(ctx, st, certs, "", chain, key)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "upload.example.com" || c.Source != "custom" || c.Status != "valid" || c.RenewAfter != nil || len(c.Domains) != 1 || c.Fingerprint == nil {
		t.Errorf("stored certificate: %+v", c)
	}
	if fi, err := os.Stat(filepath.Join(certs, "1", "privkey.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key file: %v %v", fi, err)
	}
	// It is never picked up for renewal.
	if due, _ := st.CertificatesDue(ctx); len(due) != 0 {
		t.Errorf("an uploaded certificate is due for renewal: %+v", due)
	}
	for name, in := range map[string][2][]byte{
		"key of another certificate": {chain, otherKey},
		"not PEM":                    {[]byte("hello"), key},
		"empty key":                  {chain, nil},
		"key in place of the chain":  {key, key},
	} {
		if _, err := StoreCustomCertificate(ctx, st, certs, "x", in[0], in[1]); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: expected ErrBadRequest, got %v", name, err)
		}
	}
	// A refused upload leaves neither a row nor files behind.
	if all, _ := st.ListCertificates(ctx); len(all) != 1 {
		t.Errorf("%d certificates stored, want 1", len(all))
	}
	if entries, _ := os.ReadDir(certs); len(entries) != 1 {
		t.Errorf("%d certificate directories, want 1", len(entries))
	}
}
