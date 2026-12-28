package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func ip(n int) *int { return &n }

func sampleHost(domains ...string) ProxyHost {
	return ProxyHost{
		Enabled: true, Domains: domains, ForwardScheme: "http", HTTP2: true, Analytics: true, Websockets: true, ErrorPages: true, Mode: "proxy", Files: []StaticFile{},
		Upstreams: []Upstream{{Host: "10.0.0.1", Port: 8080, Weight: 1}, {Host: "10.0.0.2", Port: 8080, Weight: 2, Backup: true, MaxFails: ip(3), FailTimeoutS: ip(10)}},
		Headers:   []Header{{Direction: "request", Name: "X-A", Value: "1"}},
		Locations: []Location{
			{Match: "/api", ForwardScheme: "http", ForwardHost: "10.0.0.9", ForwardPort: 9000, Headers: []Header{{Direction: "response", Name: "X-B", Value: "2"}}},
			{Match: "~ ^/img/", Headers: []Header{}},
		},
		AdvancedConfig: "client_max_body_size 10m;",
	}
}

func TestMigrationsAndReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "config.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if s.RetentionHours(ctx, 1) != 72 {
		t.Error("seeded retention missing")
	}
	if err := s.SetSetting(ctx, "analytics.retention_hours", 24); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(ctx, path) // migrations must not run twice or reset data
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.RetentionHours(ctx, 1); got != 24 {
		t.Errorf("retention after reopen: %d", got)
	}
	var v int
	if err := s.r.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 12 {
		t.Errorf("user_version = %d, %v", v, err)
	}
}

func TestProxyHostCRUD(t *testing.T) {
	ctx := context.Background()
	s := open(t)

	want := sampleHost("a.example.com", "b.example.com")
	got, err := s.CreateProxyHost(ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	want.ID, want.CreatedAt, want.UpdatedAt = got.ID, got.CreatedAt, got.UpdatedAt
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}

	// A domain can belong to one host only, case-insensitively, and a
	// failed create must leave nothing behind.
	_, err = s.CreateProxyHost(ctx, sampleHost("c.example.com", "A.Example.com"))
	if !errors.Is(err, ErrDomainTaken) {
		t.Fatalf("expected ErrDomainTaken, got %v", err)
	}
	if hosts, _ := s.ListProxyHosts(ctx); len(hosts) != 1 {
		t.Fatalf("failed create left a host behind: %d hosts", len(hosts))
	}

	// Update replaces children and frees domains that were dropped.
	upd := got
	upd.Domains = []string{"b.example.com", "d.example.com"}
	upd.Upstreams = upd.Upstreams[:1]
	upd.Locations = nil
	upd.Headers = nil
	upd.Websockets = false
	got2, err := s.UpdateProxyHost(ctx, upd)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got2.Domains, upd.Domains) || len(got2.Upstreams) != 1 || len(got2.Locations) != 0 || len(got2.Headers) != 0 || got2.Websockets {
		t.Errorf("update: %+v", got2)
	}
	if _, err := s.CreateProxyHost(ctx, sampleHost("a.example.com")); err != nil {
		t.Errorf("a.example.com should be free again: %v", err)
	}
	if _, err := s.UpdateProxyHost(ctx, ProxyHost{ID: 999, ForwardScheme: "http"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of a missing host: %v", err)
	}

	if err := s.DeleteProxyHost(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ProxyHost(ctx, got.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("host still there: %v", err)
	}
	if err := s.DeleteProxyHost(ctx, got.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := s.CreateProxyHost(ctx, sampleHost("b.example.com")); err != nil {
		t.Errorf("domains of a deleted host should be free: %v", err)
	}
	var n int
	s.r.QueryRow("SELECT (SELECT count(*) FROM proxy_host_upstreams WHERE proxy_host_id = ?) + (SELECT count(*) FROM proxy_host_headers WHERE proxy_host_id = ?)", got.ID, got.ID).Scan(&n)
	if n != 0 {
		t.Errorf("%d child rows survived the delete (foreign keys off?)", n)
	}
}

func TestUsersSessionsTokens(t *testing.T) {
	ctx := context.Background()
	s := open(t)

	admin, err := s.CreateFirstUser(ctx, "admin@example.com", "Admin", "hash")
	if err != nil || !admin.IsAdmin {
		t.Fatalf("first user: %+v %v", admin, err)
	}
	if _, err := s.CreateFirstUser(ctx, "evil@example.com", "x", "hash"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second first user must be refused: %v", err)
	}
	if _, err := s.CreateUser(ctx, "ADMIN@example.com", "dup", "hash", false); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate email (case-insensitive): %v", err)
	}
	if err := s.DeleteUser(ctx, admin.ID); err == nil {
		t.Error("the last admin must not be deletable")
	}
	bob, err := s.CreateUser(ctx, "bob@example.com", "Bob", "hash", false)
	if err != nil {
		t.Fatal(err)
	}

	sid := []byte("session-hash")
	if err := s.CreateSession(ctx, sid, bob.ID, s.unix()+3600, "ua", "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if u, err := s.SessionUser(ctx, sid); err != nil || u.ID != bob.ID {
		t.Errorf("session lookup: %+v %v", u, err)
	}
	expired := []byte("expired")
	s.CreateSession(ctx, expired, bob.ID, s.unix()-1, "", "")
	if _, err := s.SessionUser(ctx, expired); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired session accepted: %v", err)
	}

	tok, err := s.CreateAPIToken(ctx, bob.ID, "ci", []byte("tokhash"), "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	if u, scopes, err := s.TokenUser(ctx, []byte("tokhash")); err != nil || u.ID != bob.ID || scopes != "read" {
		t.Errorf("token lookup: %+v %q %v", u, scopes, err)
	}
	if err := s.DeleteAPIToken(ctx, admin.ID, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another user's token: %v", err)
	}

	// Changing the password ends sessions; deleting the user ends tokens.
	if err := s.SetPassword(ctx, bob.ID, "newhash", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionUser(ctx, sid); !errors.Is(err, ErrNotFound) {
		t.Errorf("session survived a password change: %v", err)
	}
	if err := s.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TokenUser(ctx, []byte("tokhash")); !errors.Is(err, ErrNotFound) {
		t.Errorf("token survived its user: %v", err)
	}
}

func TestRevisionsAndBackup(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if n, _ := s.MaxRevision(ctx); n != 0 {
		t.Fatalf("max revision on an empty db: %d", n)
	}
	s.SaveRevision(ctx, 1, "h1", "applied", "", 0)
	s.SaveRevision(ctx, 2, "h2", "failed_test", "boom", 0)
	s.SaveRevision(ctx, 2, "h2", "applied", "", 0) // upsert
	revs, err := s.ListRevisions(ctx, 10)
	if err != nil || len(revs) != 2 || revs[0].ID != 2 || revs[0].Status != "applied" || revs[0].Error != nil {
		t.Errorf("revisions: %+v %v", revs, err)
	}
	dir := filepath.Join(t.TempDir(), "backups")
	for range 4 {
		if _, err := s.Backup(ctx, dir, 2); err != nil {
			t.Fatal(err)
		}
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "config-*.db")); len(files) != 2 {
		t.Errorf("kept %d backups, want 2", len(files))
	}
}

func TestRestoreAndAudit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath, backups := filepath.Join(dir, "config.db"), filepath.Join(dir, "backups")
	s, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := s.CreateFirstUser(ctx, "admin@example.com", "Admin", "hash")
	if _, err := s.CreateProxyHost(ctx, sampleHost("keep.example.com")); err != nil {
		t.Fatal(err)
	}
	s.Audit(ctx, admin.ID, "create", "proxy_host", 1, nil)
	s.Audit(ctx, 0, "reload", "nginx", 0, nil)
	good, err := s.Backup(ctx, backups, 20)
	if err != nil {
		t.Fatal(err)
	}
	// A mistake made after the backup.
	if err := s.DeleteProxyHost(ctx, 1); err != nil {
		t.Fatal(err)
	}
	s.CreateProxyHost(ctx, sampleHost("mistake.example.com"))

	entries, err := s.ListAudit(ctx, 10, 0)
	if err != nil || len(entries) != 2 || entries[0].Action != "reload" || entries[0].UserEmail != "" || entries[1].UserEmail != "admin@example.com" {
		t.Errorf("audit: %+v %v", entries, err)
	}
	if older, _ := s.ListAudit(ctx, 10, entries[0].ID); len(older) != 1 || older[0].Action != "create" {
		t.Errorf("audit paging: %+v", older)
	}
	s.Close()

	// Things that must be refused without touching the live database.
	junk := filepath.Join(backups, "config-junk.db")
	os.WriteFile(junk, []byte("this is not a database, not even close"), 0o600)
	if _, err := Restore(ctx, dbPath, junk, backups); err == nil {
		t.Error("a junk file was restored")
	}
	empty := filepath.Join(dir, "empty.db")
	if e, err := Open(ctx, empty); err == nil {
		e.Close()
	}
	if _, err := Restore(ctx, dbPath, empty, backups); err == nil || !strings.Contains(err.Error(), "lock everyone out") {
		t.Errorf("a database without users was restored: %v", err)
	}
	if s, _ = Open(ctx, dbPath); s == nil {
		t.Fatal("the live database was damaged by a refused restore")
	}
	if hosts, _ := s.ListProxyHosts(ctx); len(hosts) != 1 || hosts[0].Domains[0] != "mistake.example.com" {
		t.Fatalf("live database changed by a refused restore: %+v", hosts)
	}
	s.Close()

	kept, err := Restore(ctx, dbPath, good, backups)
	if err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if hosts, _ := s.ListProxyHosts(ctx); len(hosts) != 1 || hosts[0].Domains[0] != "keep.example.com" {
		t.Errorf("after restore: %+v", hosts)
	}
	if u, err := s.UserByEmail(ctx, "admin@example.com"); err != nil || u.ID != admin.ID {
		t.Errorf("user after restore: %+v %v", u, err)
	}
	s.Close()
	if fi, _ := os.Stat(dbPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("restored database mode: %v", fi.Mode())
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, ".restore-*")); len(leftovers) != 0 {
		t.Errorf("temporary files left behind: %v", leftovers)
	}

	// The restore itself can be undone: what it replaced is listed and restorable.
	files, _ := ListBackups(backups)
	found := false
	for _, f := range files {
		found = found || f.Path == kept
	}
	if !found || kept == "" {
		t.Fatalf("the replaced database is not among the backups: %q in %+v", kept, files)
	}
	if _, err := Restore(ctx, dbPath, kept, backups); err != nil {
		t.Fatal(err)
	}
	s, _ = Open(ctx, dbPath)
	defer s.Close()
	if hosts, _ := s.ListProxyHosts(ctx); len(hosts) != 1 || hosts[0].Domains[0] != "mistake.example.com" {
		t.Errorf("after undoing the restore: %+v", hosts)
	}
}

func TestReviewRound2(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	admin, err := s.CreateFirstUser(ctx, "admin@example.com", "Admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.CreateUser(ctx, "bob@example.com", "Bob", "hash", false)
	if err != nil {
		t.Fatal(err)
	}

	// A user who applied a change can still be deleted; the history stays.
	if err := s.SaveRevision(ctx, 1, "h1", "applied", "", bob.ID); err != nil {
		t.Fatal(err)
	}
	// Disabling ends sessions and tokens; the last administrator stays on.
	if err := s.CreateSession(ctx, []byte("sid"), bob.ID, s.unix()+3600, "ua", "ip"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAPIToken(ctx, bob.ID, "t", []byte("tok"), "read", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionUser(ctx, []byte("sid")); !errors.Is(err, ErrNotFound) {
		t.Errorf("session of a disabled user: %v", err)
	}
	if toks, _ := s.ListAPITokens(ctx, bob.ID); len(toks) != 0 {
		t.Errorf("tokens of a disabled user: %d", len(toks))
	}
	if err := s.SetUserDisabled(ctx, admin.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disabling the last administrator: %v", err)
	}
	if err := s.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatalf("deleting a user with revisions: %v", err)
	}
	if revs, _ := s.ListRevisions(ctx, 10); len(revs) != 1 || revs[0].CreatedBy != nil {
		t.Errorf("revision after its author was deleted: %+v", revs)
	}

	// Ids are never handed out twice, also after the newest row is deleted.
	carol, err := s.CreateUser(ctx, "carol@example.com", "Carol", "hash", false)
	if err != nil || carol.ID <= bob.ID {
		t.Errorf("user id reused: bob had %d, carol got %d (%v)", bob.ID, carol.ID, err)
	}
	host := func(domain string) ProxyHost {
		h, err := s.CreateProxyHost(ctx, ProxyHost{Enabled: true, Domains: []string{domain}, ForwardScheme: "http", Mode: "proxy",
			Upstreams: []Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}}})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	a, b := host("a.example.com"), host("b.example.com")
	if err := s.DeleteProxyHost(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProxyHost(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if c := host("c.example.com"); c.ID <= b.ID {
		t.Errorf("proxy host id reused: deleted %d and %d, new host got %d", a.ID, b.ID, c.ID)
	}
	cert := func() int64 {
		c, err := s.CreateCustomCertificate(ctx, "c", []string{"x.example.com"}, 1, 2, "fp")
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	first := cert()
	if err := s.DeleteCertificate(ctx, first); err != nil {
		t.Fatal(err)
	}
	if second := cert(); second <= first {
		t.Errorf("certificate id reused: %d then %d", first, second)
	}
}

func TestSharedExportImport(t *testing.T) {
	ctx := context.Background()
	a, b := open(t), open(t)
	admin, err := a.CreateFirstUser(ctx, "admin@example.com", "Admin", "hash-a")
	if err != nil {
		t.Fatal(err)
	}
	a.CreateAPIToken(ctx, admin.ID, "ci", []byte{0, 1, 2, 0xff}, "read", nil)
	cert, _ := a.CreateCustomCertificate(ctx, "c", []string{"x.example.com"}, 1, 2, "fp")
	a.CreateProxyHost(ctx, ProxyHost{Enabled: true, Domains: []string{"x.example.com", "y.example.com"}, ForwardScheme: "http", Mode: "proxy",
		CertificateID: &cert.ID, Upstreams: []Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}}, Headers: []Header{{Direction: "request", Name: "X-A", Value: "1"}},
		Options: NginxOptions{MaxBodyMB: func() *int { n := 8; return &n }()}})
	a.SetSetting(ctx, "analytics.retention_hours", 48)
	a.SetAdminSite(ctx, AdminSite{FQDN: "a.example.com", Port: 443})

	// B has its own, different content, a signed-in user and its own admin address.
	bAdmin, _ := b.CreateFirstUser(ctx, "admin@example.com", "Local", "hash-b")
	b.CreateSession(ctx, []byte("sid"), bAdmin.ID, b.unix()+3600, "ua", "ip")
	b.CreateUser(ctx, "gone@example.com", "Gone", "h", false)
	b.CreateProxyHost(ctx, ProxyHost{Enabled: true, Domains: []string{"old.example.com"}, ForwardScheme: "http", Mode: "proxy", Upstreams: []Upstream{{Host: "10.0.0.9", Port: 80, Weight: 1}}})
	b.SetAdminSite(ctx, AdminSite{FQDN: "b.example.com", Port: 8443})
	b.SetSetting(ctx, "only.on.b", 1)

	exp, err := a.ExportShared(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(exp)
	in, err := DecodeShared(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ImportShared(ctx, in); err != nil {
		t.Fatalf("import: %v", err)
	}
	back, err := b.ExportShared(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wire2, _ := json.Marshal(back)
	if string(wire) != string(wire2) {
		t.Fatalf("after the import B exports something else than A (%d and %d bytes)", len(wire), len(wire2))
	}
	hosts, _ := b.ListProxyHosts(ctx)
	if len(hosts) != 1 || len(hosts[0].Domains) != 2 || hosts[0].CertificateID == nil || len(hosts[0].Headers) != 1 || *hosts[0].Options.MaxBodyMB != 8 {
		t.Errorf("hosts on B: %+v", hosts)
	}
	if u, err := b.SessionUser(ctx, []byte("sid")); err != nil || u.PasswordHash != "hash-a" || u.Name != "Admin" {
		t.Errorf("the session of a user who still exists must survive, with the synced account: %+v %v", u, err)
	}
	if _, _, err := b.TokenUser(ctx, []byte{0, 1, 2, 0xff}); err != nil {
		t.Errorf("API token (binary hash) did not arrive intact: %v", err)
	}
	if _, err := b.UserByEmail(ctx, "gone@example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a user missing from the import is still there: %v", err)
	}
	if site, ok := b.AdminSite(ctx); !ok || site.FQDN != "b.example.com" {
		t.Errorf("the node's own admin address was replaced: %+v", site)
	}
	if b.RetentionHours(ctx, 72) != 48 {
		t.Error("shared setting not imported")
	}
	var x int
	if err := b.Setting(ctx, "only.on.b", &x); !errors.Is(err, ErrNotFound) {
		t.Error("a shared setting that no longer exists was kept")
	}
	// Importing the same thing again changes nothing; a newer schema is refused.
	if err := b.ImportShared(ctx, in); err != nil {
		t.Fatalf("second import: %v", err)
	}
	in.Schema++
	if err := b.ImportShared(ctx, in); !errors.Is(err, ErrSchemaMismatch) {
		t.Errorf("import from another schema version: %v", err)
	}
}
