package enrich

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testDBs(t *testing.T) (city, country, asn []byte) {
	city = buildMMDB(t, "DBIP-City-Lite", map[string]map[string]any{
		"203.0.113.0/24":  cityRecord("DE", "Berlin", "Berlin"),
		"198.51.100.0/24": cityRecord("US", "Oregon", "Portland"),
	})
	country = buildMMDB(t, "DBIP-Country-Lite", map[string]map[string]any{
		"203.0.113.0/24":  {"country": map[string]any{"iso_code": "DE"}},
		"198.51.100.0/24": {"country": map[string]any{"iso_code": "US"}},
	})
	asn = buildMMDB(t, "DBIP-ASN-Lite (compat=GeoLite2-ASN)", map[string]map[string]any{
		"203.0.113.0/24":  asnRecordOf(3320, "Deutsche Telekom AG"),
		"198.51.100.0/24": asnRecordOf(16509, "Amazon.com, Inc."),
	})
	return
}

func gz(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func tgz(name string, b []byte) []byte {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "GeoLite2_20261201/", Typeflag: tar.TypeDir, Mode: 0o755})
	tw.WriteHeader(&tar.Header{Name: "GeoLite2_20261201/" + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(b))})
	tw.Write(b)
	tw.Close()
	return gz(tb.Bytes())
}

func TestGeoLookup(t *testing.T) {
	city, _, asn := testDBs(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "c.mmdb"), city, 0o600)
	os.WriteFile(filepath.Join(dir, "a.mmdb"), asn, 0o600)
	lr, err := openDB(filepath.Join(dir, "c.mmdb"), "City")
	if err != nil {
		t.Fatal(err)
	}
	ar, err := openDB(filepath.Join(dir, "a.mmdb"), "ASN")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openDB(filepath.Join(dir, "a.mmdb"), "City"); err == nil {
		t.Fatal("an ASN database was accepted as a city database")
	}
	g := &GeoDB{}
	if _, ok := g.Lookup("203.0.113.9"); ok || g.Ready() {
		t.Fatal("lookup without a database")
	}
	g.Swap(lr, ar)
	p, ok := g.Lookup("203.0.113.9")
	if !ok || p.Country != "DE" || p.Region != "Berlin" || p.City != "Berlin" || p.ASN != 3320 || p.Datacenter {
		t.Fatalf("got %+v %v", p, ok)
	}
	p, _ = g.Lookup("::ffff:198.51.100.7")
	if p.Country != "US" || p.ASN != 16509 || !p.Datacenter {
		t.Fatalf("got %+v", p)
	}
	if p, ok := g.Lookup("192.0.2.1"); !ok || p.Country != "" {
		t.Fatalf("unknown address: %+v %v", p, ok)
	}
}

type fakeServer struct {
	mu    sync.Mutex
	files map[string][]byte
	hits  []string
	auth  string
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits = append(f.hits, r.URL.RequestURI())
	if f.auth != "" {
		if u, p, ok := r.BasicAuth(); !ok || u+":"+p != f.auth {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
	}
	b, ok := f.files[r.URL.RequestURI()]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

func (f *fakeServer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.hits)
}

func TestUpdaterDBIP(t *testing.T) {
	_, country, asn := testDBs(t)
	fs := &fakeServer{files: map[string][]byte{
		"/free/dbip-country-lite-2026-11.mmdb.gz": gz(country),
		"/free/dbip-asn-lite-2026-11.mmdb.gz":     gz(asn),
	}}
	srv := httptest.NewServer(fs)
	defer srv.Close()

	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	cfg := GeoConfig{Source: GeoDBIP}
	loaded := 0
	dir := t.TempDir()
	u := &GeoUpdater{Dir: dir, DB: &GeoDB{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Config: func(context.Context) GeoConfig { return cfg }, Loaded: func() { loaded++ },
		Now: func() time.Time { return now }, DBIPURL: srv.URL + "/free"}
	u.init()
	ctx := context.Background()

	// December's files are not out yet: November's are taken.
	if err := u.check(ctx); err != nil {
		t.Fatal(err)
	}
	if !u.DB.Ready() || loaded != 1 || u.Status().State != "ready" || u.Status().ASN == "" {
		t.Fatalf("not loaded: %+v", u.Status())
	}
	if p, _ := u.DB.Lookup("203.0.113.1"); p.Country != "DE" || p.ASN != 3320 {
		t.Fatalf("lookup: %+v", p)
	}

	// An hour later nothing is fetched again.
	n := fs.count()
	now = now.Add(time.Hour)
	if err := u.check(ctx); err != nil || fs.count() != n || loaded != 1 {
		t.Fatalf("refetched within a day: %v, %d requests, loaded %d", err, fs.count()-n, loaded)
	}

	// A day later December is tried again; still missing, so the old files stay.
	now = now.Add(24 * time.Hour)
	if err := u.check(ctx); err != nil || fs.count() == n || loaded != 1 {
		t.Fatalf("daily retry: %v, loaded %d", err, loaded)
	}

	// December is published: it replaces November's.
	fs.mu.Lock()
	fs.files["/free/dbip-country-lite-2026-12.mmdb.gz"] = gz(country)
	fs.files["/free/dbip-asn-lite-2026-12.mmdb.gz"] = gz(asn)
	fs.mu.Unlock()
	now = now.Add(24 * time.Hour)
	if err := u.check(ctx); err != nil || loaded != 2 {
		t.Fatalf("new month: %v, loaded %d", err, loaded)
	}

	// Switching it off unloads and deletes the downloads.
	cfg = GeoConfig{}
	if err := u.check(ctx); err != nil || u.DB.Ready() || u.Status().State != "off" {
		t.Fatalf("off: %v %+v", err, u.Status())
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.mmdb*")); len(m) != 0 {
		t.Fatalf("downloads left behind: %v", m)
	}
}

func TestUpdaterMaxMind(t *testing.T) {
	city, _, asn := testDBs(t)
	fs := &fakeServer{auth: "12345:secret", files: map[string][]byte{
		"/geoip/databases/GeoLite2-City/download?suffix=tar.gz": tgz("GeoLite2-City.mmdb", city),
		"/geoip/databases/GeoLite2-ASN/download?suffix=tar.gz":  tgz("GeoLite2-ASN.mmdb", asn),
	}}
	srv := httptest.NewServer(fs)
	defer srv.Close()
	cfg := GeoConfig{Source: GeoMaxMind, City: true, AccountID: "12345", LicenseKey: "wrong"}
	u := &GeoUpdater{Dir: t.TempDir(), DB: &GeoDB{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Config: func(context.Context) GeoConfig { return cfg }, MaxMindURL: srv.URL + "/geoip/databases"}
	u.init()
	if err := u.check(context.Background()); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("wrong key accepted: %v", err)
	}
	cfg.LicenseKey = "secret"
	if err := u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p, _ := u.DB.Lookup("198.51.100.1"); p.City != "Portland" || p.ASN != 16509 {
		t.Fatalf("lookup: %+v", p)
	}
}

func TestCountryNetworks(t *testing.T) {
	db := buildMMDB(t, "GeoLite2-City", map[string]map[string]any{
		"203.0.113.0/25":   cityRecord("DE", "Berlin", "Berlin"),
		"203.0.113.128/25": cityRecord("DE", "Bayern", "Munich"),
		"198.51.100.0/24":  cityRecord("US", "Virginia", "Ashburn"),
		"192.0.2.0/24":     cityRecord("FR", "", "Paris"),
	})
	path := filepath.Join(t.TempDir(), "c.mmdb")
	os.WriteFile(path, db, 0o600)
	lr, err := openDB(path, "City")
	if err != nil {
		t.Fatal(err)
	}
	g := &GeoDB{}
	if err := g.CountryNetworks(map[string]bool{"DE": true}, func(netip.Prefix, string) {}); err == nil {
		t.Fatal("no error without a database")
	}
	gen := g.Generation()
	g.Swap(lr, nil)
	if g.Generation() == gen {
		t.Fatal("the generation did not change with a new database")
	}
	var got []string
	if err := g.CountryNetworks(map[string]bool{"DE": true, "FR": true}, func(p netip.Prefix, cc string) {
		got = append(got, p.String()+" "+cc)
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24 FR", "203.0.113.0/25 DE", "203.0.113.128/25 DE"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}
