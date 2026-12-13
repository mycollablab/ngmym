package enrich

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Where the IP databases come from.
const (
	GeoOff     = ""
	GeoDBIP    = "dbip"    // DB-IP Lite: free, no account, monthly; attribution required (CC BY 4.0)
	GeoMaxMind = "maxmind" // MaxMind GeoLite2: free account and license key
	GeoFiles   = "files"   // .mmdb files the administrator keeps up to date
)

// GeoConfig says which databases to use.
type GeoConfig struct {
	Source       string
	City         bool   // city database instead of country (DB-IP: ~130 MB instead of ~8 MB)
	AccountID    string // MaxMind
	LicenseKey   string // MaxMind
	LocationFile string // GeoFiles: country or city database
	ASNFile      string // GeoFiles: optional ASN database
}

// GeoStatus is shown in Settings.
type GeoStatus struct {
	State    string    `json:"state"`              // off, downloading, ready, error
	Location string    `json:"location,omitempty"` // database in use, such as "DB-IP Country Lite"
	ASN      string    `json:"asn,omitempty"`
	Built    time.Time `json:"built,omitzero"` // when the location database was made
	Checked  time.Time `json:"checked,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// GeoUpdater keeps the IP databases loaded and current: DB-IP publishes a
// new month's files early each month, MaxMind twice a week.
type GeoUpdater struct {
	Dir    string // where downloaded databases are kept
	DB     *GeoDB
	Config func(ctx context.Context) GeoConfig
	Loaded func() // called after new databases were loaded
	Log    *slog.Logger
	Client *http.Client
	Now    func() time.Time

	// Base URLs, for tests.
	DBIPURL, MaxMindURL string

	kick   chan struct{}
	force  atomic.Bool // download even when not due ("update now")
	mu     sync.Mutex
	status GeoStatus
	loaded string // the config and files behind the readers in DB
}

func (u *GeoUpdater) init() {
	if u.kick == nil {
		u.kick = make(chan struct{}, 1)
	}
	if u.Now == nil {
		u.Now = time.Now
	}
	if u.Client == nil {
		u.Client = &http.Client{Timeout: 15 * time.Minute}
	}
	if u.DBIPURL == "" {
		u.DBIPURL = "https://download.db-ip.com/free"
	}
	if u.MaxMindURL == "" {
		u.MaxMindURL = "https://download.maxmind.com/geoip/databases"
	}
}

// Kick makes the updater look again now (settings changed, "update now").
func (u *GeoUpdater) Kick() {
	u.mu.Lock()
	u.init()
	u.mu.Unlock()
	select {
	case u.kick <- struct{}{}:
	default:
	}
}

func (u *GeoUpdater) Status() GeoStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.status.State == "" {
		return GeoStatus{State: "off"}
	}
	return u.status
}

func (u *GeoUpdater) setStatus(f func(*GeoStatus)) {
	u.mu.Lock()
	f(&u.status)
	u.mu.Unlock()
}

// Run checks at start, every six hours, and when kicked; after a failure it
// tries again in half an hour.
func (u *GeoUpdater) Run(ctx context.Context) error {
	u.mu.Lock()
	u.init()
	u.mu.Unlock()
	for {
		wait := 6 * time.Hour
		if err := u.check(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			u.Log.Warn("IP database update failed", "err", err)
			u.setStatus(func(s *GeoStatus) { s.Error = err.Error(); s.Checked = u.Now(); s.State = stateAfterError(u.DB) })
			wait = 30 * time.Minute
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		case <-u.kick:
			t.Stop()
		}
	}
}

func stateAfterError(db *GeoDB) string {
	if db.Ready() {
		return "ready" // the previous databases are still in use
	}
	return "error"
}

type wanted struct {
	label, file string // label for people; file name in Dir (or a path for GeoFiles)
	url         string // "" for GeoFiles
	kind        string // "Country", "City" or "ASN": must appear in the database type
	month       string // DB-IP: the month the URL is for
}

func (u *GeoUpdater) plan(c GeoConfig, now time.Time) (loc, asn *wanted, err error) {
	switch c.Source {
	case GeoOff:
		return nil, nil, nil
	case GeoDBIP:
		month := now.UTC().Format("2006-01")
		ed, kind := "country", "Country"
		if c.City {
			ed, kind = "city", "City"
		}
		loc = &wanted{label: "DB-IP " + kind + " Lite", file: "dbip-" + ed + "-lite.mmdb", kind: kind, month: month,
			url: u.DBIPURL + "/dbip-" + ed + "-lite-" + month + ".mmdb.gz"}
		asn = &wanted{label: "DB-IP ASN Lite", file: "dbip-asn-lite.mmdb", kind: "ASN", month: month,
			url: u.DBIPURL + "/dbip-asn-lite-" + month + ".mmdb.gz"}
	case GeoMaxMind:
		if c.AccountID == "" || c.LicenseKey == "" {
			return nil, nil, errors.New("MaxMind needs an account ID and a license key")
		}
		ed, kind := "GeoLite2-Country", "Country"
		if c.City {
			ed, kind = "GeoLite2-City", "City"
		}
		loc = &wanted{label: "MaxMind " + ed, file: ed + ".mmdb", kind: kind, url: u.MaxMindURL + "/" + ed + "/download?suffix=tar.gz"}
		asn = &wanted{label: "MaxMind GeoLite2-ASN", file: "GeoLite2-ASN.mmdb", kind: "ASN", url: u.MaxMindURL + "/GeoLite2-ASN/download?suffix=tar.gz"}
	case GeoFiles:
		if c.LocationFile == "" {
			return nil, nil, errors.New("name the country or city database file")
		}
		loc = &wanted{label: filepath.Base(c.LocationFile), file: c.LocationFile, kind: ""}
		if c.ASNFile != "" {
			asn = &wanted{label: filepath.Base(c.ASNFile), file: c.ASNFile, kind: "ASN"}
		}
	default:
		return nil, nil, fmt.Errorf("unknown IP database source %q", c.Source)
	}
	return loc, asn, nil
}

// meta is kept beside each downloaded database.
type meta struct {
	URL     string    `json:"url"`
	Month   string    `json:"month,omitempty"`
	Fetched time.Time `json:"fetched"`
}

func (u *GeoUpdater) check(ctx context.Context) error {
	c := u.Config(ctx)
	now := u.Now()
	loc, asn, err := u.plan(c, now)
	if err != nil {
		return err
	}
	if loc == nil {
		u.DB.Swap(nil, nil)
		u.loaded = ""
		u.setStatus(func(s *GeoStatus) { *s = GeoStatus{State: "off"} })
		u.removeDownloads(nil)
		return nil
	}
	changed := false
	force := u.force.Swap(false)
	for _, w := range []*wanted{loc, asn} {
		if w == nil || w.url == "" {
			continue
		}
		ch, err := u.refresh(ctx, w, c, now, force)
		if err != nil {
			if w == asn && fileExists(filepath.Join(u.Dir, asn.file)) {
				u.Log.Warn("ASN database update failed; keeping the old one", "err", err)
				continue
			}
			if w == asn {
				u.Log.Warn("ASN database download failed; locations only", "err", err)
				asn = nil
				continue
			}
			if !fileExists(filepath.Join(u.Dir, w.file)) {
				return err
			}
			u.Log.Warn("IP database update failed; keeping the old one", "err", err)
		}
		changed = changed || ch
	}

	// (Re)open when the files or the choice changed.
	path := func(w *wanted) string {
		if w == nil {
			return ""
		}
		if w.url == "" {
			return w.file
		}
		return filepath.Join(u.Dir, w.file)
	}
	key := path(loc) + "|" + path(asn) + "|" + modTime(path(loc)) + "|" + modTime(path(asn))
	if !changed && key == u.loaded && u.DB.Ready() {
		u.setStatus(func(s *GeoStatus) { s.Checked = now; s.Error = "" })
		return nil
	}
	lr, err := openDB(path(loc), loc.kind)
	if err != nil {
		return err
	}
	var ar *maxminddb.Reader
	if asn != nil {
		if ar, err = openDB(path(asn), "ASN"); err != nil {
			u.Log.Warn("the ASN database cannot be used; locations only", "err", err)
			ar = nil
		}
	}
	u.DB.Swap(lr, ar)
	u.loaded = key
	if c.Source != GeoFiles {
		u.removeDownloads([]string{loc.file, asnFile(asn)})
	}
	u.setStatus(func(s *GeoStatus) {
		*s = GeoStatus{State: "ready", Location: loc.label, Built: lr.Metadata.BuildTime(), Checked: now}
		if ar != nil {
			s.ASN = asn.label
		}
	})
	u.Log.Info("IP database loaded", "database", loc.label, "built", lr.Metadata.BuildTime().Format(time.DateOnly))
	if u.Loaded != nil {
		u.Loaded()
	}
	return nil
}

func asnFile(w *wanted) string {
	if w == nil {
		return ""
	}
	return w.file
}

// refresh downloads w when the copy in Dir is missing or due. It reports
// whether the file changed.
func (u *GeoUpdater) refresh(ctx context.Context, w *wanted, c GeoConfig, now time.Time, force bool) (bool, error) {
	dst := filepath.Join(u.Dir, w.file)
	var m meta
	if b, err := os.ReadFile(dst + ".json"); err == nil {
		json.Unmarshal(b, &m)
	}
	have := fileExists(dst)
	switch {
	case !have || force:
	case w.month != "": // DB-IP: one file per month
		if m.Month == w.month {
			return false, nil
		}
		// Not out yet early in the month: keep last month's, try daily.
		if !m.Fetched.IsZero() && now.Sub(m.Fetched) < 20*time.Hour {
			return false, nil
		}
	default: // MaxMind: updated twice a week
		if now.Sub(m.Fetched) < 3*24*time.Hour {
			return false, nil
		}
	}
	u.setStatus(func(s *GeoStatus) {
		if s.State != "ready" {
			s.State = "downloading"
		}
	})
	u.Log.Info("downloading IP database", "database", w.label)
	err := u.download(ctx, w, c, dst)
	if err != nil {
		var nf errNotPublished
		if errors.As(err, &nf) && have && w.month != "" {
			// This month's file is not out yet: note the attempt.
			m.Fetched = now
			writeMeta(dst, m)
			return false, nil
		}
		if errors.As(err, &nf) && !have && w.month != "" {
			// First download early in the month: take last month's.
			prev := now.UTC().AddDate(0, 0, -now.UTC().Day()).Format("2006-01")
			old := *w
			old.url = strings.Replace(w.url, "-"+w.month+".", "-"+prev+".", 1)
			old.month = prev
			if err = u.download(ctx, &old, c, dst); err == nil {
				writeMeta(dst, meta{URL: old.url, Month: prev, Fetched: now})
				return true, nil
			}
		}
		return false, err
	}
	writeMeta(dst, meta{URL: w.url, Month: w.month, Fetched: now})
	return true, nil
}

type errNotPublished struct{ url string }

func (e errNotPublished) Error() string { return e.url + " is not published (yet)" }

const maxDownload = 400 << 20

func (u *GeoUpdater) download(ctx context.Context, w *wanted, c GeoConfig, dst string) error {
	if err := os.MkdirAll(u.Dir, 0o750); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ngmym")
	if c.Source == GeoMaxMind {
		req.SetBasicAuth(c.AccountID, c.LicenseKey)
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", w.label, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotPublished{w.url}
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("download %s: the server refused the credentials (%s)", w.label, resp.Status)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("download %s: %s", w.label, resp.Status)
	}
	gz, err := gzip.NewReader(io.LimitReader(resp.Body, maxDownload))
	if err != nil {
		return fmt.Errorf("download %s: %w", w.label, err)
	}
	var src io.Reader = gz
	if strings.Contains(w.url, "tar.gz") {
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err != nil {
				return fmt.Errorf("download %s: no .mmdb file in the archive", w.label)
			}
			if h.Typeflag == tar.TypeReg && strings.HasSuffix(h.Name, ".mmdb") {
				src = tr
				break
			}
		}
	}
	tmp, err := os.CreateTemp(u.Dir, ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(src, maxDownload+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download %s: %w", w.label, err)
	}
	if n > maxDownload {
		return fmt.Errorf("download %s: larger than %d MB", w.label, maxDownload>>20)
	}
	r, err := openDB(tmp.Name(), w.kind)
	if err != nil {
		return fmt.Errorf("download %s: %w", w.label, err)
	}
	r.Close()
	os.Chmod(tmp.Name(), 0o640)
	return os.Rename(tmp.Name(), dst)
}

// openDB opens an .mmdb file and checks it is the kind expected.
func openDB(path, kind string) (*maxminddb.Reader, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	t := strings.ToLower(r.Metadata.DatabaseType)
	ok := true
	switch kind {
	case "ASN":
		ok = strings.Contains(t, "asn")
	case "Country", "City":
		ok = strings.Contains(t, strings.ToLower(kind))
	case "":
		ok = strings.Contains(t, "country") || strings.Contains(t, "city") || strings.Contains(t, "location")
	}
	if !ok {
		r.Close()
		return nil, fmt.Errorf("%s is a %q database, not a %s database", path, r.Metadata.DatabaseType, strings.ToLower(kindOr(kind)))
	}
	return r, nil
}

func kindOr(k string) string {
	if k == "" {
		return "country or city"
	}
	return k
}

func writeMeta(dst string, m meta) {
	b, _ := json.Marshal(m)
	os.WriteFile(dst+".json", b, 0o640)
}

// removeDownloads deletes databases in Dir other than keep: those of a
// previous choice, or all of them when the lookup is switched off.
func (u *GeoUpdater) removeDownloads(keep []string) {
	entries, err := os.ReadDir(u.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".json")
		if !strings.HasSuffix(name, ".mmdb") {
			continue
		}
		kept := false
		for _, k := range keep {
			kept = kept || (k != "" && name == k)
		}
		if !kept {
			os.Remove(filepath.Join(u.Dir, e.Name()))
		}
	}
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

func modTime(p string) string {
	if p == "" {
		return ""
	}
	fi, err := os.Stat(p)
	if err != nil {
		return ""
	}
	return fi.ModTime().UTC().Format(time.RFC3339Nano)
}
