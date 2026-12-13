package enrich

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/mycollablab/ngmym/internal/store"
)

// Settings are the visitor analytics settings an administrator can change.
// They belong to one server (like its analytics data) and are not shared
// across a cluster.
type Settings struct {
	GeoSource    string `json:"geo_source"` // GeoOff, GeoDBIP, GeoMaxMind or GeoFiles
	GeoCity      bool   `json:"geo_city"`   // city database instead of country
	AccountID    string `json:"maxmind_account_id,omitempty"`
	LicenseKey   string `json:"maxmind_license_key,omitempty"` // write-only: reads say HasLicenseKey
	LocationFile string `json:"location_file,omitempty"`
	ASNFile      string `json:"asn_file,omitempty"`
	ShortenIPs   bool   `json:"shorten_ips"`

	HasLicenseKey bool `json:"has_maxmind_license_key"`
}

// stored is Settings as kept in the database: the license key sealed.
type stored struct {
	Settings
	SealedKey []byte `json:"sealed_key,omitempty"`
}

// SettingsStore is the part of the config store the Service needs.
type SettingsStore interface {
	Setting(ctx context.Context, key string, v any) error
	SetSetting(ctx context.Context, key string, v any) error
}

// Sealer encrypts secrets kept in the config store.
type Sealer interface {
	Seal(plaintext []byte, purpose string) ([]byte, error)
	Open(sealed []byte, purpose string) ([]byte, error)
}

const (
	settingsKey   = "analytics.visitors"
	purposeMMKey  = "maxmind-license-key"
	saltFileName  = "visitor-salt.json"
	geoDirName    = "geoip"
	maxPathLength = 1024
)

// Service ties the visitor analytics together: the Enricher the ingest
// workers use, the IP database updater, and the settings.
type Service struct {
	Enricher *Enricher
	Updater  *GeoUpdater
	store    SettingsStore
	box      Sealer
	log      *slog.Logger
	kick     chan struct{} // tells the Backfill to look again
}

// NewService prepares the Service. dataDir holds the visitor salt and the
// downloaded databases.
func NewService(dataDir string, st SettingsStore, box Sealer, log *slog.Logger) *Service {
	geo := &GeoDB{}
	s := &Service{
		Enricher: &Enricher{Salts: NewSalts(filepath.Join(dataDir, saltFileName)), Geo: geo},
		store:    st, box: box, log: log,
		kick: make(chan struct{}, 1),
	}
	s.Updater = &GeoUpdater{Dir: filepath.Join(dataDir, geoDirName), DB: geo, Log: log, Config: s.geoConfig, Loaded: s.Kick}
	if set, err := s.load(context.Background()); err == nil {
		s.Enricher.SetShortenIPs(set.ShortenIPs)
	}
	return s
}

// BackfillKick is the channel the Backfill waits on.
func (s *Service) BackfillKick() <-chan struct{} { return s.kick }

// Kick asks the Backfill to look again.
func (s *Service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Service) load(ctx context.Context) (stored, error) {
	var st stored
	err := s.store.Setting(ctx, settingsKey, &st)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return st, err
	}
	st.HasLicenseKey = len(st.SealedKey) > 0
	st.LicenseKey = ""
	return st, nil
}

// Settings returns the current settings, without the license key.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st, err := s.load(ctx)
	return st.Settings, err
}

func (s *Service) geoConfig(ctx context.Context) GeoConfig {
	st, err := s.load(ctx)
	if err != nil {
		s.log.Warn("reading the visitor analytics settings failed", "err", err)
		return GeoConfig{}
	}
	c := GeoConfig{Source: st.GeoSource, City: st.GeoCity, AccountID: st.AccountID, LocationFile: st.LocationFile, ASNFile: st.ASNFile}
	if len(st.SealedKey) > 0 && s.box != nil {
		if k, err := s.box.Open(st.SealedKey, purposeMMKey); err == nil {
			c.LicenseKey = string(k)
		} else {
			s.log.Warn("the stored MaxMind license key cannot be decrypted; enter it again", "err", err)
		}
	}
	return c
}

// ErrInvalid wraps a setting that cannot be accepted.
var ErrInvalid = errors.New("invalid visitor analytics setting")

// Update validates and stores in. An empty license key keeps the stored one.
func (s *Service) Update(ctx context.Context, in Settings) (Settings, error) {
	bad := func(format string, a ...any) (Settings, error) {
		return Settings{}, fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
	}
	old, err := s.load(ctx)
	if err != nil {
		return Settings{}, err
	}
	next := stored{Settings: Settings{GeoSource: in.GeoSource, GeoCity: in.GeoCity, ShortenIPs: in.ShortenIPs}}
	switch in.GeoSource {
	case GeoOff, GeoDBIP:
	case GeoMaxMind:
		next.AccountID = strings.TrimSpace(in.AccountID)
		if next.AccountID == "" || len(next.AccountID) > 20 || strings.Trim(next.AccountID, "0123456789") != "" {
			return bad("the MaxMind account ID is a number")
		}
		key := strings.TrimSpace(in.LicenseKey)
		switch {
		case key != "":
			if len(key) > 200 {
				return bad("the MaxMind license key is too long")
			}
			if s.box == nil {
				return bad("secrets cannot be stored on this server")
			}
			if next.SealedKey, err = s.box.Seal([]byte(key), purposeMMKey); err != nil {
				return Settings{}, err
			}
		case len(old.SealedKey) > 0:
			next.SealedKey = old.SealedKey
		default:
			return bad("enter the MaxMind license key")
		}
	case GeoFiles:
		next.LocationFile, next.ASNFile = strings.TrimSpace(in.LocationFile), strings.TrimSpace(in.ASNFile)
		for _, p := range []struct{ name, path string }{{"country or city database", next.LocationFile}, {"ASN database", next.ASNFile}} {
			if p.path == "" {
				continue
			}
			// An administrator names a file on this server. Only a plain
			// absolute path to an .mmdb file, and only a regular file: it is
			// then only ever opened as a MaxMind DB.
			if strings.Contains(p.path, "..") || !filepath.IsAbs(p.path) || filepath.Clean(p.path) != p.path ||
				len(p.path) > maxPathLength || !strings.HasSuffix(p.path, ".mmdb") {
				return bad("the %s must be the full path of an .mmdb file", p.name)
			}
			if fi, err := os.Stat(p.path); err != nil || !fi.Mode().IsRegular() {
				return bad("the %s %s is not a file ngmym can read", p.name, p.path)
			}
		}
		if next.LocationFile == "" {
			return bad("name the country or city database file")
		}
		if r, err := openDB(next.LocationFile, ""); err != nil {
			return bad("%v", err)
		} else {
			r.Close()
		}
		if next.ASNFile != "" {
			if r, err := openDB(next.ASNFile, "ASN"); err != nil {
				return bad("%v", err)
			} else {
				r.Close()
			}
		}
	default:
		return bad("the IP database source must be off, dbip, maxmind or files")
	}
	if err := s.store.SetSetting(ctx, settingsKey, next); err != nil {
		return Settings{}, err
	}
	s.Enricher.SetShortenIPs(next.ShortenIPs)
	s.Updater.Kick()
	s.Kick()
	return s.Settings(ctx)
}

// Status says how the IP lookup is doing.
func (s *Service) Status() GeoStatus { return s.Updater.Status() }

// UpdateNow makes the updater check for new databases now.
func (s *Service) UpdateNow() {
	s.Updater.force.Store(true)
	s.Updater.Kick()
}
