package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
)

// BotOptions are a proxy host's bot protection. They are set per host only,
// never server-wide. The zero value protects nothing.
type BotOptions struct {
	// Categories maps a bot category (see BotCategories) to what happens to
	// its requests: "block" (403), "limit" (rate limited) or "" (let through).
	Categories map[string]string `json:"categories,omitempty"`
	// LimitPerMinute is the rate for "limit" categories, per address;
	// LimitBurst the requests let through at once above it.
	LimitPerMinute int `json:"limit_per_minute,omitempty"` // default 30
	LimitBurst     int `json:"limit_burst,omitempty"`      // default 10
	// RobotsTxt serves a robots.txt that asks blocked and limited crawlers
	// to stay away. It replaces the site's own robots.txt.
	RobotsTxt bool `json:"robots_txt,omitempty"`

	// VerifyCrawlers blocks requests that claim to be a search engine or AI
	// crawler which publishes its addresses, but come from somewhere else.
	VerifyCrawlers bool `json:"verify_crawlers,omitempty"`

	// BlockProbes drops requests for paths that only vulnerability scanners
	// ask for on a site that does not have them (/.env, /wp-login.php, ...).
	BlockProbes bool `json:"block_probes,omitempty"`

	// AutoBan bans an address for BanMinutes once it hits probe paths
	// BanProbes times, or gets BanNotFound "not found" or BanLimited
	// "too many requests" answers within a minute. Bans are kept per node.
	AutoBan     bool `json:"auto_ban,omitempty"`
	BanMinutes  int  `json:"ban_minutes,omitempty"`   // default 60
	BanProbes   int  `json:"ban_probes,omitempty"`    // default 3
	BanNotFound int  `json:"ban_not_found,omitempty"` // per minute; default 30, 0 = default
	BanLimited  int  `json:"ban_limited,omitempty"`   // per minute; default 60, 0 = default

	// Countries are ISO 3166-1 alpha-2 codes. CountryMode "allow" lets only
	// those countries in, "block" keeps them out, "" turns the rule off.
	CountryMode string   `json:"country_mode,omitempty"`
	Countries   []string `json:"countries,omitempty"`

	// Challenge shows a page where the browser solves a small puzzle before
	// it gets in: "all" for every request, "paths" for ChallengePaths only,
	// "" for none. A solved puzzle is valid for ChallengeHours.
	Challenge      string   `json:"challenge,omitempty"`
	ChallengePaths []string `json:"challenge_paths,omitempty"`
	ChallengeHours int      `json:"challenge_hours,omitempty"` // default 24
	ChallengeBits  int      `json:"challenge_bits,omitempty"`  // difficulty; default 18
}

// BotCategories are the groups a User-Agent is sorted into, in the order the
// interface shows them.
var BotCategories = []string{"empty", "scanner", "ai", "seo", "search", "social", "tool", "other"}

// IsBotCategory reports whether c is one of BotCategories.
func IsBotCategory(c string) bool { return slices.Contains(BotCategories, c) }

// Bot protection defaults for the fields left at zero.
const (
	DefaultBotLimitPerMinute = 30
	DefaultBotLimitBurst     = 10
	DefaultBanMinutes        = 60
	DefaultBanProbes         = 3
	DefaultBanNotFound       = 30
	DefaultBanLimited        = 60
	DefaultChallengeHours    = 24
	DefaultChallengeBits     = 18
)

func orDefault(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}

func (b BotOptions) LimitRate() int     { return orDefault(b.LimitPerMinute, DefaultBotLimitPerMinute) }
func (b BotOptions) Burst() int         { return orDefault(b.LimitBurst, DefaultBotLimitBurst) }
func (b BotOptions) BanFor() int        { return orDefault(b.BanMinutes, DefaultBanMinutes) }
func (b BotOptions) ProbeLimit() int    { return orDefault(b.BanProbes, DefaultBanProbes) }
func (b BotOptions) NotFoundLimit() int { return orDefault(b.BanNotFound, DefaultBanNotFound) }
func (b BotOptions) LimitedLimit() int  { return orDefault(b.BanLimited, DefaultBanLimited) }
func (b BotOptions) CookieHours() int   { return orDefault(b.ChallengeHours, DefaultChallengeHours) }
func (b BotOptions) Difficulty() int    { return orDefault(b.ChallengeBits, DefaultChallengeBits) }
func (b BotOptions) CountryRule() bool  { return b.CountryMode != "" && len(b.Countries) > 0 }
func (b BotOptions) ChallengeOn() bool {
	return b.Challenge == "all" || (b.Challenge == "paths" && len(b.ChallengePaths) > 0)
}
func (b BotOptions) CategoryAction(c string) string { return b.Categories[c] }

// Active reports whether any protection is turned on.
func (b *BotOptions) Active() bool {
	if b == nil {
		return false
	}
	for _, a := range b.Categories {
		if a != "" {
			return true
		}
	}
	return b.VerifyCrawlers || b.BlockProbes || b.AutoBan || b.CountryRule() || b.ChallengeOn()
}

// botSecretKey holds the key that signs challenge cookies. It is a shared
// setting, so a cookie issued by one node of a cluster is valid on all.
const botSecretKey = "bots.secret"

// BotSecret returns the challenge signing key, or "" when none was made yet.
func (s *Store) BotSecret(ctx context.Context) string {
	var v string
	s.Setting(ctx, botSecretKey, &v)
	return v
}

// EnsureBotSecret returns the challenge signing key, making one if needed.
func (s *Store) EnsureBotSecret(ctx context.Context) (string, error) {
	if v := s.BotSecret(ctx); v != "" {
		return v, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	v := hex.EncodeToString(b)
	return v, s.SetSetting(ctx, botSecretKey, v)
}
