package store

import (
	"context"
	"encoding/json"
)

// NginxOptions are the nginx behaviours ngmym exposes as typed settings. They
// exist twice: server-wide defaults, and per proxy host. A nil field means
// "not set here": a host inherits the default, and an unset default leaves
// nginx's own behaviour.
type NginxOptions struct {
	// Request handling.
	MaxBodyMB       *int  `json:"max_body_mb,omitempty"`       // largest upload; 0 = no limit
	ConnectTimeoutS *int  `json:"connect_timeout_s,omitempty"` // reaching the backend
	ReadTimeoutS    *int  `json:"read_timeout_s,omitempty"`    // waiting for the backend to answer
	ClientTimeoutS  *int  `json:"client_timeout_s,omitempty"`  // idle client connection
	Buffering       *bool `json:"buffering,omitempty"`         // buffer backend responses (off for streaming)

	// Performance.
	Gzip              *bool   `json:"gzip,omitempty"`
	GzipMinBytes      *int    `json:"gzip_min_bytes,omitempty"`
	CacheMinutes      *int    `json:"cache_minutes,omitempty"`        // how long a cached response is served
	CacheSkipLoggedIn *bool   `json:"cache_skip_logged_in,omitempty"` // no caching for requests with a cookie or login
	LBMethod          *string `json:"lb_method,omitempty"`            // per host: round_robin | least_conn | ip_hash
	UpstreamKeepalive *int    `json:"upstream_keepalive,omitempty"`   // per host: idle connections kept to the backend

	// Security.
	RateLimitRPS    *int    `json:"rate_limit_rps,omitempty"` // per client address; 0 = off
	RateLimitBurst  *int    `json:"rate_limit_burst,omitempty"`
	SecurityHeaders *bool   `json:"security_headers,omitempty"`
	TLSProfile      *string `json:"tls_profile,omitempty"`  // server-wide: intermediate | modern
	HideVersion     *bool   `json:"hide_version,omitempty"` // server-wide: do not reveal the nginx version

	// Client addresses (server-wide). When ngmym sits behind a proxy or CDN,
	// requests from these addresses carry the visitor's address in
	// RealIPHeader, and nginx uses that one: for access lists, rate limits
	// and analytics.
	RealIPFrom   []string `json:"real_ip_from,omitempty"`   // addresses or CIDR ranges of the proxies
	RealIPHeader *string  `json:"real_ip_header,omitempty"` // X-Forwarded-For (default), X-Real-IP, CF-Connecting-IP, True-Client-IP

	// Bots is the host's bot protection (per host only).
	Bots *BotOptions `json:"bots,omitempty"`

	// CacheEpoch is bumped to make every cached response of a host
	// unreachable ("purge"). Not set by users directly.
	CacheEpoch int `json:"cache_epoch,omitempty"`
}

// Merge returns o with every unset field taken from defaults. The
// server-wide fields always come from defaults; the per-host fields never do.
func (o NginxOptions) Merge(defaults NginxOptions) NginxOptions {
	pick := func(a, b *int) *int {
		if a != nil {
			return a
		}
		return b
	}
	pickB := func(a, b *bool) *bool {
		if a != nil {
			return a
		}
		return b
	}
	out := o
	out.MaxBodyMB = pick(o.MaxBodyMB, defaults.MaxBodyMB)
	out.ConnectTimeoutS = pick(o.ConnectTimeoutS, defaults.ConnectTimeoutS)
	out.ReadTimeoutS = pick(o.ReadTimeoutS, defaults.ReadTimeoutS)
	out.ClientTimeoutS = pick(o.ClientTimeoutS, defaults.ClientTimeoutS)
	out.Buffering = pickB(o.Buffering, defaults.Buffering)
	out.Gzip = pickB(o.Gzip, defaults.Gzip)
	out.GzipMinBytes = pick(o.GzipMinBytes, defaults.GzipMinBytes)
	out.CacheMinutes = pick(o.CacheMinutes, defaults.CacheMinutes)
	out.CacheSkipLoggedIn = pickB(o.CacheSkipLoggedIn, defaults.CacheSkipLoggedIn)
	out.RateLimitRPS = pick(o.RateLimitRPS, defaults.RateLimitRPS)
	out.RateLimitBurst = pick(o.RateLimitBurst, defaults.RateLimitBurst)
	out.SecurityHeaders = pickB(o.SecurityHeaders, defaults.SecurityHeaders)
	out.TLSProfile, out.HideVersion = defaults.TLSProfile, defaults.HideVersion
	out.RealIPFrom, out.RealIPHeader = defaults.RealIPFrom, defaults.RealIPHeader
	return out
}

const nginxOptionsKey = "nginx.options"

// NginxDefaults returns the server-wide options (all unset when never saved).
func (s *Store) NginxDefaults(ctx context.Context) NginxOptions {
	var o NginxOptions
	s.Setting(ctx, nginxOptionsKey, &o)
	return o
}

func (s *Store) SetNginxDefaults(ctx context.Context, o NginxOptions) error {
	return s.SetSetting(ctx, nginxOptionsKey, o)
}

func encodeOptions(o NginxOptions) string {
	b, err := json.Marshal(o)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func decodeOptions(s string) NginxOptions {
	var o NginxOptions
	json.Unmarshal([]byte(s), &o)
	return o
}
