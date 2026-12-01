package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
)

type Upstream struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Weight       int    `json:"weight"`
	Backup       bool   `json:"backup"`
	MaxFails     *int   `json:"max_fails"`
	FailTimeoutS *int   `json:"fail_timeout_s"`
}

type Header struct {
	Direction string `json:"direction"` // request (proxy_set_header) | response (add_header)
	Name      string `json:"name"`
	Value     string `json:"value"`
}

type Location struct {
	Match          string   `json:"match"` // e.g. "/api" or "~ ^/img/"
	ForwardScheme  string   `json:"forward_scheme"`
	ForwardHost    string   `json:"forward_host"`
	ForwardPort    int      `json:"forward_port"`
	AdvancedConfig string   `json:"advanced_config"`
	Headers        []Header `json:"headers"`
}

// StaticFile is one file a static host serves.
type StaticFile struct {
	Path string `json:"path"` // relative, e.g. "index.html" or "css/site.css"
	Body string `json:"body"`
}

type ProxyHost struct {
	ID              int64      `json:"id"`
	Enabled         bool       `json:"enabled"`
	Domains         []string   `json:"domains"`
	ForwardScheme   string     `json:"forward_scheme"`
	Upstreams       []Upstream `json:"upstreams"`
	CertificateID   *int64     `json:"certificate_id"`
	AccessListID    *int64     `json:"access_list_id"`
	SSLForced       bool       `json:"ssl_forced"`
	HTTP2           bool       `json:"http2"`
	HSTS            bool       `json:"hsts"`
	HSTSSubdomains  bool       `json:"hsts_subdomains"`
	Websockets      bool       `json:"websockets"`
	BlockExploits   bool       `json:"block_exploits"`
	Caching         bool       `json:"caching"`
	Analytics       bool       `json:"analytics"`
	FileLog         bool       `json:"file_log"`
	ErrorPages      bool       `json:"error_pages"`      // serve the custom error pages
	InterceptErrors bool       `json:"intercept_errors"` // also replace the backend's own error responses
	// Mode "static" serves Files instead of forwarding to Upstreams: a
	// parked domain. StaticFallback shows index.html for unknown paths.
	Mode           string       `json:"mode"`
	StaticFallback bool         `json:"static_fallback"`
	Files          []StaticFile `json:"files"`
	// Options are this host's nginx settings; unset fields are inherited.
	Options        NginxOptions `json:"options"`
	AdvancedConfig string       `json:"advanced_config"`
	Locations      []Location   `json:"locations"`
	Headers        []Header     `json:"headers"`
	CreatedAt      int64        `json:"created_at"`
	UpdatedAt      int64        `json:"updated_at"`
}

// CreateProxyHost stores h and returns it with its id. Domains must be
// normalized by the caller; a domain owned by another host is ErrDomainTaken.
func (s *Store) CreateProxyHost(ctx context.Context, h ProxyHost) (ProxyHost, error) {
	if h.Mode == "" {
		h.Mode = "proxy"
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		newID, err := nextID(ctx, tx, "proxy_hosts")
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO proxy_hosts
			(id, enabled, forward_scheme, certificate_id, access_list_id, ssl_forced, http2, hsts, hsts_subdomains,
			 websockets, block_exploits, caching, analytics, file_log, error_pages, intercept_errors, mode, static_fallback, options, advanced_config, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newID, b2i(h.Enabled), h.ForwardScheme, h.CertificateID, h.AccessListID, b2i(h.SSLForced), b2i(h.HTTP2), b2i(h.HSTS),
			b2i(h.HSTSSubdomains), b2i(h.Websockets), b2i(h.BlockExploits), b2i(h.Caching), b2i(h.Analytics), b2i(h.FileLog), b2i(h.ErrorPages), b2i(h.InterceptErrors), h.Mode, b2i(h.StaticFallback), encodeOptions(h.Options),
			h.AdvancedConfig, now, now)
		if err != nil {
			return err
		}
		h.ID, _ = res.LastInsertId()
		return insertProxyChildren(ctx, tx, h)
	})
	if err != nil {
		return ProxyHost{}, err
	}
	return s.ProxyHost(ctx, h.ID)
}

// UpdateProxyHost replaces the host with id h.ID, including its domains,
// upstreams, locations and headers.
func (s *Store) UpdateProxyHost(ctx context.Context, h ProxyHost) (ProxyHost, error) {
	if h.Mode == "" {
		h.Mode = "proxy"
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE proxy_hosts SET
			enabled = ?, forward_scheme = ?, certificate_id = ?, access_list_id = ?, ssl_forced = ?, http2 = ?, hsts = ?,
			hsts_subdomains = ?, websockets = ?, block_exploits = ?, caching = ?, analytics = ?, file_log = ?, error_pages = ?, intercept_errors = ?, mode = ?, static_fallback = ?, options = ?,
			advanced_config = ?, updated_at = ? WHERE id = ?`,
			b2i(h.Enabled), h.ForwardScheme, h.CertificateID, h.AccessListID, b2i(h.SSLForced), b2i(h.HTTP2), b2i(h.HSTS),
			b2i(h.HSTSSubdomains), b2i(h.Websockets), b2i(h.BlockExploits), b2i(h.Caching), b2i(h.Analytics), b2i(h.FileLog), b2i(h.ErrorPages), b2i(h.InterceptErrors), h.Mode, b2i(h.StaticFallback), encodeOptions(h.Options),
			h.AdvancedConfig, s.unix(), h.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		for _, q := range []string{
			"DELETE FROM host_domains WHERE host_type = 'proxy' AND host_id = ?",
			"DELETE FROM proxy_host_upstreams WHERE proxy_host_id = ?",
			"DELETE FROM proxy_host_files WHERE proxy_host_id = ?",
			"DELETE FROM proxy_host_headers WHERE proxy_host_id = ?",
			"DELETE FROM proxy_host_locations WHERE proxy_host_id = ?",
		} {
			if _, err := tx.ExecContext(ctx, q, h.ID); err != nil {
				return err
			}
		}
		return insertProxyChildren(ctx, tx, h)
	})
	if err != nil {
		return ProxyHost{}, err
	}
	return s.ProxyHost(ctx, h.ID)
}

func insertProxyChildren(ctx context.Context, tx *sql.Tx, h ProxyHost) error {
	for _, d := range h.Domains {
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO host_domains (domain, host_type, host_id) VALUES (?, 'proxy', ?)", d, h.ID); err != nil {
			if isUnique(err) {
				return errors.Join(ErrDomainTaken, errors.New(d))
			}
			return err
		}
	}
	for _, u := range h.Upstreams {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO proxy_host_upstreams (proxy_host_id, host, port, weight, backup, max_fails, fail_timeout_s)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`, h.ID, u.Host, u.Port, u.Weight, b2i(u.Backup), u.MaxFails, u.FailTimeoutS); err != nil {
			return err
		}
	}
	for _, f := range h.Files {
		if _, err := tx.ExecContext(ctx, `INSERT INTO proxy_host_files (proxy_host_id, path, body) VALUES (?, ?, ?)`, h.ID, f.Path, f.Body); err != nil {
			return err
		}
	}
	insertHeaders := func(locID any, hs []Header) error {
		for _, x := range hs {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO proxy_host_headers (proxy_host_id, location_id, direction, name, value) VALUES (?, ?, ?, ?, ?)`,
				h.ID, locID, x.Direction, x.Name, x.Value); err != nil {
				return err
			}
		}
		return nil
	}
	if err := insertHeaders(nil, h.Headers); err != nil {
		return err
	}
	for i, l := range h.Locations {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO proxy_host_locations (proxy_host_id, position, match, forward_scheme, forward_host, forward_port, advanced_config)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`, h.ID, i, l.Match, l.ForwardScheme, l.ForwardHost, l.ForwardPort, l.AdvancedConfig)
		if err != nil {
			return err
		}
		locID, _ := res.LastInsertId()
		if err := insertHeaders(locID, l.Headers); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) DeleteProxyHost(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM proxy_hosts WHERE id = ?", id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		// host_domains has no foreign key (it serves three host tables).
		_, err = tx.ExecContext(ctx, "DELETE FROM host_domains WHERE host_type = 'proxy' AND host_id = ?", id)
		return err
	})
}

func (s *Store) ProxyHost(ctx context.Context, id int64) (ProxyHost, error) {
	var out []ProxyHost
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		out, err = loadProxyHosts(ctx, tx, "WHERE id = ?", id)
		return err
	})
	if err != nil {
		return ProxyHost{}, err
	}
	if len(out) == 0 {
		return ProxyHost{}, ErrNotFound
	}
	return out[0], nil
}

// ListProxyHosts returns every proxy host, ordered by id, read in one
// transaction so the result is a consistent snapshot.
func (s *Store) ListProxyHosts(ctx context.Context) ([]ProxyHost, error) {
	var out []ProxyHost
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		out, err = loadProxyHosts(ctx, tx, "")
		return err
	})
	return out, err
}

func loadProxyHosts(ctx context.Context, tx *sql.Tx, where string, args ...any) ([]ProxyHost, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, enabled, forward_scheme, certificate_id, access_list_id, ssl_forced, http2,
		hsts, hsts_subdomains, websockets, block_exploits, caching, analytics, file_log, error_pages, intercept_errors, mode, static_fallback, options, advanced_config, created_at, updated_at
		FROM proxy_hosts `+where+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	out := []ProxyHost{}
	byID := map[int64]*ProxyHost{}
	for rows.Next() {
		h := ProxyHost{Domains: []string{}, Upstreams: []Upstream{}, Locations: []Location{}, Headers: []Header{}, Files: []StaticFile{}}
		var options string
		if err := rows.Scan(&h.ID, &h.Enabled, &h.ForwardScheme, &h.CertificateID, &h.AccessListID, &h.SSLForced, &h.HTTP2,
			&h.HSTS, &h.HSTSSubdomains, &h.Websockets, &h.BlockExploits, &h.Caching, &h.Analytics, &h.FileLog, &h.ErrorPages, &h.InterceptErrors, &h.Mode, &h.StaticFallback, &options,
			&h.AdvancedConfig, &h.CreatedAt, &h.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		h.Options = decodeOptions(options)
		out = append(out, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		byID[out[i].ID] = &out[i]
	}
	// Children are few; filter in Go so one code path serves Get and List.
	each := func(query string, scan func(*sql.Rows) error) error {
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	err = each("SELECT host_id, domain FROM host_domains WHERE host_type = 'proxy' ORDER BY domain", func(r *sql.Rows) error {
		var id int64
		var d string
		if err := r.Scan(&id, &d); err != nil {
			return err
		}
		if h := byID[id]; h != nil {
			h.Domains = append(h.Domains, strings.ToLower(d))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = each("SELECT proxy_host_id, host, port, weight, backup, max_fails, fail_timeout_s FROM proxy_host_upstreams ORDER BY id", func(r *sql.Rows) error {
		var id int64
		var u Upstream
		if err := r.Scan(&id, &u.Host, &u.Port, &u.Weight, &u.Backup, &u.MaxFails, &u.FailTimeoutS); err != nil {
			return err
		}
		if h := byID[id]; h != nil {
			h.Upstreams = append(h.Upstreams, u)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = each("SELECT proxy_host_id, path, body FROM proxy_host_files ORDER BY proxy_host_id, path", func(r *sql.Rows) error {
		var id int64
		var f StaticFile
		if err := r.Scan(&id, &f.Path, &f.Body); err != nil {
			return err
		}
		if h := byID[id]; h != nil {
			h.Files = append(h.Files, f)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	type locKey struct{ host, loc int64 }
	locIndex := map[locKey]int{}
	err = each(`SELECT id, proxy_host_id, match, coalesce(forward_scheme, ''), coalesce(forward_host, ''), coalesce(forward_port, 0), advanced_config
		FROM proxy_host_locations ORDER BY proxy_host_id, position`, func(r *sql.Rows) error {
		var id, hostID int64
		l := Location{Headers: []Header{}}
		if err := r.Scan(&id, &hostID, &l.Match, &l.ForwardScheme, &l.ForwardHost, &l.ForwardPort, &l.AdvancedConfig); err != nil {
			return err
		}
		if h := byID[hostID]; h != nil {
			locIndex[locKey{hostID, id}] = len(h.Locations)
			h.Locations = append(h.Locations, l)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = each("SELECT proxy_host_id, location_id, direction, name, value FROM proxy_host_headers ORDER BY id", func(r *sql.Rows) error {
		var hostID int64
		var locID *int64
		var x Header
		if err := r.Scan(&hostID, &locID, &x.Direction, &x.Name, &x.Value); err != nil {
			return err
		}
		h := byID[hostID]
		switch {
		case h == nil:
		case locID == nil:
			h.Headers = append(h.Headers, x)
		default:
			if i, ok := locIndex[locKey{hostID, *locID}]; ok {
				h.Locations[i].Headers = append(h.Locations[i].Headers, x)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		sort.Strings(out[i].Domains)
	}
	return out, nil
}
