package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
)

// ---- shared: server names of redirection and 404 hosts ----

func setDomains(ctx context.Context, tx *sql.Tx, hostType string, id int64, domains []string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM host_domains WHERE host_type = ? AND host_id = ?", hostType, id); err != nil {
		return err
	}
	for _, d := range domains {
		if _, err := tx.ExecContext(ctx, "INSERT INTO host_domains (domain, host_type, host_id) VALUES (?, ?, ?)", d, hostType, id); err != nil {
			if isUnique(err) {
				return errors.Join(ErrDomainTaken, errors.New(d))
			}
			return err
		}
	}
	return nil
}

func domainsOf(ctx context.Context, tx *sql.Tx, hostType string) (map[int64][]string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT host_id, domain FROM host_domains WHERE host_type = ? ORDER BY domain", hostType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var id int64
		var d string
		if err := rows.Scan(&id, &d); err != nil {
			return nil, err
		}
		out[id] = append(out[id], d)
	}
	return out, rows.Err()
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DomainInUse counts the hosts that claim domain.
func (s *Store) DomainInUse(ctx context.Context, domain string, n *int) error {
	return s.r.QueryRowContext(ctx, "SELECT count(*) FROM host_domains WHERE domain = ?", domain).Scan(n)
}

// ---- redirection hosts ----

type RedirectionHost struct {
	ID             int64    `json:"id"`
	Enabled        bool     `json:"enabled"`
	Domains        []string `json:"domains"`
	ForwardScheme  string   `json:"forward_scheme"` // http | https | auto (keep the request's scheme)
	ForwardDomain  string   `json:"forward_domain"` // host[:port]
	HTTPCode       int      `json:"http_code"`
	PreservePath   bool     `json:"preserve_path"`
	CertificateID  *int64   `json:"certificate_id"`
	SSLForced      bool     `json:"ssl_forced"`
	AdvancedConfig string   `json:"advanced_config"`
}

func listRedirections(ctx context.Context, tx *sql.Tx) ([]RedirectionHost, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, enabled, forward_scheme, forward_domain, http_code, preserve_path,
		certificate_id, ssl_forced, advanced_config FROM redirection_hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out := []RedirectionHost{}
	for rows.Next() {
		h := RedirectionHost{Domains: []string{}}
		if err := rows.Scan(&h.ID, &h.Enabled, &h.ForwardScheme, &h.ForwardDomain, &h.HTTPCode, &h.PreservePath,
			&h.CertificateID, &h.SSLForced, &h.AdvancedConfig); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	doms, err := domainsOf(ctx, tx, "redirect")
	for i := range out {
		if d := doms[out[i].ID]; d != nil {
			out[i].Domains = d
		}
	}
	return out, err
}

func (s *Store) ListRedirectionHosts(ctx context.Context) (out []RedirectionHost, err error) {
	err = s.read(ctx, func(tx *sql.Tx) error { out, err = listRedirections(ctx, tx); return err })
	return out, err
}

// SaveRedirectionHost creates (ID 0) or replaces a redirection host.
func (s *Store) SaveRedirectionHost(ctx context.Context, h RedirectionHost) (RedirectionHost, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		if h.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO redirection_hosts (enabled, forward_scheme, forward_domain, http_code,
				preserve_path, certificate_id, ssl_forced, advanced_config, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				b2i(h.Enabled), h.ForwardScheme, h.ForwardDomain, h.HTTPCode, b2i(h.PreservePath), h.CertificateID, b2i(h.SSLForced), h.AdvancedConfig, now, now)
			if err != nil {
				return err
			}
			h.ID, _ = res.LastInsertId()
		} else if err := affected(tx.ExecContext(ctx, `UPDATE redirection_hosts SET enabled = ?, forward_scheme = ?, forward_domain = ?,
			http_code = ?, preserve_path = ?, certificate_id = ?, ssl_forced = ?, advanced_config = ?, updated_at = ? WHERE id = ?`,
			b2i(h.Enabled), h.ForwardScheme, h.ForwardDomain, h.HTTPCode, b2i(h.PreservePath), h.CertificateID, b2i(h.SSLForced), h.AdvancedConfig, now, h.ID)); err != nil {
			return err
		}
		return setDomains(ctx, tx, "redirect", h.ID, h.Domains)
	})
	return h, err
}

func (s *Store) DeleteRedirectionHost(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, "DELETE FROM redirection_hosts WHERE id = ?", id)); err != nil {
			return err
		}
		return setDomains(ctx, tx, "redirect", id, nil)
	})
}

// ---- 404 hosts ----

type DeadHost struct {
	ID            int64    `json:"id"`
	Enabled       bool     `json:"enabled"`
	Domains       []string `json:"domains"`
	CertificateID *int64   `json:"certificate_id"`
}

func listDead(ctx context.Context, tx *sql.Tx) ([]DeadHost, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, enabled, certificate_id FROM dead_hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out := []DeadHost{}
	for rows.Next() {
		h := DeadHost{Domains: []string{}}
		if err := rows.Scan(&h.ID, &h.Enabled, &h.CertificateID); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	doms, err := domainsOf(ctx, tx, "dead")
	for i := range out {
		if d := doms[out[i].ID]; d != nil {
			out[i].Domains = d
		}
	}
	return out, err
}

func (s *Store) ListDeadHosts(ctx context.Context) (out []DeadHost, err error) {
	err = s.read(ctx, func(tx *sql.Tx) error { out, err = listDead(ctx, tx); return err })
	return out, err
}

func (s *Store) SaveDeadHost(ctx context.Context, h DeadHost) (DeadHost, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		if h.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO dead_hosts (enabled, certificate_id, created_at, updated_at) VALUES (?, ?, ?, ?)`,
				b2i(h.Enabled), h.CertificateID, now, now)
			if err != nil {
				return err
			}
			h.ID, _ = res.LastInsertId()
		} else if err := affected(tx.ExecContext(ctx, `UPDATE dead_hosts SET enabled = ?, certificate_id = ?, updated_at = ? WHERE id = ?`,
			b2i(h.Enabled), h.CertificateID, now, h.ID)); err != nil {
			return err
		}
		return setDomains(ctx, tx, "dead", h.ID, h.Domains)
	})
	return h, err
}

func (s *Store) DeleteDeadHost(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, "DELETE FROM dead_hosts WHERE id = ?", id)); err != nil {
			return err
		}
		return setDomains(ctx, tx, "dead", id, nil)
	})
}

// ---- streams (TCP/UDP forwarding) ----

type Stream struct {
	ID          int64  `json:"id"`
	Enabled     bool   `json:"enabled"`
	ListenPort  int    `json:"listen_port"`
	TCP         bool   `json:"tcp"`
	UDP         bool   `json:"udp"`
	ForwardHost string `json:"forward_host"`
	ForwardPort int    `json:"forward_port"`
}

func listStreams(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]Stream, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, enabled, listen_port, tcp, udp, forward_host, forward_port FROM streams ORDER BY listen_port, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Stream{}
	for rows.Next() {
		var st Stream
		if err := rows.Scan(&st.ID, &st.Enabled, &st.ListenPort, &st.TCP, &st.UDP, &st.ForwardHost, &st.ForwardPort); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) ListStreams(ctx context.Context) ([]Stream, error) { return listStreams(ctx, s.r) }

// SaveStream creates or replaces a stream. A port can carry one TCP and one
// UDP stream; a second one for the same protocol is ErrConflict.
func (s *Store) SaveStream(ctx context.Context, st Stream) (Stream, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		var clash int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM streams WHERE listen_port = ? AND id <> ? AND ((tcp = 1 AND ?) OR (udp = 1 AND ?))`,
			st.ListenPort, st.ID, b2i(st.TCP), b2i(st.UDP)).Scan(&clash); err != nil {
			return err
		}
		if clash > 0 {
			return ErrConflict
		}
		if st.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO streams (enabled, listen_port, tcp, udp, forward_host, forward_port) VALUES (?, ?, ?, ?, ?, ?)`,
				b2i(st.Enabled), st.ListenPort, b2i(st.TCP), b2i(st.UDP), st.ForwardHost, st.ForwardPort)
			if isUnique(err) {
				return ErrConflict
			}
			if err != nil {
				return err
			}
			st.ID, _ = res.LastInsertId()
			return nil
		}
		err := affected(tx.ExecContext(ctx, `UPDATE streams SET enabled = ?, listen_port = ?, tcp = ?, udp = ?, forward_host = ?, forward_port = ? WHERE id = ?`,
			b2i(st.Enabled), st.ListenPort, b2i(st.TCP), b2i(st.UDP), st.ForwardHost, st.ForwardPort, st.ID))
		if isUnique(err) {
			return ErrConflict
		}
		return err
	})
	return st, err
}

func (s *Store) DeleteStream(ctx context.Context, id int64) error {
	return affected(s.w.ExecContext(ctx, "DELETE FROM streams WHERE id = ?", id))
}

// ---- access lists ----

type AccessRule struct {
	Action string `json:"action"` // allow | deny
	CIDR   string `json:"cidr"`   // address, network, or "all"
}

type AccessUser struct {
	Username string `json:"username"`
	// Password is write-only: set it to create a user or change the password.
	// An existing user sent without one keeps the current password.
	Password      string `json:"password,omitempty"`
	PasswordCrypt string `json:"-"`
}

type AccessList struct {
	ID               int64        `json:"id"`
	Name             string       `json:"name"`
	SatisfyAny       bool         `json:"satisfy_any"`
	PassAuthUpstream bool         `json:"pass_auth_upstream"`
	Rules            []AccessRule `json:"rules"`
	Users            []AccessUser `json:"users"`
	UsedBy           int          `json:"used_by"` // proxy hosts using it
}

func listAccessLists(ctx context.Context, tx *sql.Tx) ([]AccessList, error) {
	rows, err := tx.QueryContext(ctx, `SELECT a.id, a.name, a.satisfy_any, a.pass_auth_upstream,
		(SELECT count(*) FROM proxy_hosts p WHERE p.access_list_id = a.id) FROM access_lists a ORDER BY a.name`)
	if err != nil {
		return nil, err
	}
	out := []AccessList{}
	idx := map[int64]int{}
	for rows.Next() {
		a := AccessList{Rules: []AccessRule{}, Users: []AccessUser{}}
		if err := rows.Scan(&a.ID, &a.Name, &a.SatisfyAny, &a.PassAuthUpstream, &a.UsedBy); err != nil {
			rows.Close()
			return nil, err
		}
		idx[a.ID] = len(out)
		out = append(out, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rrows, err := tx.QueryContext(ctx, `SELECT access_list_id, action, cidr FROM access_list_rules ORDER BY access_list_id, position`)
	if err != nil {
		return nil, err
	}
	for rrows.Next() {
		var id int64
		var r AccessRule
		if err := rrows.Scan(&id, &r.Action, &r.CIDR); err != nil {
			rrows.Close()
			return nil, err
		}
		if i, ok := idx[id]; ok {
			out[i].Rules = append(out[i].Rules, r)
		}
	}
	rrows.Close()
	urows, err := tx.QueryContext(ctx, `SELECT access_list_id, username, password_crypt FROM access_list_users ORDER BY access_list_id, username`)
	if err != nil {
		return nil, err
	}
	defer urows.Close()
	for urows.Next() {
		var id int64
		var u AccessUser
		if err := urows.Scan(&id, &u.Username, &u.PasswordCrypt); err != nil {
			return nil, err
		}
		if i, ok := idx[id]; ok {
			out[i].Users = append(out[i].Users, u)
		}
	}
	return out, urows.Err()
}

func (s *Store) ListAccessLists(ctx context.Context) (out []AccessList, err error) {
	err = s.read(ctx, func(tx *sql.Tx) error { out, err = listAccessLists(ctx, tx); return err })
	return out, err
}

// SaveAccessList creates or replaces a list. Each user must carry
// PasswordCrypt, except existing users, whose stored hash is kept when it is
// empty. ErrNoPassword names a new user sent without a password.
func (s *Store) SaveAccessList(ctx context.Context, a AccessList) (AccessList, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		old := map[string]string{}
		if a.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO access_lists (name, satisfy_any, pass_auth_upstream, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
				a.Name, b2i(a.SatisfyAny), b2i(a.PassAuthUpstream), now, now)
			if isUnique(err) {
				return ErrConflict
			}
			if err != nil {
				return err
			}
			a.ID, _ = res.LastInsertId()
		} else {
			err := affected(tx.ExecContext(ctx, `UPDATE access_lists SET name = ?, satisfy_any = ?, pass_auth_upstream = ?, updated_at = ? WHERE id = ?`,
				a.Name, b2i(a.SatisfyAny), b2i(a.PassAuthUpstream), now, a.ID))
			if isUnique(err) {
				return ErrConflict
			}
			if err != nil {
				return err
			}
			rows, err := tx.QueryContext(ctx, `SELECT username, password_crypt FROM access_list_users WHERE access_list_id = ?`, a.ID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var u, h string
				if err := rows.Scan(&u, &h); err != nil {
					rows.Close()
					return err
				}
				old[u] = h
			}
			rows.Close()
			for _, q := range []string{"DELETE FROM access_list_rules WHERE access_list_id = ?", "DELETE FROM access_list_users WHERE access_list_id = ?"} {
				if _, err := tx.ExecContext(ctx, q, a.ID); err != nil {
					return err
				}
			}
		}
		for i, r := range a.Rules {
			if _, err := tx.ExecContext(ctx, `INSERT INTO access_list_rules (access_list_id, position, action, cidr) VALUES (?, ?, ?, ?)`, a.ID, i, r.Action, r.CIDR); err != nil {
				return err
			}
		}
		for _, u := range a.Users {
			hash := u.PasswordCrypt
			if hash == "" {
				hash = old[u.Username]
			}
			if hash == "" {
				return errors.Join(ErrNoPassword, errors.New(u.Username))
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO access_list_users (access_list_id, username, password_crypt) VALUES (?, ?, ?)`, a.ID, u.Username, hash); err != nil {
				if isUnique(err) {
					return errors.Join(ErrConflict, errors.New(u.Username))
				}
				return err
			}
		}
		return nil
	})
	return a, err
}

// ErrNoPassword means a new access list user was sent without a password.
var ErrNoPassword = errors.New("a new user needs a password")

// DeleteAccessList refuses while a host uses the list: removing it silently
// would open that host to everyone.
func (s *Store) DeleteAccessList(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM proxy_hosts WHERE access_list_id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrInUse
		}
		return affected(tx.ExecContext(ctx, "DELETE FROM access_lists WHERE id = ?", id))
	})
}

// ---- custom error pages ----

type ErrorPage struct {
	Code      int    `json:"code"`
	Body      string `json:"body"`
	UpdatedAt int64  `json:"updated_at"`
}

func listErrorPages(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]ErrorPage, error) {
	rows, err := q.QueryContext(ctx, `SELECT code, body, updated_at FROM error_pages ORDER BY code`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ErrorPage{}
	for rows.Next() {
		var p ErrorPage
		if err := rows.Scan(&p.Code, &p.Body, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListErrorPages(ctx context.Context) ([]ErrorPage, error) {
	return listErrorPages(ctx, s.r)
}

func (s *Store) SetErrorPage(ctx context.Context, code int, body string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO error_pages (code, body, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(code) DO UPDATE SET body = excluded.body, updated_at = excluded.updated_at`, code, body, s.unix())
	return err
}

func (s *Store) DeleteErrorPage(ctx context.Context, code int) error {
	return affected(s.w.ExecContext(ctx, "DELETE FROM error_pages WHERE code = ?", code))
}

// ---- everything the renderer needs, as one consistent snapshot ----

type Config struct {
	ProxyHosts   []ProxyHost
	Redirections []RedirectionHost
	DeadHosts    []DeadHost
	Streams      []Stream
	AccessLists  []AccessList // with password hashes
	ErrorPages   []ErrorPage
	Admin        *AdminSite   // nil: the admin interface is not published through nginx
	Defaults     NginxOptions // server-wide nginx options
	BotSecret    string       // signs bot challenge cookies; "" until a host uses the challenge
	MCP          *MCPSite     // nil: the MCP service is not published on this node
}

// AdminSite is how ngmym's own interface is published through nginx.
type AdminSite struct {
	FQDN          string `json:"fqdn"` // a host name, or an IP address where there is no name
	Port          int    `json:"port"`
	CertificateID *int64 `json:"certificate_id"` // nil: the self-signed certificate
	// Who may reach it: the address rules of this access list. nil means
	// the default, the "Private networks" list. Open lifts the restriction.
	AccessListID *int64 `json:"access_list_id"`
	Open         bool   `json:"open"`
	// The name of that list, kept so that the choice survives the access
	// lists being replaced by those of a cluster, where the same id can
	// belong to another list.
	AccessListName string `json:"access_list_name,omitempty"`
}

const adminSiteKey = "admin.site"

// AdminSite returns the published admin interface, if one is set up.
func (s *Store) AdminSite(ctx context.Context) (AdminSite, bool) {
	var a AdminSite
	if err := s.Setting(ctx, adminSiteKey, &a); err != nil || a.FQDN == "" || a.Port == 0 {
		return AdminSite{}, false
	}
	return a, true
}

func (s *Store) SetAdminSite(ctx context.Context, a AdminSite) error {
	return s.SetSetting(ctx, adminSiteKey, a)
}

// Snapshot reads the whole configuration in one read transaction.
func (s *Store) Snapshot(ctx context.Context) (Config, error) {
	var c Config
	err := s.read(ctx, func(tx *sql.Tx) (err error) {
		if c.ProxyHosts, err = loadProxyHosts(ctx, tx, ""); err != nil {
			return err
		}
		if c.Redirections, err = listRedirections(ctx, tx); err != nil {
			return err
		}
		if c.DeadHosts, err = listDead(ctx, tx); err != nil {
			return err
		}
		if c.Streams, err = listStreams(ctx, tx); err != nil {
			return err
		}
		if c.AccessLists, err = listAccessLists(ctx, tx); err != nil {
			return err
		}
		c.ErrorPages, err = listErrorPages(ctx, tx)
		return err
	})
	sort.Slice(c.ErrorPages, func(i, j int) bool { return c.ErrorPages[i].Code < c.ErrorPages[j].Code })
	if a, ok := s.AdminSite(ctx); ok {
		c.Admin = &a
	}
	c.Defaults = s.NginxDefaults(ctx)
	c.BotSecret = s.BotSecret(ctx)
	if m := s.MCPSite(ctx); m.Published() {
		c.MCP = &m
	}
	return c, err
}
