package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type User struct {
	ID           int64  `json:"id"`
	Email        string `json:"email"`
	Name         string `json:"name"`
	PasswordHash string `json:"-"`
	IsAdmin      bool   `json:"is_admin"`
	// Roles a non-administrator holds: config_read, config_write, analytics.
	Roles []string `json:"roles"`
	// Scope limits those roles to hosts whose domains all match: ["*"] is
	// everything, otherwise domains such as "app.example.com" or "*.example.com".
	Scope     []string `json:"scope"`
	Disabled  bool     `json:"disabled"`
	CreatedAt int64    `json:"created_at"`
	// TokensRevokedAt: OAuth sign-ins that started earlier are refused.
	TokensRevokedAt int64 `json:"-"`
}

const userCols = "id, email, name, password_hash, is_admin, disabled, created_at, roles, scope, tokens_revoked_at"

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var roles, scope string
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.IsAdmin, &u.Disabled, &u.CreatedAt, &roles, &scope, &u.TokensRevokedAt)
	u.Roles, u.Scope = splitList(roles), splitList(scope)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func (s *Store) CreateUser(ctx context.Context, email, name, passwordHash string, admin bool) (User, error) {
	now := s.unix()
	// One statement, so the id is chosen and used atomically.
	res, err := s.w.ExecContext(ctx,
		`INSERT INTO users (id, email, name, password_hash, is_admin, created_at, updated_at) VALUES (
			1 + max((SELECT coalesce(max(id), 0) FROM users), coalesce((SELECT id FROM id_floor WHERE tbl = 'users'), 0)),
			?, ?, ?, ?, ?, ?)`,
		email, name, passwordHash, b2i(admin), now, now)
	if isUnique(err) {
		return User{}, ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	id, _ := res.LastInsertId()
	return s.UserByID(ctx, id)
}

// CreateFirstUser creates an admin only if no user exists yet, atomically.
func (s *Store) CreateFirstUser(ctx context.Context, email, name, passwordHash string) (User, error) {
	var id int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrConflict
		}
		now := s.unix()
		res, err := tx.ExecContext(ctx,
			`INSERT INTO users (email, name, password_hash, is_admin, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)`,
			email, name, passwordHash, now, now)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		_, err = tx.ExecContext(ctx, "DELETE FROM settings WHERE key = 'auth.setup_token_hash'")
		return err
	})
	if err != nil {
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

func splitList(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// SetUserAccess changes what a user may do. The last enabled administrator
// cannot be demoted.
func (s *Store) SetUserAccess(ctx context.Context, id int64, admin bool, roles, scope []string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if !admin {
			var others int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE is_admin = 1 AND disabled = 0 AND id <> ?", id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return ErrLastAdmin
			}
		}
		return affected(tx.ExecContext(ctx, "UPDATE users SET is_admin = ?, roles = ?, scope = ?, updated_at = ? WHERE id = ?",
			b2i(admin), strings.Join(roles, ","), strings.Join(scope, ","), s.unix(), id))
	})
}

// SetUserDisabled turns an account off or on. Turning it off also ends its
// sessions and removes its API tokens, so access stops at once.
func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if disabled {
			var others int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE is_admin = 1 AND disabled = 0 AND id <> ?", id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return ErrLastAdmin
			}
			for _, q := range []string{"DELETE FROM sessions WHERE user_id = ?", "DELETE FROM api_tokens WHERE user_id = ?",
				"DELETE FROM oauth_refresh_tokens WHERE user_id = ?", "DELETE FROM oauth_consents WHERE user_id = ?"} {
				if _, err := tx.ExecContext(ctx, q, id); err != nil {
					return err
				}
			}
		}
		return affected(tx.ExecContext(ctx, "UPDATE users SET disabled = ?, updated_at = ? WHERE id = ?", b2i(disabled), s.unix(), id))
	})
}

// ErrLastAdmin protects the last administrator account.
var ErrLastAdmin = errors.New("there must be at least one administrator")

func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE id = ?", id))
}

func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE email = ?", email))
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT "+userCols+" FROM users ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CountUsers(ctx context.Context) (n int, err error) {
	err = s.r.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n)
	return n, err
}

// DeleteUser removes a user and, through cascades, their sessions and tokens.
// The last enabled admin cannot be deleted.
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var others int
		if err := tx.QueryRowContext(ctx,
			"SELECT count(*) FROM users WHERE is_admin = 1 AND disabled = 0 AND id <> ?", id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return errors.New("cannot delete the last admin")
		}
		// The history of configuration changes outlives the account.
		if _, err := tx.ExecContext(ctx, "UPDATE config_revisions SET created_by = NULL WHERE created_by = ?", id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SetPassword changes a user's password and ends their sessions and OAuth
// sign-ins (refresh tokens, here and, through tokens_revoked_at, on every
// node). revokeTokens also deletes their API tokens (an administrator
// resetting someone else's password, typically after a compromise).
func (s *Store) SetPassword(ctx context.Context, id int64, hash string, revokeTokens bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		if _, err := tx.ExecContext(ctx, "UPDATE users SET password_hash = ?, updated_at = ?, tokens_revoked_at = ? WHERE id = ?", hash, now, now+1, id); err != nil {
			return err
		}
		qs := []string{"DELETE FROM sessions WHERE user_id = ?", "DELETE FROM oauth_refresh_tokens WHERE user_id = ?"}
		if revokeTokens {
			qs = append(qs, "DELETE FROM api_tokens WHERE user_id = ?")
		}
		for _, q := range qs {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- sessions ----

func (s *Store) CreateSession(ctx context.Context, idHash []byte, userID, expiresAt int64, userAgent, ip string) error {
	_, err := s.w.ExecContext(ctx,
		`INSERT INTO sessions (id_hash, user_id, created_at, expires_at, user_agent, ip) VALUES (?, ?, ?, ?, ?, ?)`,
		idHash, userID, s.unix(), expiresAt, userAgent, ip)
	return err
}

// SessionUser returns the enabled user owning a live session.
func (s *Store) SessionUser(ctx context.Context, idHash []byte) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx,
		`SELECT `+prefixed("u.", userCols)+`
		 FROM sessions s JOIN users u ON u.id = s.user_id
		 WHERE s.id_hash = ? AND s.expires_at > ? AND u.disabled = 0`, idHash, s.unix()))
}

func (s *Store) DeleteSession(ctx context.Context, idHash []byte) error {
	_, err := s.w.ExecContext(ctx, "DELETE FROM sessions WHERE id_hash = ?", idHash)
	return err
}

func (s *Store) DeleteExpiredSessions(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", s.unix())
	return err
}

// History that would otherwise grow without bound: the activity log keeps
// its entries for auditKeep, and the list of applied configurations keeps
// the newest revisionsKeep.
const (
	auditKeep     = 180 * 24 * time.Hour
	revisionsKeep = 500
)

// PruneHistory removes activity older than auditKeep and all but the newest
// revisionsKeep configuration revisions.
func (s *Store) PruneHistory(ctx context.Context) error {
	if _, err := s.w.ExecContext(ctx, "DELETE FROM audit_log WHERE created_at < ?", s.unix()-int64(auditKeep/time.Second)); err != nil {
		return err
	}
	_, err := s.w.ExecContext(ctx, "DELETE FROM config_revisions WHERE id <= (SELECT max(id) FROM config_revisions) - ?", revisionsKeep)
	return err
}

// ---- API tokens ----

type APIToken struct {
	ID         int64    `json:"id"`
	UserID     int64    `json:"user_id"`
	Name       string   `json:"name"`
	Scopes     string   `json:"scopes"`  // space separated, or the old "read" / "write"
	Domains    []string `json:"domains"` // ["*"] or domains the token is limited to
	LastUsedAt *int64   `json:"last_used_at"`
	ExpiresAt  *int64   `json:"expires_at"`
	CreatedAt  int64    `json:"created_at"`
}

func (s *Store) CreateAPIToken(ctx context.Context, userID int64, name string, hash []byte, scopes string, expiresAt *int64) (APIToken, error) {
	return s.CreateScopedAPIToken(ctx, userID, name, hash, scopes, nil, expiresAt)
}

// CreateScopedAPIToken creates a token limited to some domains (nil or
// ["*"]: all the user's).
func (s *Store) CreateScopedAPIToken(ctx context.Context, userID int64, name string, hash []byte, scopes string, domains []string, expiresAt *int64) (APIToken, error) {
	now := s.unix()
	d := strings.Join(domains, ",")
	if d == "" {
		d = "*"
	}
	res, err := s.w.ExecContext(ctx,
		`INSERT INTO api_tokens (user_id, name, token_hash, scopes, domains, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		userID, name, hash, scopes, d, expiresAt, now)
	if err != nil {
		return APIToken{}, err
	}
	id, _ := res.LastInsertId()
	return APIToken{ID: id, UserID: userID, Name: name, Scopes: scopes, Domains: splitList(d), ExpiresAt: expiresAt, CreatedAt: now}, nil
}

func (s *Store) ListAPITokens(ctx context.Context, userID int64) ([]APIToken, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, user_id, name, scopes, domains, last_used_at, expires_at, created_at FROM api_tokens WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		var domains string
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Scopes, &domains, &t.LastUsedAt, &t.ExpiresAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Domains = splitList(domains)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAPIToken(ctx context.Context, userID, id int64) error {
	res, err := s.w.ExecContext(ctx, "DELETE FROM api_tokens WHERE id = ? AND user_id = ?", id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TokenUser resolves a token hash to its enabled user and scope, and records
// the use.
func (s *Store) TokenUser(ctx context.Context, hash []byte) (User, string, error) {
	u, scopes, _, err := s.TokenAccess(ctx, hash)
	return u, scopes, err
}

// TokenAccess resolves a token hash to its enabled user, scopes and domain
// limit, and records the use.
func (s *Store) TokenAccess(ctx context.Context, hash []byte) (User, string, []string, error) {
	var scopes, domains string
	var id int64
	now := s.unix()
	err := s.r.QueryRowContext(ctx,
		`SELECT id, scopes, domains FROM api_tokens WHERE token_hash = ? AND (expires_at IS NULL OR expires_at > ?)`, hash, now).Scan(&id, &scopes, &domains)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", nil, ErrNotFound
	}
	if err != nil {
		return User{}, "", nil, err
	}
	u, err := scanUser(s.r.QueryRowContext(ctx,
		`SELECT `+prefixed("u.", userCols)+`
		 FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.id = ? AND u.disabled = 0`, id))
	if err != nil {
		return User{}, "", nil, err
	}
	// Best effort, and at most once a minute per token to keep writes rare.
	s.w.ExecContext(ctx, "UPDATE api_tokens SET last_used_at = ? WHERE id = ? AND coalesce(last_used_at, 0) < ?", now, id, now-60)
	return u, scopes, splitList(domains), nil
}

// ---- settings ----

// Setting decodes the JSON value stored under key into v. A missing key
// leaves v untouched and returns ErrNotFound.
func (s *Store) Setting(ctx context.Context, key string, v any) error {
	var raw string
	err := s.r.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), v)
}

func (s *Store) SetSetting(ctx context.Context, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx,
		"INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, string(raw))
	return err
}

// RetentionHours returns analytics.retention_hours, or def when unset.
func (s *Store) RetentionHours(ctx context.Context, def int) int {
	n := def
	if err := s.Setting(ctx, "analytics.retention_hours", &n); err != nil || n < 1 {
		return def
	}
	return n
}

// ---- audit and revisions ----

func (s *Store) Audit(ctx context.Context, userID int64, action, objectType string, objectID int64, diff any) {
	raw, _ := json.Marshal(diff)
	var uid any
	if userID != 0 {
		uid = userID
	}
	s.w.ExecContext(ctx,
		`INSERT INTO audit_log (user_id, action, object_type, object_id, diff, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		uid, action, objectType, objectID, string(raw), s.unix())
}

type Revision struct {
	ID          int64   `json:"id"` // generation number
	ContentHash string  `json:"content_hash"`
	Status      string  `json:"status"` // applied|failed_test|failed_reload|rolled_back
	Error       *string `json:"error"`
	CreatedBy   *int64  `json:"created_by"`
	CreatedAt   int64   `json:"created_at"`
}

// SaveRevision inserts or updates the record of one generation.
func (s *Store) SaveRevision(ctx context.Context, id int64, hash, status, errText string, userID int64) error {
	var e, uid any
	if errText != "" {
		e = errText
	}
	if userID != 0 {
		uid = userID
	}
	_, err := s.w.ExecContext(ctx,
		`INSERT INTO config_revisions (id, content_hash, status, error, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET status = excluded.status, error = excluded.error`,
		id, hash, status, e, uid, s.unix())
	return err
}

func (s *Store) ListRevisions(ctx context.Context, limit int) ([]Revision, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, content_hash, status, error, created_by, created_at FROM config_revisions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Revision{}
	for rows.Next() {
		var r Revision
		if err := rows.Scan(&r.ID, &r.ContentHash, &r.Status, &r.Error, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MaxRevision returns the highest generation number recorded, 0 if none.
func (s *Store) MaxRevision(ctx context.Context) (n int64, err error) {
	err = s.r.QueryRowContext(ctx, "SELECT coalesce(max(id), 0) FROM config_revisions").Scan(&n)
	return n, err
}

// AuditEntry is one recorded change.
type AuditEntry struct {
	ID         int64  `json:"id"`
	UserEmail  string `json:"user"` // empty for changes made by ngmym itself or a deleted user
	Action     string `json:"action"`
	ObjectType string `json:"object_type"`
	ObjectID   int64  `json:"object_id"`
	CreatedAt  int64  `json:"created_at"`
}

// ListAudit returns the newest entries first. before, when positive, pages
// to entries older than that id.
func (s *Store) ListAudit(ctx context.Context, limit int, before int64) ([]AuditEntry, error) {
	if before <= 0 {
		before = 1 << 62
	}
	rows, err := s.r.QueryContext(ctx, `SELECT a.id, coalesce(u.email, ''), a.action, a.object_type, coalesce(a.object_id, 0), a.created_at
		FROM audit_log a LEFT JOIN users u ON u.id = a.user_id WHERE a.id < ? ORDER BY a.id DESC LIMIT ?`, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.UserEmail, &e.Action, &e.ObjectType, &e.ObjectID, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteSetting removes a setting; a missing one is not an error.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.w.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", key)
	return err
}
