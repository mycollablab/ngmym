package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ---- identities at external providers ----

// UserIdentity links a user to an account at an OpenID Connect provider.
type UserIdentity struct {
	ID        int64  `json:"id"`
	UserID    int64  `json:"user_id"`
	Provider  string `json:"provider"`
	Subject   string `json:"subject"`
	Email     string `json:"email"`
	CreatedAt int64  `json:"created_at"`
}

// UserByIdentity returns the user linked to a provider account.
func (s *Store) UserByIdentity(ctx context.Context, provider, subject string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, "SELECT "+prefixed("u.", userCols)+
		" FROM user_identities i JOIN users u ON u.id = i.user_id WHERE i.provider = ? AND i.subject = ?", provider, subject))
}

// prefixed qualifies a comma-separated column list with a table alias.
func prefixed(alias, cols string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = alias + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}

// LinkIdentity links a provider account to a user. A user has at most one
// account per provider, and an account belongs to one user (ErrConflict).
func (s *Store) LinkIdentity(ctx context.Context, userID int64, provider, subject, email string) error {
	_, err := s.w.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, subject, email, created_at) VALUES (?, ?, ?, ?, ?)`,
		userID, provider, subject, email, s.unix())
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// UpdateIdentityEmail records the email a provider reports at sign-in.
func (s *Store) UpdateIdentityEmail(ctx context.Context, provider, subject, email string) {
	s.w.ExecContext(ctx, "UPDATE user_identities SET email = ? WHERE provider = ? AND subject = ? AND email <> ?", email, provider, subject, email)
}

func (s *Store) ListIdentities(ctx context.Context, userID int64) ([]UserIdentity, error) {
	q := "SELECT id, user_id, provider, subject, email, created_at FROM user_identities"
	args := []any{}
	if userID != 0 {
		q += " WHERE user_id = ?"
		args = append(args, userID)
	}
	rows, err := s.r.QueryContext(ctx, q+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserIdentity{}
	for rows.Next() {
		var i UserIdentity
		if err := rows.Scan(&i.ID, &i.UserID, &i.Provider, &i.Subject, &i.Email, &i.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// UnlinkIdentity removes one of a user's provider accounts. A user without a
// password keeps at least one, or they could never sign in again.
func (s *Store) UnlinkIdentity(ctx context.Context, userID, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var hash string
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id = ?", userID).Scan(&hash); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM user_identities WHERE user_id = ?", userID).Scan(&n); err != nil {
			return err
		}
		if hash == "" && n <= 1 {
			return ErrLastLogin
		}
		return affected(tx.ExecContext(ctx, "DELETE FROM user_identities WHERE id = ? AND user_id = ?", id, userID))
	})
}

// ErrLastLogin protects a user's only way to sign in.
var ErrLastLogin = errors.New("this is the account's only way to sign in: set a password first")

// CreateExternalUser creates a user from a first sign-in at a provider,
// without roles (an administrator grants them) and without a password, and
// links the provider account, in one transaction.
func (s *Store) CreateExternalUser(ctx context.Context, email, name, provider, subject string) (User, error) {
	var id int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		res, err := tx.ExecContext(ctx,
			`INSERT INTO users (id, email, name, password_hash, is_admin, created_at, updated_at, roles, scope) VALUES (
				1 + max((SELECT coalesce(max(id), 0) FROM users), coalesce((SELECT id FROM id_floor WHERE tbl = 'users'), 0)),
				?, ?, '', 0, ?, ?, '', '*')`, email, name, now, now)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		_, err = tx.ExecContext(ctx,
			`INSERT INTO user_identities (user_id, provider, subject, email, created_at) VALUES (?, ?, ?, ?, ?)`, id, provider, subject, email, now)
		return err
	})
	if isUnique(err) {
		return User{}, ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

// ---- OAuth clients ----

// OAuthClient is an application registered with ngmym's authorization server.
type OAuthClient struct {
	ID           int64    `json:"id"`
	ClientID     string   `json:"client_id"`
	Name         string   `json:"name"`
	SecretHash   []byte   `json:"-"`
	Confidential bool     `json:"confidential"` // has a secret
	RedirectURIs []string `json:"redirect_uris"`
	Grants       []string `json:"grants"` // authorization_code, client_credentials
	Scopes       []string `json:"scopes"`
	Domains      []string `json:"domains"`
	Enabled      bool     `json:"enabled"`
	Dynamic      bool     `json:"dynamic"` // registered itself through the MCP address
	CreatedBy    *int64   `json:"created_by"`
	CreatedAt    int64    `json:"created_at"`
	UpdatedAt    int64    `json:"updated_at"`
}

func (c OAuthClient) HasGrant(g string) bool {
	for _, x := range c.Grants {
		if x == g {
			return true
		}
	}
	return false
}

const clientCols = "id, client_id, name, secret_hash, redirect_uris, grants, scopes, domains, enabled, dynamic, created_by, created_at, updated_at"

func scanClient(row interface{ Scan(...any) error }) (OAuthClient, error) {
	var c OAuthClient
	var uris, grants, scopes, domains string
	err := row.Scan(&c.ID, &c.ClientID, &c.Name, &c.SecretHash, &uris, &grants, &scopes, &domains, &c.Enabled, &c.Dynamic, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	c.RedirectURIs, c.Grants, c.Scopes = strings.Fields(uris), strings.Fields(grants), strings.Fields(scopes)
	c.Domains = splitList(domains)
	c.Confidential = len(c.SecretHash) > 0
	if c.RedirectURIs == nil {
		c.RedirectURIs = []string{}
	}
	return c, err
}

func (s *Store) OAuthClient(ctx context.Context, clientID string) (OAuthClient, error) {
	return scanClient(s.r.QueryRowContext(ctx, "SELECT "+clientCols+" FROM oauth_clients WHERE client_id = ?", clientID))
}

func (s *Store) OAuthClientByID(ctx context.Context, id int64) (OAuthClient, error) {
	return scanClient(s.r.QueryRowContext(ctx, "SELECT "+clientCols+" FROM oauth_clients WHERE id = ?", id))
}

func (s *Store) ListOAuthClients(ctx context.Context) ([]OAuthClient, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT "+clientCols+" FROM oauth_clients ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OAuthClient{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveOAuthClient creates (ID 0) or updates a client. The secret hash is
// only changed when one is given (or cleared with clearSecret).
func (s *Store) SaveOAuthClient(ctx context.Context, c OAuthClient, secretHash []byte, clearSecret bool) (OAuthClient, error) {
	now := s.unix()
	uris, grants, scopes := strings.Join(c.RedirectURIs, " "), strings.Join(c.Grants, " "), strings.Join(c.Scopes, " ")
	domains := strings.Join(c.Domains, ",")
	if domains == "" {
		domains = "*"
	}
	if c.ID == 0 {
		res, err := s.w.ExecContext(ctx, `INSERT INTO oauth_clients (client_id, name, secret_hash, redirect_uris, grants, scopes, domains, enabled, created_by, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, c.ClientID, c.Name, secretHash, uris, grants, scopes, domains, b2i(c.Enabled), c.CreatedBy, now, now)
		if isUnique(err) {
			return OAuthClient{}, ErrConflict
		}
		if err != nil {
			return OAuthClient{}, err
		}
		id, _ := res.LastInsertId()
		return s.OAuthClientByID(ctx, id)
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE oauth_clients SET name = ?, redirect_uris = ?, grants = ?, scopes = ?, domains = ?, enabled = ?, updated_at = ? WHERE id = ?`,
			c.Name, uris, grants, scopes, domains, b2i(c.Enabled), now, c.ID)); err != nil {
			return err
		}
		if secretHash != nil || clearSecret {
			if _, err := tx.ExecContext(ctx, "UPDATE oauth_clients SET secret_hash = ? WHERE id = ?", secretHash, c.ID); err != nil {
				return err
			}
		}
		// Narrower rights apply at once: refresh tokens and consents of the
		// client are dropped, so the next use asks again.
		for _, q := range []string{"DELETE FROM oauth_refresh_tokens WHERE client_id = ?", "DELETE FROM oauth_consents WHERE client_id = ?"} {
			if _, err := tx.ExecContext(ctx, q, c.ClientID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return OAuthClient{}, err
	}
	return s.OAuthClientByID(ctx, c.ID)
}

func (s *Store) DeleteOAuthClient(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var clientID string
		if err := tx.QueryRowContext(ctx, "SELECT client_id FROM oauth_clients WHERE id = ?", id).Scan(&clientID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		for _, q := range []string{"DELETE FROM oauth_refresh_tokens WHERE client_id = ?", "DELETE FROM oauth_consents WHERE client_id = ?", "DELETE FROM oauth_clients WHERE client_id = ?"} {
			if _, err := tx.ExecContext(ctx, q, clientID); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- consents ----

// Consent returns the scopes a user allowed a client, or nil.
func (s *Store) Consent(ctx context.Context, userID int64, clientID string) []string {
	var scopes string
	if err := s.r.QueryRowContext(ctx, "SELECT scopes FROM oauth_consents WHERE user_id = ? AND client_id = ?", userID, clientID).Scan(&scopes); err != nil {
		return nil
	}
	return strings.Fields(scopes)
}

func (s *Store) SetConsent(ctx context.Context, userID int64, clientID string, scopes []string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO oauth_consents (user_id, client_id, scopes, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (user_id, client_id) DO UPDATE SET scopes = excluded.scopes, created_at = excluded.created_at`,
		userID, clientID, strings.Join(scopes, " "), s.unix())
	return err
}

// UserConsent is one application a user allowed, for their settings page.
type UserConsent struct {
	ClientID   string   `json:"client_id"`
	ClientName string   `json:"client_name"`
	Scopes     []string `json:"scopes"`
	CreatedAt  int64    `json:"created_at"`
}

func (s *Store) ListConsents(ctx context.Context, userID int64) ([]UserConsent, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT c.client_id, coalesce(o.name, c.client_id), c.scopes, c.created_at
		FROM oauth_consents c LEFT JOIN oauth_clients o ON o.client_id = c.client_id WHERE c.user_id = ? ORDER BY c.created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserConsent{}
	for rows.Next() {
		var c UserConsent
		var scopes string
		if err := rows.Scan(&c.ClientID, &c.ClientName, &scopes, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Scopes = strings.Fields(scopes)
		out = append(out, c)
	}
	return out, rows.Err()
}

// RevokeConsent forgets what a user allowed a client and ends its access.
func (s *Store) RevokeConsent(ctx context.Context, userID int64, clientID string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_refresh_tokens WHERE user_id = ? AND client_id = ?", userID, clientID); err != nil {
			return err
		}
		return affected(tx.ExecContext(ctx, "DELETE FROM oauth_consents WHERE user_id = ? AND client_id = ?", userID, clientID))
	})
}

// ---- refresh tokens ----

// RefreshToken is a stored refresh token (by hash).
type RefreshToken struct {
	ID        int64
	Family    string
	ClientID  string
	UserID    int64
	Scopes    []string
	Domains   []string
	ExpiresAt int64
	UsedAt    *int64
	Resource  string // audience of its access tokens; "" for ngmym's API
	IssuedAt  int64  // when its family started (the user signed in)
}

func (s *Store) CreateRefreshToken(ctx context.Context, hash []byte, family, clientID string, userID int64, scopes, domains []string, expiresAt int64, resource string, issuedAt int64) error {
	d := strings.Join(domains, ",")
	if d == "" {
		d = "*"
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO oauth_refresh_tokens (token_hash, family, client_id, user_id, scopes, domains, expires_at, created_at, resource, issued_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, hash, family, clientID, userID, strings.Join(scopes, " "), d, expiresAt, s.unix(), resource, issuedAt)
	return err
}

// ErrTokenReused: a refresh token that was already exchanged came back. Its
// family is revoked.
var ErrTokenReused = errors.New("refresh token reused")

// UseRefreshToken marks a refresh token of a client as used and returns
// it. A token that was used before revokes its family and returns
// ErrTokenReused; an expired or unknown one, or one of another client,
// returns ErrNotFound (and is left alone, so a client cannot burn another
// client's token).
func (s *Store) UseRefreshToken(ctx context.Context, hash []byte, clientID string) (RefreshToken, error) {
	var t RefreshToken
	err := s.write(ctx, func(tx *sql.Tx) error {
		var scopes, domains string
		err := tx.QueryRowContext(ctx, `SELECT id, family, client_id, user_id, scopes, domains, expires_at, used_at, resource, issued_at FROM oauth_refresh_tokens WHERE token_hash = ? AND client_id = ?`, hash, clientID).
			Scan(&t.ID, &t.Family, &t.ClientID, &t.UserID, &scopes, &domains, &t.ExpiresAt, &t.UsedAt, &t.Resource, &t.IssuedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		t.Scopes, t.Domains = strings.Fields(scopes), splitList(domains)
		if t.UsedAt != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_refresh_tokens WHERE family = ?", t.Family); err != nil {
				return err
			}
			return ErrTokenReused
		}
		if t.ExpiresAt <= s.unix() {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, "UPDATE oauth_refresh_tokens SET used_at = ? WHERE id = ?", s.unix(), t.ID)
		return err
	})
	// The revocation of a reused family must be kept: write() rolls back on
	// error, so do it again outside the transaction.
	if errors.Is(err, ErrTokenReused) {
		s.w.ExecContext(ctx, "DELETE FROM oauth_refresh_tokens WHERE family = ?", t.Family)
	}
	return t, err
}

// RevokeRefreshToken deletes the family of a refresh token presented by its
// client (RFC 7009). Unknown tokens are not an error.
func (s *Store) RevokeRefreshToken(ctx context.Context, hash []byte, clientID string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM oauth_refresh_tokens WHERE family IN
		(SELECT family FROM oauth_refresh_tokens WHERE token_hash = ? AND client_id = ?)`, hash, clientID)
	return err
}

// PruneRefreshTokens drops expired tokens and used ones past a grace period.
func (s *Store) PruneRefreshTokens(ctx context.Context) error {
	now := s.unix()
	_, err := s.w.ExecContext(ctx, "DELETE FROM oauth_refresh_tokens WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?)", now, now-86400)
	return err
}

// PruneDynamicClients deletes clients that registered themselves through
// the MCP address more than a day ago and that no user ever allowed. Anyone
// can register one, so unused ones must not pile up.
func (s *Store) PruneDynamicClients(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM oauth_clients WHERE dynamic = 1 AND created_at < ?
		AND client_id NOT IN (SELECT client_id FROM oauth_consents)`, s.unix()-86400)
	return err
}

// CountDynamicClients is how many clients registered themselves.
func (s *Store) CountDynamicClients(ctx context.Context) (int, error) {
	var n int
	err := s.r.QueryRowContext(ctx, "SELECT count(*) FROM oauth_clients WHERE dynamic = 1").Scan(&n)
	return n, err
}
