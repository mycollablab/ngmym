package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
)

// ErrInUse means the row is still referenced and cannot be deleted.
var ErrInUse = errors.New("still in use")

// ---- ACME accounts ----

type ACMEAccount struct {
	ID           int64
	Email        string
	Directory    string // directory name, e.g. "letsencrypt"
	KeyEnc       []byte // sealed PEM private key
	Registration string // JSON from the CA
}

func (s *Store) ACMEAccount(ctx context.Context, email, directory string) (ACMEAccount, error) {
	var a ACMEAccount
	err := s.r.QueryRowContext(ctx,
		`SELECT id, email, directory, key_enc, registration FROM acme_accounts WHERE email = ? AND directory = ?`,
		email, directory).Scan(&a.ID, &a.Email, &a.Directory, &a.KeyEnc, &a.Registration)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

func (s *Store) ACMEAccountByID(ctx context.Context, id int64) (ACMEAccount, error) {
	var a ACMEAccount
	err := s.r.QueryRowContext(ctx,
		`SELECT id, email, directory, key_enc, registration FROM acme_accounts WHERE id = ?`, id).
		Scan(&a.ID, &a.Email, &a.Directory, &a.KeyEnc, &a.Registration)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// SaveACMEAccount inserts the account, or updates the registration of the
// existing one for (email, directory), and returns its id.
func (s *Store) SaveACMEAccount(ctx context.Context, a ACMEAccount) (int64, error) {
	var id int64
	err := s.w.QueryRowContext(ctx,
		`INSERT INTO acme_accounts (email, directory, key_enc, registration, created_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(email, directory) DO UPDATE SET registration = excluded.registration
		 RETURNING id`, a.Email, a.Directory, a.KeyEnc, a.Registration, s.unix()).Scan(&id)
	return id, err
}

// ---- DNS credentials ----

type DNSCredential struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	ConfigEnc []byte `json:"-"` // sealed JSON
}

func (s *Store) CreateDNSCredential(ctx context.Context, name, provider string, configEnc []byte) (DNSCredential, error) {
	res, err := s.w.ExecContext(ctx, `INSERT INTO dns_credentials (name, provider, config_enc) VALUES (?, ?, ?)`, name, provider, configEnc)
	if isUnique(err) {
		return DNSCredential{}, ErrConflict
	}
	if err != nil {
		return DNSCredential{}, err
	}
	id, _ := res.LastInsertId()
	return DNSCredential{ID: id, Name: name, Provider: provider}, nil
}

func (s *Store) DNSCredential(ctx context.Context, id int64) (DNSCredential, error) {
	var c DNSCredential
	err := s.r.QueryRowContext(ctx, `SELECT id, name, provider, config_enc FROM dns_credentials WHERE id = ?`, id).
		Scan(&c.ID, &c.Name, &c.Provider, &c.ConfigEnc)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

func (s *Store) ListDNSCredentials(ctx context.Context) ([]DNSCredential, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, name, provider FROM dns_credentials ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DNSCredential{}
	for rows.Next() {
		var c DNSCredential
		if err := rows.Scan(&c.ID, &c.Name, &c.Provider); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) DeleteDNSCredential(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM certificates WHERE dns_credential_id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrInUse
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM dns_credentials WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ---- certificates ----

type Certificate struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	Source          string   `json:"source"`
	Domains         []string `json:"domains"`
	ACMEAccountID   *int64   `json:"-"`
	Email           string   `json:"email"`     // of the ACME account
	Directory       string   `json:"directory"` // of the ACME account
	Challenge       string   `json:"challenge"`
	DNSCredentialID *int64   `json:"dns_credential_id"`
	KeyType         string   `json:"key_type"`
	Status          string   `json:"status"` // pending|valid|renewing|error|expired
	NotBefore       *int64   `json:"not_before"`
	NotAfter        *int64   `json:"not_after"`
	RenewAfter      *int64   `json:"renew_after"`
	LastError       *string  `json:"last_error"`
	Fingerprint     *string  `json:"fingerprint"`
	Failures        int      `json:"failures"`
	CreatedAt       int64    `json:"created_at"`
	UpdatedAt       int64    `json:"updated_at"`
}

const certSelect = `SELECT c.id, c.name, c.source, c.acme_account_id, coalesce(a.email, ''), coalesce(a.directory, ''),
	coalesce(c.challenge, ''), c.dns_credential_id, c.key_type, c.status, c.not_before, c.not_after, c.renew_after,
	c.last_error, c.fingerprint, c.failures, c.created_at, c.updated_at
	FROM certificates c LEFT JOIN acme_accounts a ON a.id = c.acme_account_id `

func (s *Store) queryCerts(ctx context.Context, where string, args ...any) ([]Certificate, error) {
	out := []Certificate{}
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, certSelect+where+" ORDER BY c.id", args...)
		if err != nil {
			return err
		}
		byID := map[int64]int{}
		for rows.Next() {
			c := Certificate{Domains: []string{}}
			if err := rows.Scan(&c.ID, &c.Name, &c.Source, &c.ACMEAccountID, &c.Email, &c.Directory, &c.Challenge,
				&c.DNSCredentialID, &c.KeyType, &c.Status, &c.NotBefore, &c.NotAfter, &c.RenewAfter, &c.LastError,
				&c.Fingerprint, &c.Failures, &c.CreatedAt, &c.UpdatedAt); err != nil {
				rows.Close()
				return err
			}
			byID[c.ID] = len(out)
			out = append(out, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		drows, err := tx.QueryContext(ctx, `SELECT certificate_id, domain FROM certificate_domains ORDER BY domain`)
		if err != nil {
			return err
		}
		defer drows.Close()
		for drows.Next() {
			var id int64
			var d string
			if err := drows.Scan(&id, &d); err != nil {
				return err
			}
			if i, ok := byID[id]; ok {
				out[i].Domains = append(out[i].Domains, d)
			}
		}
		return drows.Err()
	})
	// A valid certificate past its end date reads as expired.
	now := s.unix()
	for i := range out {
		sort.Strings(out[i].Domains)
		if out[i].Status == "valid" && out[i].NotAfter != nil && *out[i].NotAfter < now {
			out[i].Status = "expired"
		}
	}
	return out, err
}

func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	return s.queryCerts(ctx, "")
}

func (s *Store) Certificate(ctx context.Context, id int64) (Certificate, error) {
	cs, err := s.queryCerts(ctx, "WHERE c.id = ?", id)
	if err != nil {
		return Certificate{}, err
	}
	if len(cs) == 0 {
		return Certificate{}, ErrNotFound
	}
	return cs[0], nil
}

// CertificatesDue returns ACME certificates whose renewal time has come,
// including ones whose last attempt failed and whose backoff has passed.
func (s *Store) CertificatesDue(ctx context.Context) ([]Certificate, error) {
	return s.queryCerts(ctx, "WHERE c.source = 'acme' AND c.status IN ('valid', 'error') AND c.renew_after IS NOT NULL AND c.renew_after < ?", s.unix())
}

// CertificatesInterrupted returns certificates left mid-issuance by a
// restart.
func (s *Store) CertificatesInterrupted(ctx context.Context) ([]Certificate, error) {
	return s.queryCerts(ctx, "WHERE c.source = 'acme' AND c.status IN ('pending', 'renewing')")
}

// CreateCertificate stores a pending ACME certificate request.
func (s *Store) CreateCertificate(ctx context.Context, c Certificate) (Certificate, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		newID, err := nextID(ctx, tx, "certificates")
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO certificates (id, name, source, acme_account_id, challenge, dns_credential_id, key_type, status, created_at, updated_at)
			 VALUES (?, ?, 'acme', ?, ?, ?, ?, 'pending', ?, ?)`,
			newID, c.Name, c.ACMEAccountID, c.Challenge, c.DNSCredentialID, c.KeyType, now, now)
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		for _, d := range c.Domains {
			if _, err := tx.ExecContext(ctx, `INSERT INTO certificate_domains (certificate_id, domain) VALUES (?, ?)`, c.ID, d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Certificate{}, err
	}
	return s.Certificate(ctx, c.ID)
}

// SetCertificateStatus moves a certificate to pending or renewing.
func (s *Store) SetCertificateStatus(ctx context.Context, id int64, status string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE certificates SET status = ?, updated_at = ? WHERE id = ?`, status, s.unix(), id)
	return err
}

// CertificateIssued records a successful issuance or renewal.
func (s *Store) CertificateIssued(ctx context.Context, id, notBefore, notAfter, renewAfter int64, fingerprint string) error {
	_, err := s.w.ExecContext(ctx,
		`UPDATE certificates SET status = 'valid', not_before = ?, not_after = ?, renew_after = ?, fingerprint = ?,
		 last_error = NULL, failures = 0, updated_at = ? WHERE id = ?`,
		notBefore, notAfter, renewAfter, fingerprint, s.unix(), id)
	return err
}

// CertificateFailed records a failed attempt and when to try again. A
// certificate that was valid before stays usable on disk; only its status
// says the renewal is failing.
func (s *Store) CertificateFailed(ctx context.Context, id int64, errText string, retryAt int64) error {
	_, err := s.w.ExecContext(ctx,
		`UPDATE certificates SET status = 'error', last_error = ?, failures = failures + 1, renew_after = ?, updated_at = ? WHERE id = ?`,
		errText, retryAt, s.unix(), id)
	return err
}

// DeleteCertificate refuses while a host still uses the certificate.
func (s *Store) DeleteCertificate(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var n int
		err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM proxy_hosts WHERE certificate_id = ?1)
			+ (SELECT count(*) FROM redirection_hosts WHERE certificate_id = ?1)
			+ (SELECT count(*) FROM dead_hosts WHERE certificate_id = ?1)
			+ (SELECT count(*) FROM streams WHERE certificate_id = ?1)`, id).Scan(&n)
		if err != nil {
			return err
		}
		if n > 0 {
			return ErrInUse
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ---- certificate authorities ----

type ACMECA struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Label        string `json:"label"`
	DirectoryURL string `json:"directory_url"`
	EABKid       string `json:"eab_kid,omitempty"`
	EABHMACEnc   []byte `json:"-"`
	HasEAB       bool   `json:"has_eab"`
	CACert       string `json:"ca_cert,omitempty"`
	Builtin      bool   `json:"builtin"`
}

const caSelect = `SELECT id, name, label, directory_url, coalesce(eab_kid, ''), eab_hmac_enc, coalesce(ca_cert, ''), builtin FROM acme_cas `

func scanCA(row interface{ Scan(...any) error }) (ACMECA, error) {
	var c ACMECA
	err := row.Scan(&c.ID, &c.Name, &c.Label, &c.DirectoryURL, &c.EABKid, &c.EABHMACEnc, &c.CACert, &c.Builtin)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	c.HasEAB = c.EABKid != ""
	return c, err
}

func (s *Store) ACMECAByName(ctx context.Context, name string) (ACMECA, error) {
	return scanCA(s.r.QueryRowContext(ctx, caSelect+"WHERE name = ?", name))
}

func (s *Store) ListACMECAs(ctx context.Context) ([]ACMECA, error) {
	rows, err := s.r.QueryContext(ctx, caSelect+"ORDER BY builtin DESC, name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ACMECA{}
	for rows.Next() {
		c, err := scanCA(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CreateACMECA(ctx context.Context, c ACMECA) (ACMECA, error) {
	var kid, cert any
	if c.EABKid != "" {
		kid = c.EABKid
	}
	if c.CACert != "" {
		cert = c.CACert
	}
	_, err := s.w.ExecContext(ctx,
		`INSERT INTO acme_cas (name, label, directory_url, eab_kid, eab_hmac_enc, ca_cert, builtin, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
		c.Name, c.Label, c.DirectoryURL, kid, c.EABHMACEnc, cert, s.unix())
	if isUnique(err) {
		return ACMECA{}, ErrConflict
	}
	if err != nil {
		return ACMECA{}, err
	}
	return s.ACMECAByName(ctx, c.Name)
}

// DeleteACMECA refuses for the built-in CAs and while an account (and so a
// certificate) still belongs to the CA.
func (s *Store) DeleteACMECA(ctx context.Context, id int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var name string
		var builtin bool
		err := tx.QueryRowContext(ctx, `SELECT name, builtin FROM acme_cas WHERE id = ?`, id).Scan(&name, &builtin)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM certificates c JOIN acme_accounts a ON a.id = c.acme_account_id WHERE a.directory = ?`, name).Scan(&n); err != nil {
			return err
		}
		if builtin || n > 0 {
			return ErrInUse
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM acme_accounts WHERE directory = ?`, name); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM acme_cas WHERE id = ?`, id)
		return err
	})
}

// CreateCustomCertificate records an uploaded certificate. It is never
// renewed by ngmym; renew_after stays NULL.
func (s *Store) CreateCustomCertificate(ctx context.Context, name string, domains []string, notBefore, notAfter int64, fingerprint string) (Certificate, error) {
	var id int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		newID, err := nextID(ctx, tx, "certificates")
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO certificates (id, name, source, key_type, status, not_before, not_after, fingerprint, created_at, updated_at)
			 VALUES (?, ?, 'custom', 'custom', 'valid', ?, ?, ?, ?, ?)`, newID, name, notBefore, notAfter, fingerprint, now, now)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		for _, d := range domains {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO certificate_domains (certificate_id, domain) VALUES (?, ?)`, id, d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Certificate{}, err
	}
	return s.Certificate(ctx, id)
}
