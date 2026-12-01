// Package store is the SQLite control-plane database: users, hosts, settings
// and apply history. It is the source of truth for the nginx configuration.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

var (
	ErrNotFound    = errors.New("not found")
	ErrDomainTaken = errors.New("domain is already used by another host")
	ErrConflict    = errors.New("already exists")
)

// Store holds two handles: a single write connection, so writers queue in Go
// instead of failing with SQLITE_BUSY, and a read pool.
type Store struct {
	w, r *sql.DB
	path string
	now  func() time.Time
}

// Open opens (creating if needed) the database and applies migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	dsn := func(extra string) string {
		q := url.Values{}
		for _, p := range []string{"journal_mode(WAL)", "synchronous(NORMAL)", "foreign_keys(ON)", "busy_timeout(5000)"} {
			q.Add("_pragma", p)
		}
		return "file:" + path + "?" + q.Encode() + extra
	}
	w, err := sql.Open("sqlite", dsn("&_txlock=immediate"))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open("sqlite", dsn(""))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	s := &Store{w: w, r: r, path: path, now: time.Now}
	if err := s.migrate(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

func (s *Store) unix() int64 { return s.now().Unix() }

// write runs fn in a BEGIN IMMEDIATE transaction on the write connection.
func (s *Store) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// read runs fn in a read transaction: one consistent snapshot.
func (s *Store) read(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(tx)
}

// migrate applies embedded migrations in order. PRAGMA user_version holds the
// number of the last one applied; migrations are linear and forward-only.
func (s *Store) migrate(ctx context.Context) error {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	var current int
	if err := s.w.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	for _, name := range names {
		n, err := strconv.Atoi(strings.SplitN(filepath.Base(name), "_", 2)[0])
		if err != nil {
			return fmt.Errorf("migration %s: name must start with a number", name)
		}
		if n <= current {
			continue
		}
		body, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		err = s.write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", n))
			return err
		})
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		current = n
	}
	return nil
}

// Backup writes an online snapshot into dir and keeps the newest keep files.
func (s *Store) Backup(ctx context.Context, dir string, keep int) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := filepath.Join(dir, "config-"+s.now().UTC().Format("20060102T150405.000000000Z")+".db")
	if _, err := s.w.ExecContext(ctx, "VACUUM INTO ?", name); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "config-*.db"))
	sort.Strings(old)
	for i := 0; i < len(old)-keep; i++ {
		os.Remove(old[i])
	}
	return name, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// ExecForTest runs one write statement. Tests in other packages use it to
// place rows for features that have no API yet.
func (s *Store) ExecForTest(ctx context.Context, query string, args ...any) error {
	_, err := s.w.ExecContext(ctx, query, args...)
	return err
}

// execer is what nextID needs: a transaction or the write connection.
type execer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// nextID returns an id for a new row of table that was never used before,
// not even by a row since deleted (see migration 0008).
func nextID(ctx context.Context, q execer, table string) (id int64, err error) {
	err = q.QueryRowContext(ctx, `SELECT 1 + max(
		(SELECT coalesce(max(id), 0) FROM `+table+`),
		coalesce((SELECT id FROM id_floor WHERE tbl = ?), 0))`, table).Scan(&id)
	return id, err
}
