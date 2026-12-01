package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

// BackupFile is one snapshot of the configuration database.
type BackupFile struct {
	Path string
	Name string
	Size int64
	Time time.Time
}

// ListBackups returns the snapshots in dir, newest first. ngmym takes one
// before every configuration change it applies.
func ListBackups(dir string) ([]BackupFile, error) {
	// "config-" files are the automatic snapshots; "before-restore-" files
	// are what a restore replaced.
	paths, err := filepath.Glob(filepath.Join(dir, "*.db"))
	if err != nil {
		return nil, err
	}
	out := make([]BackupFile, 0, len(paths))
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			out = append(out, BackupFile{Path: p, Name: filepath.Base(p), Size: fi.Size(), Time: fi.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

// Restore replaces the configuration database at dbPath with a backup. The
// server must not be running (the caller holds the data directory lock).
// The database being replaced is kept beside the backups, so a restore can
// itself be undone. It returns where that copy went.
func Restore(ctx context.Context, dbPath, backupPath, backupDir string) (kept string, err error) {
	// Check the backup opens and migrates before touching anything.
	tmp, err := os.CreateTemp(filepath.Dir(dbPath), ".restore-*.db")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer func() {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			os.Remove(tmpPath + suffix)
		}
	}()
	src, err := os.Open(backupPath)
	if err != nil {
		tmp.Close()
		return "", err
	}
	_, err = io.Copy(tmp, src)
	src.Close()
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	st, err := Open(ctx, tmpPath)
	if err != nil {
		return "", fmt.Errorf("%s is not a usable ngmym configuration database: %w", backupPath, err)
	}
	var users int
	// Sessions and API tokens from the time of the backup must not come back
	// to life: some of them may have been revoked since. Everyone signs in
	// again and tokens are created anew.
	for _, q := range []string{"DELETE FROM sessions", "DELETE FROM api_tokens"} {
		if _, err = st.w.ExecContext(ctx, q); err != nil {
			st.Close()
			return "", err
		}
	}
	if users, err = st.CountUsers(ctx); err == nil {
		// Fold the write-ahead log into the file, so the one file is complete.
		_, err = st.w.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	}
	st.Close()
	if err != nil {
		return "", fmt.Errorf("%s is not a usable ngmym configuration database: %w", backupPath, err)
	}
	if users == 0 {
		return "", errors.New("the backup holds no user accounts; restoring it would lock everyone out")
	}

	if _, statErr := os.Stat(dbPath); statErr == nil {
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			return "", err
		}
		kept = filepath.Join(backupDir, "before-restore-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".db")
		cur, err := Open(ctx, dbPath)
		if err != nil {
			return "", fmt.Errorf("the current database cannot be opened to save a copy of it: %w", err)
		}
		_, err = cur.w.ExecContext(ctx, "VACUUM INTO ?", kept)
		cur.Close()
		if err != nil {
			return "", fmt.Errorf("save a copy of the current database: %w", err)
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		os.Remove(dbPath + suffix)
	}
	if err := os.Rename(tmpPath, dbPath); err != nil {
		return kept, err
	}
	// Run as root, the files must stay with the owner of the data directory.
	if os.Geteuid() == 0 {
		if fi, err := os.Stat(filepath.Dir(dbPath)); err == nil {
			if owner, ok := fi.Sys().(*syscall.Stat_t); ok {
				for _, p := range []string{dbPath, kept} {
					if p != "" {
						os.Chown(p, int(owner.Uid), int(owner.Gid))
					}
				}
			}
		}
	}
	return kept, os.Chmod(dbPath, 0o600)
}
