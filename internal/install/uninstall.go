package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// Uninstall reverses an install by walking its manifest backwards. Data is
// kept unless purge is set.
func Uninstall(ctx context.Context, dataDir, confDir, nginxBin string, purge bool, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("ngmym uninstall must run as root")
	}
	m, err := loadManifest(dataDir)
	if err != nil {
		return fmt.Errorf("read install manifest: %w", err)
	}
	// After a plain uninstall only the data is left; --purge then just
	// removes it.
	if len(m.Entries) == 0 && !purge {
		return fmt.Errorf("no install manifest found in %s; nothing to undo (pass --data-dir if ngmym was installed elsewhere)", dataDir)
	}
	if bin, err := FindNginx(nginxBin); err == nil {
		nginxBin = bin
	}
	kept := undoEntries(ctx, m, 0, nginxBin, purge, out)
	if purge {
		for _, dir := range []string{confDir, dataDir} {
			if err := os.RemoveAll(dir); err != nil {
				fmt.Fprintf(out, "  could not remove %s: %v\n", dir, err)
			} else {
				fmt.Fprintf(out, "  removed %s\n", dir)
			}
		}
		// What the installer left beside the configuration file: earlier
		// versions of it, kept when a re-run changed it. The directory goes
		// too if nothing else is in it.
		etc := filepath.Dir(configPath)
		if old, _ := filepath.Glob(configPath + ".before-*"); len(old) > 0 {
			for _, f := range old {
				os.Remove(f)
			}
			fmt.Fprintf(out, "  removed %d earlier version(s) of %s\n", len(old), filepath.Base(configPath))
		}
		os.Remove(filepath.Join(etc, ".installed.json"))
		os.Remove(etc) // only succeeds when empty
		return nil
	}
	os.Remove(m.path)
	if len(kept) > 0 {
		fmt.Fprintf(out, "\nKept (use --purge to delete): %s\n", strings.Join(kept, ", "))
	}
	return nil
}

// undo rolls back the entries a failed install added.
func undo(ctx context.Context, m *Manifest, from int, nginxBin string, out io.Writer) {
	undoEntries(ctx, m, from, nginxBin, false, out)
	m.Entries = m.Entries[:from]
	if from == 0 {
		os.Remove(m.path)
	} else {
		m.save()
	}
}

// undoEntries undoes entries[from:] in reverse order and returns the
// directories it left in place because they still hold data.
func undoEntries(ctx context.Context, m *Manifest, from int, nginxBin string, purge bool, out io.Writer) (kept []string) {
	say := func(format string, a ...any) { fmt.Fprintf(out, "  "+format+"\n", a...) }
	nginxTouched := false
	for i := len(m.Entries) - 1; i >= from; i-- {
		e := m.Entries[i]
		switch e.Kind {
		case "unit":
			run(ctx, "systemctl", "disable", "--now", "ngmym")
			os.Remove(e.Path)
			run(ctx, "systemctl", "daemon-reload")
			say("stopped and removed the ngmym service")
		case "file":
			if err := os.Remove(e.Path); err == nil {
				say("removed %s", e.Path)
			}
			if e.Path == binaryPath {
				os.Remove(binaryPath + ".previous") // kept by the last upgrade
			}
			nginxTouched = nginxTouched || strings.HasSuffix(e.Path, "00-ngmym.conf")
		case "edit":
			// Take out exactly the block we added. The backup is not
			// restored: the file may have been changed since for other reasons.
			if src, err := os.ReadFile(e.Path); err == nil {
				if cleaned, ok := removeMarkerBlock(src); ok {
					fi, _ := os.Stat(e.Path)
					if err := os.WriteFile(e.Path, cleaned, fi.Mode().Perm()); err == nil {
						say("removed the ngmym include from %s", e.Path)
						nginxTouched = true
					}
				}
			}
			os.Remove(e.Backup)
		case "group_member":
			if u, g, ok := strings.Cut(e.Extra, ":"); ok {
				run(ctx, "gpasswd", "-d", u, g)
			}
		case "user":
			if _, err := run(ctx, "userdel", e.Extra); err == nil {
				say("removed user %s", e.Extra)
			}
		case "dir":
			// Only directories without files go (empty subdirectories count as
			// empty), unless they are being purged anyway.
			if err := removeEmptyTree(e.Path); err != nil && !os.IsNotExist(err) && !purge {

				kept = append(kept, e.Path)
			}
		}
	}
	if nginxTouched && nginxBin != "" {
		if _, err := run(ctx, nginxBin, "-t"); err != nil {
			say("warning: nginx -t fails after removing the ngmym include: %v", err)
		} else if _, err := run(ctx, nginxBin, "-s", "reload"); err == nil {
			say("reloaded nginx without ngmym")
		}
	}
	return kept
}

// removeEmptyTree removes dir if it holds nothing but empty directories. Any
// file anywhere below keeps the directories leading to it.
func removeEmptyTree(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			removeEmptyTree(filepath.Join(dir, e.Name()))
		}
	}
	return os.Remove(dir) // fails if anything is left
}
