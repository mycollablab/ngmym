package npmimport

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// An archive of NPM's data folder can be imported directly. It is unpacked
// into a private directory first; only what the importer reads is unpacked
// (the database and the certificate folders, not NPM's logs).
//
// The archive is somebody's backup and is treated as untrusted: entries
// cannot land outside the directory, links cannot point out of it, and size
// and number of files are bounded.

const (
	maxArchiveFiles = 100_000
	maxArchiveFile  = 256 << 20 // one file
	maxArchiveTotal = 2 << 30   // everything unpacked
)

// wanted reports whether an entry (relative to the data folder) is something
// the importer reads.
func wanted(rel string) bool {
	return rel == "database.sqlite" || strings.HasPrefix(rel, "letsencrypt/") || strings.HasPrefix(rel, "custom_ssl/")
}

// IsArchive reports whether path is a file (as opposed to NPM's data folder
// itself).
func IsArchive(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// ExtractData unpacks a tar or tar.gz archive of NPM's data folder into
// dest, which must exist and be empty, and returns the folder inside dest
// that holds database.sqlite. The archive may contain the folder itself
// ("data/database.sqlite") or its content ("database.sqlite").
func ExtractData(archive, dest string) (string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return "", err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	var r io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return "", fmt.Errorf("%s: %w", archive, err)
		}
		defer gz.Close()
		r = gz
	}
	// Everything is created through this root: the operating system refuses
	// any path that would leave it, also through a link made earlier.
	root, err := os.OpenRoot(dest)
	if err != nil {
		return "", err
	}
	defer root.Close()

	tr := tar.NewReader(r)
	var prefix string // what precedes database.sqlite in the archive
	found := false
	var links [][2]string
	files, total := 0, int64(0)
	// The database may come after other entries, so the prefix is not known
	// while reading. Entries are unpacked under their own names and the
	// data folder is located afterwards.
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("%s is not a readable tar archive: %w", archive, err)
		}
		name := path.Clean(strings.TrimPrefix(strings.ReplaceAll(h.Name, "\\", "/"), "./"))
		if name == "." || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			continue // never outside dest
		}
		// Which part of the name is inside the data folder?
		rel, ok := insideData(name)
		if !ok || !wanted(rel) {
			continue
		}
		if files++; files > maxArchiveFiles {
			return "", fmt.Errorf("%s holds more than %d files", archive, maxArchiveFiles)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o700); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if h.Size > maxArchiveFile {
				return "", fmt.Errorf("%s: %s is larger than %d MB", archive, name, maxArchiveFile>>20)
			}
			if total += h.Size; total > maxArchiveTotal {
				return "", fmt.Errorf("%s unpacks to more than %d GB", archive, maxArchiveTotal>>30)
			}
			if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
				return "", err
			}
			out, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return "", err
			}
			_, err = io.Copy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return "", err
			}
			if rel == "database.sqlite" && !found {
				prefix, found = strings.TrimSuffix(name, "database.sqlite"), true
			}
		case tar.TypeSymlink:
			// certbot's live/ folder is links into archive/. Made after the
			// files, and only when they stay inside the data folder.
			links = append(links, [2]string{name, h.Linkname})
		}
		// Devices, hard links and the rest have no business in a backup of
		// this folder and are left out.
	}
	if !found {
		return "", fmt.Errorf("%s holds no database.sqlite: it does not look like an archive of NPM's data folder", archive)
	}
	for _, l := range links {
		name, target := l[0], l[1]
		resolved := path.Clean(path.Join(path.Dir(name), target))
		if path.IsAbs(target) || resolved == ".." || strings.HasPrefix(resolved, "../") || !strings.HasPrefix(resolved+"/", prefix) && prefix != "" {
			continue
		}
		// certbot links files, nothing else: a link is made only to a file
		// that was unpacked.
		if fi, err := root.Lstat(resolved); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
			return "", err
		}
		if err := root.Symlink(target, name); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return filepath.Join(dest, filepath.FromSlash(prefix)), nil
}

// insideData splits an archive entry name into the part inside NPM's data
// folder. The folder may be the archive's root or any directory in it; the
// names that identify it are the ones the importer reads.
func insideData(name string) (string, bool) {
	parts := strings.Split(name, "/")
	for i, p := range parts {
		if p == "database.sqlite" && i == len(parts)-1 || p == "letsencrypt" || p == "custom_ssl" {
			return strings.Join(parts[i:], "/"), true
		}
	}
	return "", false
}
