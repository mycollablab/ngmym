package npmimport

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body, link string
	dir              bool
}

func makeTar(t *testing.T, path string, gz bool, entries []entry) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		switch {
		case e.dir:
			h.Typeflag, h.Size = tar.TypeDir, 0
		case e.link != "":
			h.Typeflag, h.Size, h.Linkname = tar.TypeSymlink, 0, e.link
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	out := buf.Bytes()
	if gz {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		w.Write(out)
		w.Close()
		out = z.Bytes()
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExtractData(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside.txt")
	os.WriteFile(outside, []byte("untouched"), 0o600)
	entries := []entry{
		{name: "data/", dir: true},
		{name: "data/logs/proxy-host-1_access.log", body: strings.Repeat("x", 1000)},
		{name: "data/letsencrypt/archive/npm-1/fullchain3.pem", body: "CHAIN"},
		{name: "data/letsencrypt/archive/npm-1/privkey3.pem", body: "KEY"},
		// certbot's links, listed before the database on purpose.
		{name: "data/letsencrypt/live/npm-1/fullchain.pem", link: "../../archive/npm-1/fullchain3.pem"},
		{name: "data/letsencrypt/live/npm-1/privkey.pem", link: "../../archive/npm-1/privkey3.pem"},
		{name: "data/letsencrypt/credentials/credentials-1", body: "[default]"},
		{name: "data/custom_ssl/npm-2/fullchain.pem", body: "CUSTOM"},
		{name: "data/database.sqlite", body: "SQLITE"},
		{name: "data/keys.json", body: "{}"},
		// Hostile entries: none may have any effect outside the directory.
		{name: "../outside.txt", body: "overwritten"},
		{name: "/tmp/ngmym-archive-test-absolute", body: "absolute"},
		{name: "data/letsencrypt/../../../outside.txt", body: "overwritten"},
		{name: "data/letsencrypt/live/npm-1/escape.pem", link: "../../../../../outside.txt"},
		{name: "data/letsencrypt/live/npm-1/abs.pem", link: outside},
		{name: "data/letsencrypt/evil", link: ".."},
		{name: "data/letsencrypt/evil/planted.txt", body: "through a link"},
	}
	for _, gz := range []bool{true, false} {
		archive := filepath.Join(dir, "npm.tar")
		makeTar(t, archive, gz, entries)
		dest := t.TempDir()
		data, err := ExtractData(archive, dest)
		if err != nil {
			t.Fatalf("gzip=%v: %v", gz, err)
		}
		if data != filepath.Join(dest, "data") {
			t.Errorf("data folder: %s", data)
		}
		for name, want := range map[string]string{
			"database.sqlite":                       "SQLITE",
			"letsencrypt/live/npm-1/fullchain.pem":  "CHAIN", // through certbot's link
			"letsencrypt/live/npm-1/privkey.pem":    "KEY",
			"letsencrypt/credentials/credentials-1": "[default]",
			"custom_ssl/npm-2/fullchain.pem":        "CUSTOM",
		} {
			if b, err := os.ReadFile(filepath.Join(data, name)); err != nil || string(b) != want {
				t.Errorf("gzip=%v %s: %q %v", gz, name, b, err)
			}
		}
		// Only what the importer reads is unpacked.
		for _, name := range []string{"logs", "keys.json"} {
			if _, err := os.Lstat(filepath.Join(data, name)); !os.IsNotExist(err) {
				t.Errorf("%s was unpacked", name)
			}
		}
		// Nothing escaped, and no link points out.
		if b, _ := os.ReadFile(outside); string(b) != "untouched" {
			t.Fatalf("a file outside the directory was changed: %q", b)
		}
		if _, err := os.Lstat("/tmp/ngmym-archive-test-absolute"); !os.IsNotExist(err) {
			os.Remove("/tmp/ngmym-archive-test-absolute")
			t.Fatal("an absolute path from the archive was written")
		}
		for _, name := range []string{"letsencrypt/live/npm-1/escape.pem", "letsencrypt/live/npm-1/abs.pem", "planted.txt"} {
			if _, err := os.Lstat(filepath.Join(data, name)); !os.IsNotExist(err) {
				t.Errorf("%s exists after unpacking", name)
			}
		}
		// A link to a directory is never made (the name may exist as a plain folder).
		if fi, err := os.Lstat(filepath.Join(data, "letsencrypt/evil")); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			t.Error("a link to a directory was created")
		}
		if _, err := os.Lstat(filepath.Join(dest, "planted.txt")); !os.IsNotExist(err) {
			t.Error("a file was written through a link")
		}
		fi, _ := os.Stat(filepath.Join(data, "letsencrypt/archive/npm-1/privkey3.pem"))
		if fi == nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("unpacked key mode: %v", fi)
		}
	}

	// The folder's content at the archive's root works too.
	archive := filepath.Join(dir, "flat.tgz")
	makeTar(t, archive, true, []entry{{name: "./database.sqlite", body: "SQLITE"}, {name: "./letsencrypt/renewal/npm-1.conf", body: "x"}})
	dest := t.TempDir()
	if data, err := ExtractData(archive, dest); err != nil || data != dest {
		t.Errorf("flat archive: %s %v", data, err)
	}
	// Not an archive of the data folder, and not an archive at all.
	makeTar(t, archive, true, []entry{{name: "something/else.txt", body: "x"}})
	if _, err := ExtractData(archive, t.TempDir()); err == nil || !strings.Contains(err.Error(), "database.sqlite") {
		t.Errorf("archive without a database: %v", err)
	}
	os.WriteFile(archive, []byte("this is not a tar file at all, just some text that is long enough to be read as a header block............................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................"), 0o600)
	if _, err := ExtractData(archive, t.TempDir()); err == nil {
		t.Error("a text file was accepted as an archive")
	}
	if IsArchive(dir) || !IsArchive(archive) {
		t.Error("IsArchive: a folder is not an archive, a file is")
	}
}
