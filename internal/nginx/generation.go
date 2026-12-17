package nginx

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Meta is the content of a generation's GENERATION file.
type Meta struct {
	ID      int64     `json:"id"`
	Hash    string    `json:"hash"`
	Created time.Time `json:"created"`
}

func genName(id int64) string { return fmt.Sprintf("%06d", id) }

func genDir(confDir string, id int64) string {
	return filepath.Join(confDir, "generations", genName(id))
}

// writeGeneration writes files to generations/<id>.tmp, syncs them and
// renames the directory into place, so a generation is either complete or
// absent.
func writeGeneration(p Params, id int64, files Files, hash string, now time.Time) error {
	// http.conf includes the bot lists, which live outside the generations.
	if err := EnsureBotLists(p.ConfDir); err != nil {
		return err
	}
	final := genDir(p.ConfDir, id)
	tmp := final + ".tmp"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	probe, err := probeConf(p, id)
	if err != nil {
		return err
	}
	meta, _ := json.Marshal(Meta{ID: id, Hash: hash, Created: now.UTC()})
	all := Files{"probe.conf": probe, "GENERATION": append(meta, '\n')}
	for name, body := range files {
		all[name] = body
	}
	// hosts/ must exist even when empty: http.conf includes hosts/*.conf.
	for _, dir := range []string{tmp, filepath.Join(tmp, "hosts"), filepath.Join(tmp, "errors"), filepath.Join(tmp, "access")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	workerDirs := map[string]bool{}
	for name, body := range all {
		path := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := writeFileSync(path, body, 0o640); err != nil {
			return err
		}
		if workerReadable(name) {
			// Every directory between the generation and the file.
			for dir := filepath.Dir(path); dir != tmp && strings.HasPrefix(dir, tmp); dir = filepath.Dir(dir) {
				workerDirs[dir] = true
			}
		}
	}
	// Workers, not only the master, read error pages and htpasswd files.
	// Hand those (and the directories leading to them) to the worker group;
	// everything else stays readable by the owner and the master only.
	if p.WorkerGID > 0 {
		paths := []string{tmp, filepath.Join(tmp, "errors"), filepath.Join(tmp, "access")}
		for dir := range workerDirs {
			paths = append(paths, dir)
		}
		for name := range all {
			if workerReadable(name) {
				paths = append(paths, filepath.Join(tmp, name))
			}
		}
		for _, path := range paths {
			if err := os.Chown(path, -1, p.WorkerGID); err != nil {
				return fmt.Errorf("hand %s to the nginx worker group: %w", path, err)
			}
		}
	}
	if err := os.RemoveAll(final); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	return syncDir(filepath.Dir(final))
}

func writeFileSync(path string, body []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// swapLive atomically points the live symlink at generation id.
func swapLive(confDir string, id int64) error {
	tmp := filepath.Join(confDir, "live.new")
	os.Remove(tmp)
	if err := os.Symlink(filepath.Join("generations", genName(id)), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(confDir, "live")); err != nil {
		return err
	}
	return syncDir(confDir)
}

// LiveMeta describes the generation the live symlink points at.
func LiveMeta(confDir string) (Meta, error) {
	return readMeta(filepath.Join(confDir, "live"))
}

func readMeta(dir string) (Meta, error) {
	var m Meta
	b, err := os.ReadFile(filepath.Join(dir, "GENERATION"))
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

// generationIDs lists the complete generations on disk, ascending.
func generationIDs(confDir string) []int64 {
	entries, _ := os.ReadDir(filepath.Join(confDir, "generations"))
	var ids []int64
	for _, e := range entries {
		if id, err := strconv.ParseInt(e.Name(), 10, 64); err == nil && e.IsDir() {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// prune keeps the newest keep generations plus the protected ones.
func prune(confDir string, keep int, protect ...int64) {
	ids := generationIDs(confDir)
	for i := 0; i < len(ids)-keep; i++ {
		protected := false
		for _, p := range protect {
			protected = protected || p == ids[i]
		}
		if !protected {
			os.RemoveAll(genDir(confDir, ids[i]))
		}
	}
}
