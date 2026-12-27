package mcpsvc

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// downloads keeps large results for a short while behind unguessable links,
// so the model gets a link instead of the data. A link is a capability: it
// works without signing in, for its lifetime only.
type downloads struct {
	mu    sync.Mutex
	items map[string]download
	size  int
}

type download struct {
	name, ctype string
	body        []byte
	until       time.Time
}

const (
	downloadTTL   = 10 * time.Minute
	downloadMax   = 20 << 20  // one result
	downloadTotal = 200 << 20 // all results kept at once
)

func newDownloads() *downloads { return &downloads{items: map[string]download{}} }

func (d *downloads) put(origin, name, ctype string, body []byte) (string, time.Duration, error) {
	if len(body) > downloadMax {
		return "", 0, errors.New("more than 20 MB")
	}
	b := make([]byte, 24)
	rand.Read(b)
	token := base64.RawURLEncoding.EncodeToString(b)
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, v := range d.items {
		if v.until.Before(now) {
			d.size -= len(v.body)
			delete(d.items, k)
		}
	}
	if d.size+len(body) > downloadTotal {
		return "", 0, errors.New("too many downloads are waiting; try again later")
	}
	d.items[token] = download{name, ctype, body, now.Add(downloadTTL)}
	d.size += len(body)
	return origin + "/dl/" + token + "/" + url.PathEscape(name), downloadTTL, nil
}

func (d *downloads) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	item, ok := d.items[r.PathValue("token")]
	d.mu.Unlock()
	if !ok || item.until.Before(time.Now()) {
		http.Error(w, "this download has expired; run the query again", http.StatusNotFound)
		return
	}
	h := w.Header()
	h.Set("Content-Type", item.ctype)
	h.Set("Content-Disposition", "attachment; filename=\""+item.name+"\"")
	h.Set("Content-Length", strconv.Itoa(len(item.body)))
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.Write(item.body)
}
