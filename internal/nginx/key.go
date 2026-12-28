package nginx

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// KeyHeader carries Params.Key on requests nginx sends to ngmym's sockets.
const KeyHeader = "X-Ngmym-Key"

// KeyFile is where the key lives, in ngmym's data directory.
const KeyFile = "nginx.key"

// LoadKey returns the key nginx proves itself with, creating it on first
// use. It is readable by ngmym only; nginx gets it through its (master
// read) configuration.
func LoadKey(dataDir string) (string, error) {
	path := filepath.Join(dataDir, KeyFile)
	if b, err := os.ReadFile(path); err == nil {
		if k := strings.TrimSpace(string(b)); len(k) == 64 {
			return k, nil
		}
		return "", errors.New(path + " is damaged; delete it and restart ngmym")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	k := hex.EncodeToString(raw)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return LoadKey(dataDir) // created meanwhile
	}
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(k + "\n"); err != nil {
		f.Close()
		return "", err
	}
	return k, f.Close()
}

// RequireKey refuses requests on a socket that do not carry the key, so
// only nginx (not any process of the nginx worker group) is believed about
// the visitor's address and the host. An empty key checks nothing.
func RequireKey(key string, next http.Handler) http.Handler {
	if key == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(KeyHeader)), []byte(key)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Header.Del(KeyHeader)
		next.ServeHTTP(w, r)
	})
}
