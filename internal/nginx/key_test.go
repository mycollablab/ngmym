package nginx

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestKey(t *testing.T) {
	dir := t.TempDir()
	k, err := LoadKey(dir)
	if err != nil || len(k) != 64 {
		t.Fatalf("key: %q %v", k, err)
	}
	if again, _ := LoadKey(dir); again != k {
		t.Fatal("the key changed")
	}
	if fi, _ := os.Stat(filepath.Join(dir, KeyFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", fi.Mode().Perm())
	}
	h := RequireKey(k, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(KeyHeader) != "" {
			t.Error("the key was passed on")
		}
		w.WriteHeader(204)
	}))
	for give, want := range map[string]int{"": 403, "wrong": 403, k: 204} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set(KeyHeader, give)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("key %q: %d, want %d", give, w.Code, want)
		}
	}
}
