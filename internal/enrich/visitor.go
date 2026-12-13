package enrich

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Salts gives each UTC day a random salt for the visitor id: a hash of the
// salt, the site, the client address and the User-Agent. Within a day the
// same browser gets the same id, so visitors can be counted without a
// cookie. The salt of a past day is thrown away, so ids of different days
// cannot be linked, and nobody, not even someone with the database, can
// work out the address behind an id by trying every possible one.
//
// Today's salt is kept in a file so a restart does not count everyone again.
type Salts struct {
	path string
	mu   sync.Mutex
	day  int64 // unix day of salt
	salt [16]byte
	// Yesterday's salt stays in memory for a few minutes after midnight,
	// for log lines that arrive late.
	prev      [16]byte
	prevUntil time.Time
	now       func() time.Time
}

type saltFile struct {
	Day  int64  `json:"day"`
	Salt string `json:"salt"`
}

// NewSalts keeps today's salt in path (mode 0600). An empty path keeps it
// in memory only.
func NewSalts(path string) *Salts {
	s := &Salts{path: path, day: -1, now: time.Now}
	if path == "" {
		return s
	}
	if b, err := os.ReadFile(path); err == nil {
		var f saltFile
		if json.Unmarshal(b, &f) == nil {
			if raw, err := hex.DecodeString(f.Salt); err == nil && len(raw) == len(s.salt) {
				s.day = f.Day
				copy(s.salt[:], raw)
			}
		}
	}
	return s
}

func (s *Salts) forDay(day int64) [16]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if day > s.day {
		if day == s.day+1 {
			s.prev, s.prevUntil = s.salt, s.now().Add(10*time.Minute)
		}
		rand.Read(s.salt[:])
		s.day = day
		if s.path != "" {
			b, _ := json.Marshal(saltFile{Day: day, Salt: hex.EncodeToString(s.salt[:])})
			tmp := s.path + ".tmp"
			if os.MkdirAll(filepath.Dir(s.path), 0o750) == nil && os.WriteFile(tmp, b, 0o600) == nil {
				os.Rename(tmp, s.path)
			}
		}
	}
	if day == s.day-1 && s.now().Before(s.prevUntil) {
		return s.prev
	}
	if day < s.day {
		s.prevUntil = time.Time{}
		s.prev = [16]byte{}
		// A late line from an earlier day: its salt is gone. A fixed salt
		// derived from nothing would make these ids linkable, so use a
		// fresh random one: such lines count as separate visitors.
		var r [16]byte
		rand.Read(r[:])
		return r
	}
	return s.salt
}

// Visitor returns the visitor id of a request made at ts (unix microseconds).
func (s *Salts) Visitor(ts int64, host, ip, ua string) uint64 {
	salt := s.forDay(time.UnixMicro(ts).UTC().Unix() / 86400)
	h := sha256.New()
	h.Write(salt[:])
	for _, part := range []string{host, ip, ua} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return binary.LittleEndian.Uint64(sum[:8]) >> 1 // fits a signed 64-bit integer, for clients that read it as one
}
