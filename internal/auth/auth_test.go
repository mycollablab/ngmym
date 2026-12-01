package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("unexpected PHC string: %s", h)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Error("the right password was rejected")
	}
	if VerifyPassword(h, "correct horse batterY") || VerifyPassword(h, "") {
		t.Error("a wrong password was accepted")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Error("two hashes of the same password are identical (no salt?)")
	}
	for _, bad := range []string{"", "plain", "$argon2id$v=19$m=19456,t=2,p=1$salt", "$bcrypt$x$y$z$w",
		"$argon2id$v=19$m=99999999,t=2,p=1$c2FsdA$aGFzaA", "$argon2id$v=19$m=19456,t=2,p=0$c2FsdA$aGFzaA"} {
		if VerifyPassword(bad, "x") {
			t.Errorf("malformed hash %q verified", bad)
		}
	}
}

func TestTokens(t *testing.T) {
	a, ha, _ := NewToken(TokenPrefix)
	b, hb, _ := NewToken(TokenPrefix)
	if a == b || bytes.Equal(ha, hb) || !strings.HasPrefix(a, TokenPrefix) || len(a) < 40 {
		t.Errorf("tokens: %q %q", a, b)
	}
	if !bytes.Equal(HashToken(a), ha) {
		t.Error("HashToken does not match NewToken's hash")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(3, time.Minute)
	now := time.Unix(1000, 0)
	for i := range 3 {
		if !l.Allowed("k", now) {
			t.Fatalf("blocked after %d failures", i)
		}
		l.Fail("k", now)
	}
	if l.Allowed("k", now) {
		t.Error("not blocked after 3 failures")
	}
	if !l.Allowed("other", now) {
		t.Error("another key is blocked")
	}
	if !l.Allowed("k", now.Add(61*time.Second)) {
		t.Error("still blocked after the window")
	}
	l.Fail("k", now)
	l.Reset("k")
	if !l.Allowed("k", now) {
		t.Error("blocked after reset")
	}
}
