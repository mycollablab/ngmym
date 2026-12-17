package bots

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"math/bits"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx"
)

// The challenge: nginx sends a request without a valid cookie to
// nginx.ChallengePath, which ngmym answers through the bots socket with a page
// that makes the browser find a nonce such that SHA-256(seed ":" nonce) starts
// with the host's number of zero bits. The answer goes to verifyPath; when it
// is right, ngmym sets the cookie nginx checks with secure_link:
//
//	ngmym_e = expiry (Unix seconds)
//	ngmym_h = base64url(MD5(expiry "|" address "|" host id "|" secret))
//
// The seed is signed and names the address, the host and the time, so an
// answer cannot be computed in advance or used from somewhere else.

const (
	verifyPath = "/.well-known/ngmym/verify"
	seedMaxAge = 15 * time.Minute
)

// ChallengeHandler answers the requests nginx passes to the bots socket.
func (m *Manager) ChallengeHandler() http.Handler {
	mux := http.NewServeMux()
	// Any method: nginx sends whatever request lacked a cookie here.
	mux.HandleFunc(nginx.ChallengePath, m.servePage)
	mux.HandleFunc("POST "+verifyPath, m.serveVerify)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	return mux
}

// request facts nginx passes along in headers it sets itself.
func (m *Manager) challengeFor(r *http.Request) (rule hostRule, hostID uint32, addr string, ok bool) {
	id, err := strconv.ParseUint(r.Header.Get("X-Ngmym-Host"), 10, 32)
	if err != nil {
		return rule, 0, "", false
	}
	rule, ok = (*m.hosts.Load())[uint32(id)]
	addr = r.Header.Get("X-Real-IP")
	if !ok || !rule.bots.ChallengeOn() || rule.secret == "" || net.ParseIP(addr) == nil {
		return rule, 0, "", false
	}
	return rule, uint32(id), addr, true
}

func seedMAC(secret string, ts int64, addr string, hostID uint32) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("ngmym-seed|" + strconv.FormatInt(ts, 10) + "|" + addr + "|" + strconv.FormatUint(uint64(hostID), 10)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:18])
}

func (m *Manager) newSeed(secret string, addr string, hostID uint32) string {
	ts := m.opt.Now().Unix()
	return strconv.FormatInt(ts, 10) + "." + seedMAC(secret, ts, addr, hostID)
}

// checkSeed reports whether seed was made by newSeed for this address and
// host, recently enough.
func (m *Manager) checkSeed(seed, secret, addr string, hostID uint32) bool {
	tsText, mac, ok := strings.Cut(seed, ".")
	if !ok {
		return false
	}
	ts, err := strconv.ParseInt(tsText, 10, 64)
	if err != nil {
		return false
	}
	age := m.opt.Now().Sub(time.Unix(ts, 0))
	if age < -time.Minute || age > seedMaxAge {
		return false
	}
	return hmac.Equal([]byte(mac), []byte(seedMAC(secret, ts, addr, hostID)))
}

// leadingZeroBits counts the zero bits at the start of SHA-256(seed ":" nonce).
func leadingZeroBits(seed, nonce string) int {
	sum := sha256.Sum256([]byte(seed + ":" + nonce))
	n := 0
	for _, b := range sum {
		if b == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(b)
	}
	return n
}

// CookieHash is the value of ngmym_h for the given expiry, address and host:
// what nginx's secure_link_md5 line computes. MD5 is what secure_link
// supports, and the point is that nginx checks the cookie by itself. The
// secret comes last (no length extension), the expiry must parse as a number
// (no collision garbage), and a forged cookie would only skip a bot
// challenge, not grant access to anything.
func CookieHash(expires int64, addr string, hostID uint32, secret string) string {
	sum := md5.Sum([]byte(strconv.FormatInt(expires, 10) + "|" + addr + "|" + strconv.FormatUint(uint64(hostID), 10) + "|" + secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (m *Manager) servePage(w http.ResponseWriter, r *http.Request) {
	rule, hostID, addr, ok := m.challengeFor(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	nonce := make([]byte, 12)
	rand.Read(nonce)
	scriptNonce := hex.EncodeToString(nonce)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+scriptNonce+"'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	// 403 keeps the page out of caches and search results; browsers show
	// it all the same.
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return
	}
	challengePage.Execute(w, struct {
		Seed, Nonce, Verify string
		Bits                int
	}{m.newSeed(rule.secret, addr, hostID), scriptNonce, verifyPath, rule.bots.Difficulty()})
}

func (m *Manager) serveVerify(w http.ResponseWriter, r *http.Request) {
	rule, hostID, addr, ok := m.challengeFor(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	seed, nonce := r.PostForm.Get("seed"), r.PostForm.Get("nonce")
	if len(nonce) > 32 || !m.checkSeed(seed, rule.secret, addr, hostID) {
		http.Error(w, "the check expired; reload the page", http.StatusForbidden)
		return
	}
	if leadingZeroBits(seed, nonce) < rule.bots.Difficulty() {
		http.Error(w, "wrong answer", http.StatusForbidden)
		return
	}
	hours := rule.bots.CookieHours()
	expires := m.opt.Now().Add(time.Duration(hours) * time.Hour).Unix()
	secure := r.Header.Get("X-Forwarded-Proto") == "https"
	for _, c := range []*http.Cookie{
		{Name: "ngmym_e", Value: strconv.FormatInt(expires, 10)},
		{Name: "ngmym_h", Value: CookieHash(expires, addr, hostID, rule.secret)},
	} {
		c.Path, c.MaxAge, c.HttpOnly, c.Secure, c.SameSite = "/", hours*3600, true, secure, http.SameSiteLaxMode
		http.SetCookie(w, c)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// challengePage works without any outside resource. SHA-256 is computed in
// script because crypto.subtle only exists on HTTPS pages and is slow for
// many small inputs; the work runs in slices so the page stays responsive.
var challengePage = template.Must(template.New("challenge").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>One moment...</title>
<style>
  :root { color-scheme: light dark; --bg: #f6f7f9; --card: #fff; --text: #1d2330; --muted: #5d6675; --bar: #d9dde4; --fill: #3a6df0; }
  @media (prefers-color-scheme: dark) { :root { --bg: #12151b; --card: #1b2029; --text: #e6e9ef; --muted: #9aa3b2; --bar: #2c3340; --fill: #6c93ff; } }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--bg); color: var(--text);
    font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  main { background: var(--card); padding: 28px 32px; border-radius: 12px; max-width: 420px; margin: 16px; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
  h1 { font-size: 18px; margin: 0 0 8px; }
  p { margin: 0 0 16px; color: var(--muted); }
  .bar { height: 6px; border-radius: 3px; background: var(--bar); overflow: hidden; }
  .bar div { height: 100%; width: 0; background: var(--fill); transition: width .2s; }
</style>
</head>
<body>
<main>
  <h1>Checking your browser</h1>
  <p id="msg">This site keeps automated traffic out. Your browser is solving a short puzzle; the page opens by itself in a moment.</p>
  <div class="bar" aria-hidden="true"><div id="fill"></div></div>
  <noscript><p>This check needs JavaScript. Turn it on and reload the page.</p></noscript>
</main>
<script nonce="{{.Nonce}}">
(function () {
  var seed = {{.Seed}}, need = {{.Bits}}, verify = {{.Verify}};
  var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,
    0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,
    0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,
    0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
    0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  var W = new Int32Array(64);
  // The first 32 bits of SHA-256 of an ASCII string.
  function head(s) {
    var n = s.length, blocks = ((n + 9 + 63) >> 6), buf = new Uint8Array(blocks * 64), i;
    for (i = 0; i < n; i++) buf[i] = s.charCodeAt(i);
    buf[n] = 0x80;
    var bitsLen = n * 8, end = buf.length;
    buf[end - 4] = bitsLen >>> 24; buf[end - 3] = bitsLen >>> 16; buf[end - 2] = bitsLen >>> 8; buf[end - 1] = bitsLen;
    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a, h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    for (var off = 0; off < end; off += 64) {
      for (i = 0; i < 16; i++) W[i] = buf[off + 4 * i] << 24 | buf[off + 4 * i + 1] << 16 | buf[off + 4 * i + 2] << 8 | buf[off + 4 * i + 3];
      for (i = 16; i < 64; i++) {
        var x = W[i - 15], y = W[i - 2];
        var s0 = (x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ (x >>> 3);
        var s1 = (y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ (y >>> 10);
        W[i] = W[i - 16] + s0 + W[i - 7] + s1 | 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (i = 0; i < 64; i++) {
        var S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
        var t1 = h + S1 + (e & f ^ ~e & g) + K[i] + W[i] | 0;
        var S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
        var t2 = S0 + (a & b ^ a & c ^ b & c) | 0;
        h = g; g = f; f = e; e = d + t1 | 0; d = c; c = b; b = a; a = t1 + t2 | 0;
      }
      h0 = h0 + a | 0; h1 = h1 + b | 0; h2 = h2 + c | 0; h3 = h3 + d | 0; h4 = h4 + e | 0; h5 = h5 + f | 0; h6 = h6 + g | 0; h7 = h7 + h | 0;
    }
    return h0 >>> 0;
  }
  var limit = Math.pow(2, 32 - need), expected = Math.pow(2, need), nonce = 0, prefix = seed + ":";
  var fill = document.getElementById("fill"), msg = document.getElementById("msg");
  function step() {
    for (var stop = nonce + 20000; nonce < stop; nonce++) {
      if (head(prefix + nonce) < limit) return done(String(nonce));
    }
    fill.style.width = Math.min(95, 100 * nonce / expected / 1.5) + "%";
    setTimeout(step, 0);
  }
  function done(answer) {
    fill.style.width = "100%";
    var x = new XMLHttpRequest();
    x.open("POST", verify);
    x.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
    x.onload = function () {
      if (x.status === 204) { location.reload(); return; }
      msg.textContent = "The check did not pass. Reload the page to try again.";
    };
    x.onerror = function () { msg.textContent = "The check could not be sent. Reload the page to try again."; };
    x.send("seed=" + encodeURIComponent(seed) + "&nonce=" + encodeURIComponent(answer));
  }
  setTimeout(step, 50);
})();
</script>
</body>
</html>
`))
