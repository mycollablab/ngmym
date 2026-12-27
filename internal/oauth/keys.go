// Package oauth is ngmym's OAuth 2.0 authorization server and OpenID
// Connect provider (signing keys, tokens, authorization codes), and its
// OpenID Connect client for signing in through an external identity
// provider. The HTTP endpoints are in package api.
//
// Access tokens are JWTs signed with one ES256 key that every node of a
// cluster shares (a sealed setting), so any node can check a token without
// asking the one that issued it. They live 15 minutes; refresh tokens are
// stored (by hash) and rotate on every use.
package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/mycollablab/ngmym/internal/store"
)

// Sealer encrypts secrets kept in the config store (secrets.Box).
type Sealer interface {
	Seal(plaintext []byte, purpose string) ([]byte, error)
	Open(sealed []byte, purpose string) ([]byte, error)
}

const (
	keySetting = "oauth.signing_key"
	keyPurpose = "oauth-signing-key"
)

type storedKey struct {
	KID    string `json:"kid"`
	Sealed []byte `json:"sealed"` // PKCS#8 DER of the private key, sealed
}

// Keys holds the signing key. It is made on first use and kept in the
// shared settings.
type Keys struct {
	st  *store.Store
	box Sealer

	mu  sync.Mutex
	kid string
	key *ecdsa.PrivateKey
}

func NewKeys(st *store.Store, box Sealer) *Keys { return &Keys{st: st, box: box} }

// load reads the key from the settings, making one when there is none.
// reload forces a fresh read: another node may have made the key.
func (k *Keys) load(ctx context.Context, reload bool) (string, *ecdsa.PrivateKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key != nil && !reload {
		return k.kid, k.key, nil
	}
	var sk storedKey
	err := k.st.Setting(ctx, keySetting, &sk)
	switch {
	case err == nil && sk.KID != "":
		der, err := k.box.Open(sk.Sealed, keyPurpose)
		if err != nil {
			return "", nil, fmt.Errorf("open the OAuth signing key: %w", err)
		}
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return "", nil, err
		}
		ec, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return "", nil, errors.New("the OAuth signing key is not an EC key")
		}
		k.kid, k.key = sk.KID, ec
		return k.kid, k.key, nil
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return "", nil, err
	}
	if k.key != nil {
		return k.kid, k.key, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", nil, err
	}
	sealed, err := k.box.Seal(der, keyPurpose)
	if err != nil {
		return "", nil, err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	sum := sha256.Sum256(pub)
	kid := base64.RawURLEncoding.EncodeToString(sum[:12])
	if err := k.st.SetSetting(ctx, keySetting, storedKey{KID: kid, Sealed: sealed}); err != nil {
		return "", nil, err
	}
	k.kid, k.key = kid, key
	return kid, key, nil
}

// JWKS is the public key set (for /oauth/jwks).
func (k *Keys) JWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	kid, key, err := k.load(ctx, false)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}}}, nil
}

// Sign makes a signed JWT of claims with the given type header ("at+jwt"
// for access tokens, "JWT" for id tokens).
func (k *Keys) Sign(ctx context.Context, typ string, claims ...any) (string, error) {
	kid, key, err := k.load(ctx, false)
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts)
	if err != nil {
		return "", err
	}
	b := jwt.Signed(signer)
	for _, c := range claims {
		b = b.Claims(c)
	}
	return b.Serialize()
}

// Verify checks a JWT's signature and type and decodes its claims. Time
// and audience are the caller's to check (see AccessClaims.Valid).
func (k *Keys) Verify(ctx context.Context, token, typ string, out ...any) error {
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return err
	}
	if len(tok.Headers) != 1 {
		return errors.New("one signature expected")
	}
	if got, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string); got != typ {
		return fmt.Errorf("token type %q, want %q", got, typ)
	}
	kid, key, err := k.load(ctx, false)
	if err != nil {
		return err
	}
	if tok.Headers[0].KeyID != kid {
		// The key may have been replaced by another node: read it again.
		if kid, key, err = k.load(ctx, true); err != nil {
			return err
		}
		if tok.Headers[0].KeyID != kid {
			return errors.New("unknown signing key")
		}
	}
	return tok.Claims(&key.PublicKey, out...)
}

// ---- access tokens ----

// Audience of the access tokens: ngmym's own API.
const Audience = "ngmym-api"

// AccessTTL is how long an access token is valid.
const AccessTTL = 15 * time.Minute

// AccessClaims are the claims of an access token beyond the registered ones
// (RFC 9068). Subject is "user:<id>" or "client:<client_id>".
type AccessClaims struct {
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope"`
	Domains  []string `json:"ngmym_domains,omitempty"`
}

// NewAccessToken signs an access token for an audience: Audience (ngmym's
// API) when audience is "", otherwise that resource (the MCP address).
func (k *Keys) NewAccessToken(ctx context.Context, issuer, subject, clientID, scope string, domains []string, audience string, now time.Time) (string, error) {
	jti := make([]byte, 12)
	rand.Read(jti)
	if audience == "" {
		audience = Audience
	}
	return k.Sign(ctx, "at+jwt", jwt.Claims{
		Issuer: issuer, Subject: subject, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
		Expiry: jwt.NewNumericDate(now.Add(AccessTTL)), ID: base64.RawURLEncoding.EncodeToString(jti),
	}, AccessClaims{ClientID: clientID, Scope: scope, Domains: domains})
}

// ParseAccessToken checks an access token and returns its claims. Its
// audience must be ngmym's API or one of the extra audiences given (the MCP
// address). The issuer is not compared: in a cluster each node has its own
// address, and only ngmym nodes hold the signing key.
func (k *Keys) ParseAccessToken(ctx context.Context, token string, now time.Time, extra ...string) (jwt.Claims, AccessClaims, error) {
	var std jwt.Claims
	var ac AccessClaims
	if err := k.Verify(ctx, token, "at+jwt", &std, &ac); err != nil {
		return std, ac, err
	}
	if err := std.ValidateWithLeeway(jwt.Expected{AnyAudience: append(jwt.Audience{Audience}, extra...), Time: now}, 30*time.Second); err != nil {
		return std, ac, err
	}
	if std.Issuer == "" || std.Subject == "" {
		return std, ac, errors.New("incomplete token")
	}
	return std, ac, nil
}

// IDClaims are an id_token's claims beyond the registered ones.
type IDClaims struct {
	Nonce    string `json:"nonce,omitempty"`
	AuthTime int64  `json:"auth_time,omitempty"`
	Name     string `json:"name,omitempty"`
	Email    string `json:"email,omitempty"`
}

// NewIDToken signs an OpenID Connect id_token for a client.
func (k *Keys) NewIDToken(ctx context.Context, issuer, subject, clientID string, extra IDClaims, now time.Time) (string, error) {
	return k.Sign(ctx, "JWT", jwt.Claims{
		Issuer: issuer, Subject: subject, Audience: jwt.Audience{clientID},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	}, extra)
}

// ---- sealed values (authorization requests and codes) ----

// Seal encrypts v for this cluster, with an expiry.
func Seal(box Sealer, purpose string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sealed, err := box.Seal(b, purpose)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open decrypts what Seal made.
func Open(box Sealer, purpose, s string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	b, err := box.Open(raw, purpose)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// PKCEChallenge is the S256 challenge of a code verifier (RFC 7636).
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Spent remembers single-use values (authorization codes) until they expire.
type Spent struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// Use reports whether v is used for the first time, and remembers it.
func (s *Spent) Use(v string, until, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	for k, t := range s.seen {
		if t.Before(now) {
			delete(s.seen, k)
		}
	}
	if _, ok := s.seen[v]; ok {
		return false
	}
	s.seen[v] = until
	return true
}
