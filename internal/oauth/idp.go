package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/mycollablab/ngmym/internal/store"
)

// Signing in through an external identity provider (OpenID Connect,
// authorization code flow with PKCE). Providers are a shared setting, so
// every node of a cluster offers the same ones; client secrets are sealed.

// Provider is one identity provider an administrator set up.
type Provider struct {
	ID           string   `json:"id"`    // short name in URLs: letters, digits, dashes
	Label        string   `json:"label"` // the sign-in button says "Sign in with <label>"
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"` // write-only: reads leave it empty
	Scopes       []string `json:"scopes,omitempty"`        // asked for beyond openid, email and profile
	Enabled      bool     `json:"enabled"`

	SealedSecret []byte `json:"sealed_secret,omitempty"` // stored form of ClientSecret
	HasSecret    bool   `json:"has_secret"`
}

const (
	providersSetting = "auth.oidc_providers"
	secretPurpose    = "oidc-client-secret"
	flowPurpose      = "oidc-flow"
	flowTTL          = 10 * time.Minute
)

var providerIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// IdP signs people in through the configured providers.
type IdP struct {
	st  *store.Store
	box Sealer
	// Client talks to the providers; nil is http.DefaultClient.
	Client *http.Client

	mu    sync.Mutex
	cache map[string]*oidc.Provider // by issuer: discovery documents
}

func NewIdP(st *store.Store, box Sealer) *IdP {
	return &IdP{st: st, box: box, cache: map[string]*oidc.Provider{}}
}

// Providers returns the configured providers, secrets sealed.
func (i *IdP) Providers(ctx context.Context) []Provider {
	ps := []Provider{} // never null in JSON: the interface maps over it
	i.st.Setting(ctx, providersSetting, &ps)
	if ps == nil {
		ps = []Provider{}
	}
	for k := range ps {
		ps[k].HasSecret = len(ps[k].SealedSecret) > 0
		ps[k].ClientSecret = ""
	}
	return ps
}

// Provider returns one enabled provider.
func (i *IdP) Provider(ctx context.Context, id string) (Provider, bool) {
	for _, p := range i.Providers(ctx) {
		if p.ID == id && p.Enabled {
			return p, true
		}
	}
	return Provider{}, false
}

// SaveProviders replaces the providers. A provider saved without a client
// secret keeps the one it had.
func (i *IdP) SaveProviders(ctx context.Context, in []Provider) ([]Provider, error) {
	old := map[string]Provider{}
	for _, p := range i.Providers(ctx) {
		old[p.ID] = p
	}
	seen := map[string]bool{}
	out := make([]Provider, 0, len(in))
	for _, p := range in {
		p.ID, p.Label, p.Issuer, p.ClientID = strings.TrimSpace(p.ID), strings.TrimSpace(p.Label), strings.TrimRight(strings.TrimSpace(p.Issuer), "/"), strings.TrimSpace(p.ClientID)
		if !providerIDRE.MatchString(p.ID) {
			return nil, fmt.Errorf("provider id %q: use lower-case letters, digits and dashes", p.ID)
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("provider id %q is used twice", p.ID)
		}
		seen[p.ID] = true
		if p.Label == "" || len(p.Label) > 60 {
			return nil, fmt.Errorf("provider %s: a label of up to 60 characters is required", p.ID)
		}
		u, err := url.Parse(p.Issuer)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("provider %s: the issuer must be an https:// address", p.ID)
		}
		if p.ClientID == "" {
			return nil, fmt.Errorf("provider %s: a client ID is required", p.ID)
		}
		for _, sc := range p.Scopes {
			if !regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,100}$`).MatchString(sc) {
				return nil, fmt.Errorf("provider %s: scope %q is not valid", p.ID, sc)
			}
		}
		switch {
		case p.ClientSecret != "":
			sealed, err := i.box.Seal([]byte(p.ClientSecret), secretPurpose)
			if err != nil {
				return nil, err
			}
			p.SealedSecret = sealed
		default:
			p.SealedSecret = old[p.ID].SealedSecret
		}
		p.ClientSecret, p.HasSecret = "", false
		out = append(out, p)
	}
	if err := i.st.SetSetting(ctx, providersSetting, out); err != nil {
		return nil, err
	}
	i.mu.Lock()
	i.cache = map[string]*oidc.Provider{}
	i.mu.Unlock()
	return i.Providers(ctx), nil
}

func (i *IdP) discover(ctx context.Context, issuer string) (*oidc.Provider, error) {
	i.mu.Lock()
	p := i.cache[issuer]
	i.mu.Unlock()
	if p != nil {
		return p, nil
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(oidc.ClientContext(dctx, i.Client), issuer)
	if err != nil {
		return nil, fmt.Errorf("the identity provider's discovery document could not be read: %w", err)
	}
	i.mu.Lock()
	i.cache[issuer] = p
	i.mu.Unlock()
	return p, nil
}

func (i *IdP) config(ctx context.Context, p Provider, redirect string) (*oauth2.Config, *oidc.Provider, error) {
	op, err := i.discover(ctx, p.Issuer)
	if err != nil {
		return nil, nil, err
	}
	secret := ""
	if len(p.SealedSecret) > 0 {
		b, err := i.box.Open(p.SealedSecret, secretPurpose)
		if err != nil {
			return nil, nil, fmt.Errorf("open the client secret: %w", err)
		}
		secret = string(b)
	}
	scopes := []string{oidc.ScopeOpenID, "email", "profile"}
	for _, s := range p.Scopes {
		if s != oidc.ScopeOpenID && s != "email" && s != "profile" {
			scopes = append(scopes, s)
		}
	}
	return &oauth2.Config{ClientID: p.ClientID, ClientSecret: secret, Endpoint: op.Endpoint(), RedirectURL: redirect, Scopes: scopes}, op, nil
}

// flow is what the browser carries between Begin and Finish, sealed in a
// cookie: it ties the answer to this browser and this request.
type flow struct {
	Provider string `json:"p"`
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	LinkUser int64  `json:"l,omitempty"` // linking a provider account to a signed-in user
	Return   string `json:"r,omitempty"` // where the interface goes afterwards (a #/ route)
	Expires  int64  `json:"e"`
}

func randomString() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Begin starts a sign-in: it returns the provider's address to send the
// browser to, and the sealed value for the flow cookie.
func (i *IdP) Begin(ctx context.Context, p Provider, redirect string, linkUser int64, ret string, now time.Time) (string, string, error) {
	cfg, _, err := i.config(ctx, p, redirect)
	if err != nil {
		return "", "", err
	}
	f := flow{Provider: p.ID, State: randomString(), Nonce: randomString(), Verifier: oauth2.GenerateVerifier(),
		LinkUser: linkUser, Return: ret, Expires: now.Add(flowTTL).Unix()}
	cookie, err := Seal(i.box, flowPurpose, f)
	if err != nil {
		return "", "", err
	}
	return cfg.AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)), cookie, nil
}

// Claims are what ngmym takes from a provider's id_token.
type Claims struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified *bool  `json:"email_verified"`
	Name          string `json:"name"`
	Username      string `json:"preferred_username"`
}

// Result is a finished sign-in.
type Result struct {
	Provider string
	Claims   Claims
	LinkUser int64
	Return   string
}

// ErrFlow: the answer does not belong to a sign-in this browser started
// (expired, replayed, or forged).
var ErrFlow = errors.New("this sign-in was not started here or took too long; start it again")

// Finish checks the provider's answer and the id_token it leads to.
func (i *IdP) Finish(ctx context.Context, providerID, redirect, code, state, cookie string, now time.Time) (Result, error) {
	var f flow
	if err := Open(i.box, flowPurpose, cookie, &f); err != nil || f.Provider != providerID || f.Expires < now.Unix() || state == "" || state != f.State {
		return Result{}, ErrFlow
	}
	p, ok := i.Provider(ctx, providerID)
	if !ok {
		return Result{}, errors.New("this identity provider is not enabled")
	}
	cfg, op, err := i.config(ctx, p, redirect)
	if err != nil {
		return Result{}, err
	}
	xctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, i.Client), 20*time.Second)
	defer cancel()
	tok, err := cfg.Exchange(xctx, code, oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return Result{}, fmt.Errorf("the identity provider refused the sign-in: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Result{}, errors.New("the identity provider sent no id_token")
	}
	idt, err := op.Verifier(&oidc.Config{ClientID: p.ClientID, Now: func() time.Time { return now }}).Verify(xctx, raw)
	if err != nil {
		return Result{}, fmt.Errorf("the id_token is not valid: %w", err)
	}
	if idt.Nonce != f.Nonce {
		return Result{}, ErrFlow
	}
	var c Claims
	if err := idt.Claims(&c); err != nil {
		return Result{}, err
	}
	c.Subject = idt.Subject
	return Result{Provider: p.ID, Claims: c, LinkUser: f.LinkUser, Return: f.Return}, nil
}
