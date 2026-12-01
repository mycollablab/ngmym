// Package acme issues and renews certificates from Let's Encrypt for nginx.
// HTTP-01 challenges are answered in process (nginx proxies them to a unix
// socket); DNS-01 challenges are solved through AWS Route 53.
package acme

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	legolog "github.com/go-acme/lego/v4/log"
	"github.com/go-acme/lego/v4/registration"

	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
)

// Certificate authorities are rows in the acme_cas table: Let's Encrypt and
// its staging environment ship with ngmym, and users add others (see CAInput).
// DNS providers are plugins (see plugins.go).

// KeyTypes maps the API's key_type values to lego's.
var KeyTypes = map[string]certcrypto.KeyType{
	"ec256":   certcrypto.EC256,
	"ec384":   certcrypto.EC384,
	"rsa2048": certcrypto.RSA2048,
	"rsa4096": certcrypto.RSA4096,
}

const (
	purposeAccountKey = "acme_accounts.key_enc"
	purposeDNSConfig  = "dns_credentials.config_enc"
	purposeEABHMAC    = "acme_cas.eab_hmac_enc"
)

// Applier is what the manager needs from the nginx applier.
type Applier interface {
	Apply(ctx context.Context, userID int64) (nginx.Result, error)
	Reload(ctx context.Context) (nginx.Result, error)
}

type Options struct {
	// Active says whether this node issues and renews certificates. In a
	// cluster one node does; the others receive the files. nil means yes.
	Active func() bool
	// ChallengeFallback answers an HTTP-01 challenge this node does not
	// know: in a cluster the CA's request can land on any node, and the
	// token is with the node that asked for the certificate.
	ChallengeFallback func(ctx context.Context, token string) (keyAuth string, ok bool)
	CertsDir          string // <conf dir>/certs
	SocketPath        string // <run dir>/acme.sock
	SocketGroup       string // nginx worker group, which connects to the socket

	PluginsDir string // executable DNS plugins live in <PluginsDir>/dns

	// For tests; the zero values are right for production.
	DNSOptions []dns01.ChallengeOption
	Now        func() time.Time
}

type Manager struct {
	dns     dnsReach
	Plugins *Registry

	st      *store.Store
	box     *secrets.Box
	applier Applier
	opt     Options
	log     *slog.Logger
	http01  *http01Provider
	kick    chan struct{}
	queue   chan int64
	mu      sync.Mutex
	queued  map[int64]bool
}

func New(st *store.Store, box *secrets.Box, applier Applier, opt Options, log *slog.Logger) *Manager {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	// lego prints progress with the standard logger; ngmym reports outcomes itself.
	legolog.Logger = stdlog.New(io.Discard, "", 0)
	m := &Manager{Plugins: NewRegistry(opt.PluginsDir), st: st, box: box, applier: applier, opt: opt, log: log,
		http01: &http01Provider{tokens: map[string]string{}, fallback: opt.ChallengeFallback}, kick: make(chan struct{}, 1), queue: make(chan int64, 1024), queued: map[int64]bool{}}
	for _, p := range m.Plugins.Problems() {
		log.Warn("DNS plugin not loaded", "problem", p)
	}
	return m
}

// CreateDNSCredential validates values against the plugin of the given type
// and stores them encrypted.
func (m *Manager) CreateDNSCredential(ctx context.Context, name, typ string, values map[string]string) (store.DNSCredential, error) {
	plugin, ok := m.Plugins.Get(typ)
	if !ok {
		return store.DNSCredential{}, fmt.Errorf("%w: unknown DNS provider %q", ErrBadRequest, typ)
	}
	if err := plugin.Validate(values); err != nil {
		return store.DNSCredential{}, err
	}
	// Building the provider catches bad values (a malformed URL, half a key
	// pair) now instead of at the first issuance. Nothing is contacted.
	if _, err := plugin.New(values); err != nil {
		return store.DNSCredential{}, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return store.DNSCredential{}, err
	}
	sealed, err := m.box.Seal(raw, purposeDNSConfig)
	if err != nil {
		return store.DNSCredential{}, err
	}
	return m.st.CreateDNSCredential(ctx, name, typ, sealed)
}

// CAInput defines an additional certificate authority.
type CAInput struct {
	Name         string // stable key: lowercase letters, digits, - and _
	Label        string
	DirectoryURL string
	EABKid       string // external account binding, when the CA requires it
	EABHMAC      string // base64url, as the CA hands it out
	CACert       string // PEM; trust anchor of a private CA's ACME endpoint
}

// CreateCA stores a user-defined certificate authority.
func (m *Manager) CreateCA(ctx context.Context, in CAInput) (store.ACMECA, error) {
	bad := func(msg string) (store.ACMECA, error) {
		return store.ACMECA{}, fmt.Errorf("%w: %s", ErrBadRequest, msg)
	}
	u, err := url.Parse(in.DirectoryURL)
	switch {
	case !nameRE.MatchString(in.Name):
		return bad("name must start with a letter and hold only lowercase letters, digits, - and _")
	case in.Label == "" || len(in.Label) > 100:
		return bad("label is required (at most 100 characters)")
	case err != nil || u.Scheme != "https" || u.Host == "" || len(in.DirectoryURL) > 500:
		return bad("directory_url must be an https URL")
	case (in.EABKid == "") != (in.EABHMAC == ""):
		return bad("eab_kid and eab_hmac go together")
	case len(in.EABKid) > 500 || len(in.EABHMAC) > 500 || len(in.CACert) > 64<<10:
		return bad("a field is too long")
	}
	if in.CACert != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(in.CACert)) {
		return bad("ca_cert holds no PEM certificate")
	}
	ca := store.ACMECA{Name: in.Name, Label: in.Label, DirectoryURL: in.DirectoryURL, EABKid: in.EABKid, CACert: in.CACert}
	if in.EABHMAC != "" {
		if ca.EABHMACEnc, err = m.box.Seal([]byte(in.EABHMAC), purposeEABHMAC); err != nil {
			return store.ACMECA{}, err
		}
	}
	return m.st.CreateACMECA(ctx, ca)
}

// httpClient returns the client for talking to a CA: the system trust store,
// plus the CA's own anchor when it has one.
func httpClient(ca store.ACMECA) (*http.Client, error) {
	if ca.CACert == "" {
		return nil, nil // lego's default
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(ca.CACert)) {
		return nil, errors.New("the CA's ca_cert holds no certificate")
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{RootCAs: pool},
		TLSHandshakeTimeout: 30 * time.Second,
	}}, nil
}

// ---- HTTP-01 ----

// http01Provider keeps challenge tokens in memory and serves them; nginx
// proxies /.well-known/acme-challenge/ to the socket it listens on.
type http01Provider struct {
	mu       sync.RWMutex
	tokens   map[string]string
	fallback func(ctx context.Context, token string) (string, bool)
}

// Challenge returns the answer to a challenge this node is running.
func (m *Manager) Challenge(token string) (string, bool) {
	m.http01.mu.RLock()
	defer m.http01.mu.RUnlock()
	k, ok := m.http01.tokens[token]
	return k, ok
}

func (m *Manager) active() bool { return m.opt.Active == nil || m.opt.Active() }

// Kick makes the manager look for certificates that need work now, instead
// of at its next six-hourly check (new pending certificates arrived from
// another node, or this node just became the one that issues).
func (m *Manager) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func (p *http01Provider) Present(domain, token, keyAuth string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens[token] = keyAuth
	return nil
}

func (p *http01Provider) CleanUp(domain, token, keyAuth string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.tokens, token)
	return nil
}

func (p *http01Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	p.mu.RLock()
	keyAuth, found := p.tokens[token]
	p.mu.RUnlock()
	if ok && !found && r.Method == http.MethodGet && p.fallback != nil && token != "" && len(token) < 200 {
		keyAuth, found = p.fallback(r.Context(), token)
	}
	if !ok || !found || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, keyAuth)
}

func (m *Manager) listen() (net.Listener, error) {
	return ListenUnix(m.opt.SocketPath, m.opt.SocketGroup)
}

// ListenUnix opens a unix socket that nginx workers (members of group, a
// name or a gid) can connect to and nobody else. Unlike a loopback TCP port,
// no other local account can take the address while ngmym is down.
func ListenUnix(path, group string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, fmt.Errorf("%s is in use: another ngmym is running", path)
	}
	os.Remove(path) // stale
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// nginx workers need write permission to connect.
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	if g := group; g != "" {
		gid, err := strconv.Atoi(g)
		if err != nil {
			grp, lerr := user.LookupGroup(g)
			if lerr != nil {
				ln.Close()
				return nil, lerr
			}
			gid, _ = strconv.Atoi(grp.Gid)
		}
		if err := os.Chown(path, -1, gid); err != nil {
			ln.Close()
			return nil, err
		}
	}
	return ln, nil
}

// ---- lifecycle ----

// Run serves challenges, processes the issue queue and schedules renewals
// until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) error {
	ln, err := m.listen()
	if err != nil {
		return fmt.Errorf("acme challenge socket: %w", err)
	}
	srv := &http.Server{Handler: m.http01, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	defer func() {
		srv.Close()
		os.Remove(m.opt.SocketPath)
	}()

	// Anything a restart interrupted starts over.
	if certs, err := m.st.CertificatesInterrupted(ctx); err == nil {
		for _, c := range certs {
			m.enqueue(c.ID)
		}
	}
	go m.schedule(ctx)

	for {
		select {
		case <-ctx.Done():
			return nil
		case id := <-m.queue:
			m.mu.Lock()
			delete(m.queued, id)
			m.mu.Unlock()
			m.process(ctx, id)
		}
	}
}

// schedule looks for certificates due for renewal every six hours, with
// jitter so a fleet does not hit the CA at the same moment.
func (m *Manager) schedule(ctx context.Context) {
	for {
		if m.active() {
			certs, err := m.st.CertificatesDue(ctx)
			if err != nil && ctx.Err() == nil {
				m.log.Warn("renewal check failed", "err", err)
			}
			for _, c := range certs {
				m.enqueue(c.ID)
			}
			// Requests made on another node arrive as pending certificates.
			if pending, err := m.st.CertificatesInterrupted(ctx); err == nil {
				for _, c := range pending {
					m.enqueue(c.ID)
				}
			}
		}
		wait := 6*time.Hour + time.Duration(rand.Int64N(int64(30*time.Minute)))
		select {
		case <-ctx.Done():
			return
		case <-m.kick:
		case <-time.After(wait):
		}
	}
}

func (m *Manager) enqueue(id int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.queued[id] {
		return true
	}
	select {
	case m.queue <- id:
		m.queued[id] = true
		return true
	default:
		return false
	}
}

// ---- requests ----

// Request describes a new certificate.
type Request struct {
	Name            string
	Domains         []string // validated and normalized by the caller
	Email           string
	Directory       string // name of a certificate authority (acme_cas.name)
	Challenge       string // http-01 | dns-01
	DNSCredentialID *int64
	KeyType         string // key of KeyTypes
}

var ErrBadRequest = errors.New("invalid certificate request")

// prepare checks a request and returns the ACME account it will use,
// creating the account's key when the email is new for that authority.
func (m *Manager) prepare(ctx context.Context, r *Request) (int64, error) {
	if _, err := m.st.ACMECAByName(ctx, r.Directory); err != nil {
		return 0, fmt.Errorf("%w: unknown certificate authority", ErrBadRequest)
	}
	if _, ok := KeyTypes[r.KeyType]; !ok {
		return 0, fmt.Errorf("%w: unknown key_type", ErrBadRequest)
	}
	switch r.Challenge {
	case "http-01":
		for _, d := range r.Domains {
			if strings.HasPrefix(d, "*.") {
				return 0, fmt.Errorf("%w: wildcard domains need the dns-01 challenge", ErrBadRequest)
			}
		}
		r.DNSCredentialID = nil
	case "dns-01":
		if r.DNSCredentialID == nil {
			return 0, fmt.Errorf("%w: dns-01 needs a dns_credential_id", ErrBadRequest)
		}
		if _, err := m.st.DNSCredential(ctx, *r.DNSCredentialID); err != nil {
			return 0, fmt.Errorf("%w: unknown dns_credential_id", ErrBadRequest)
		}
	default:
		return 0, fmt.Errorf("%w: challenge must be http-01 or dns-01", ErrBadRequest)
	}
	return m.ensureAccount(ctx, r.Email, r.Directory)
}

// Create stores a pending certificate and queues its issuance. The result
// arrives asynchronously in the certificate's status.
func (m *Manager) Create(ctx context.Context, r Request) (store.Certificate, error) {
	accountID, err := m.prepare(ctx, &r)
	if err != nil {
		return store.Certificate{}, err
	}
	c, err := m.st.CreateCertificate(ctx, store.Certificate{Name: r.Name, Domains: r.Domains, ACMEAccountID: &accountID,
		Challenge: r.Challenge, DNSCredentialID: r.DNSCredentialID, KeyType: r.KeyType})
	if err != nil {
		return c, err
	}
	m.enqueue(c.ID)
	return c, nil
}

// Renew queues an immediate renewal.
func (m *Manager) Renew(ctx context.Context, id int64) error {
	c, err := m.st.Certificate(ctx, id)
	if err != nil {
		return err
	}
	if c.Source != "acme" {
		return fmt.Errorf("%w: an uploaded certificate cannot be renewed here; upload its replacement", ErrBadRequest)
	}
	status := "renewing"
	if c.NotAfter == nil {
		status = "pending" // never issued yet
	}
	if err := m.st.SetCertificateStatus(ctx, id, status); err != nil {
		return err
	}
	if !m.enqueue(id) {
		return errors.New("the issue queue is full, try again later")
	}
	return nil
}

// Delete removes a certificate and its files.
func (m *Manager) Delete(ctx context.Context, id int64) error {
	if err := m.st.DeleteCertificate(ctx, id); err != nil {
		return err
	}
	return os.RemoveAll(m.certDir(id))
}

func (m *Manager) certDir(id int64) string {
	return filepath.Join(m.opt.CertsDir, strconv.FormatInt(id, 10))
}

// ensureAccount returns the account for (email, directory), creating its key
// if needed. Registration with the CA happens on first use.
func (m *Manager) ensureAccount(ctx context.Context, email, directory string) (int64, error) {
	if a, err := m.st.ACMEAccount(ctx, email, directory); err == nil {
		return a.ID, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return 0, err
	}
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return 0, err
	}
	sealed, err := m.box.Seal(certcrypto.PEMEncode(key), purposeAccountKey)
	if err != nil {
		return 0, err
	}
	return m.st.SaveACMEAccount(ctx, store.ACMEAccount{Email: email, Directory: directory, KeyEnc: sealed, Registration: "{}"})
}

// ---- issuance ----

type acmeUser struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

func (m *Manager) process(ctx context.Context, id int64) {
	if !m.active() {
		return // another node issues; the result arrives with the next sync
	}
	c, err := m.st.Certificate(ctx, id)
	if err != nil {
		return // deleted while queued
	}
	renewal := c.NotAfter != nil
	if renewal {
		m.st.SetCertificateStatus(ctx, id, "renewing")
	}
	if err := m.issue(ctx, c); err != nil {
		if ctx.Err() != nil {
			return // shutting down; the interrupted certificate is picked up at next start
		}
		// 1 h, 2 h, 4 h ... capped at a day.
		backoff := time.Hour << min(c.Failures, 5)
		if backoff > 24*time.Hour {
			backoff = 24 * time.Hour
		}
		msg := err.Error()
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		m.st.CertificateFailed(ctx, id, msg, m.opt.Now().Add(backoff).Unix())
		m.log.Error("certificate issuance failed", "certificate", id, "domains", c.Domains, "retry_in", backoff, "err", err)
		return
	}
	m.log.Info("certificate issued", "certificate", id, "domains", c.Domains, "renewal", renewal)

	// A first issuance changes the rendered configuration (hosts using the
	// certificate gain TLS); a renewal only needs nginx to reread the files.
	res, err := m.applier.Apply(ctx, 0)
	if err == nil && res.Status != nginx.StatusApplied {
		// Unchanged, or the database holds a change nginx rejects: the live
		// configuration already points at this certificate's files, so a
		// reload is what makes nginx read the new ones.
		if renewal || res.Status == nginx.StatusUnchanged {
			res, err = m.applier.Reload(ctx)
		}
	}
	if err != nil {
		m.log.Error("nginx apply after issuance failed", "certificate", id, "err", err)
	} else if !res.OK() {
		m.log.Error("nginx apply after issuance failed", "certificate", id, "status", res.Status, "err", res.Error)
	}
}

func (m *Manager) issue(ctx context.Context, c store.Certificate) error {
	if c.ACMEAccountID == nil {
		return errors.New("certificate has no ACME account")
	}
	account, err := m.st.ACMEAccountByID(ctx, *c.ACMEAccountID)
	if err != nil {
		return fmt.Errorf("load ACME account: %w", err)
	}
	keyPEM, err := m.box.Open(account.KeyEnc, purposeAccountKey)
	if err != nil {
		return err
	}
	key, err := certcrypto.ParsePEMPrivateKey(keyPEM)
	if err != nil {
		return fmt.Errorf("account key: %w", err)
	}
	u := &acmeUser{email: account.Email, key: key}
	var reg registration.Resource
	if json.Unmarshal([]byte(account.Registration), &reg) == nil && reg.URI != "" {
		u.reg = &reg
	}

	ca, err := m.st.ACMECAByName(ctx, account.Directory)
	if err != nil {
		return fmt.Errorf("certificate authority %q: %w", account.Directory, err)
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = ca.DirectoryURL
	cfg.Certificate.KeyType = KeyTypes[c.KeyType]
	if hc, err := httpClient(ca); err != nil {
		return err
	} else if hc != nil {
		cfg.HTTPClient = hc
	}
	client, err := lego.NewClient(cfg)
	if err != nil {
		return err
	}
	if u.reg == nil {
		var r *registration.Resource
		if ca.EABKid != "" {
			hmac, oerr := m.box.Open(ca.EABHMACEnc, purposeEABHMAC)
			if oerr != nil {
				return oerr
			}
			r, err = client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
				TermsOfServiceAgreed: true, Kid: ca.EABKid, HmacEncoded: string(hmac)})
		} else {
			r, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		}
		if err != nil {
			return fmt.Errorf("register ACME account: %w", err)
		}
		u.reg = r
		raw, _ := json.Marshal(r)
		account.Registration = string(raw)
		if _, err := m.st.SaveACMEAccount(ctx, account); err != nil {
			return err
		}
	}

	switch c.Challenge {
	case "http-01":
		err = client.Challenge.SetHTTP01Provider(m.http01)
	case "dns-01":
		var provider challenge.Provider
		if provider, err = m.dnsProvider(ctx, c); err == nil {
			opts := m.opt.DNSOptions
			if opts == nil {
				if direct, why := m.dns.directDNS(time.Now()); !direct {
					// The record cannot be checked from here: wait, then
					// let the certificate authority judge.
					m.log.Warn("not checking the DNS challenge record from this server before validation", "reason", why, "wait", blindWait, "certificate", c.ID)
					opts = []dns01.ChallengeOption{dns01.PropagationWait(blindWait, true)}
				} else {
					opts = []dns01.ChallengeOption{dns01.WrapPreCheck(patientCheck(checkGrace, time.Now, func(fqdn string, lastErr error) {
						m.log.Warn("the DNS challenge record is not visible from this server; asking the certificate authority anyway", "record", fqdn, "after", checkGrace, "last_error", lastErr, "certificate", c.ID)
					}))}
				}
			}
			err = client.Challenge.SetDNS01Provider(provider, opts...)
		}
	default:
		err = fmt.Errorf("unknown challenge %q", c.Challenge)
	}
	if err != nil {
		return err
	}

	// A fresh key with every issuance; lego puts the first domain in the CN.
	// The order can take minutes (DNS propagation) and the library offers no
	// way to cancel it. On shutdown it is abandoned rather than waited for;
	// the certificate is picked up again at the next start.
	type obtained struct {
		res *certificate.Resource
		err error
	}
	done := make(chan obtained, 1)
	go func() {
		res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: c.Domains, Bundle: true})
		done <- obtained{res, err}
	}()
	var res *certificate.Resource
	select {
	case o := <-done:
		if o.err != nil {
			return o.err
		}
		res = o.res
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(issueDeadline):
		return fmt.Errorf("no result from the certificate authority after %s; given up, to be tried again", issueDeadline)
	}
	chain, err := certcrypto.ParsePEMBundle(res.Certificate)
	if err != nil || len(chain) == 0 {
		return fmt.Errorf("the CA returned an unreadable certificate: %v", err)
	}
	leaf := chain[0]
	if err := m.writeFiles(c.ID, res.Certificate, res.PrivateKey); err != nil {
		return fmt.Errorf("write certificate files: %w", err)
	}
	// Renew after two thirds of the lifetime: day 60 of Let's Encrypt's 90.
	renewAfter := renewTime(leaf.NotBefore, leaf.NotAfter)
	sum := sha256.Sum256(leaf.Raw)
	return m.st.CertificateIssued(ctx, c.ID, leaf.NotBefore.Unix(), leaf.NotAfter.Unix(), renewAfter.Unix(), hex.EncodeToString(sum[:]))
}

func (m *Manager) dnsProvider(ctx context.Context, c store.Certificate) (challenge.Provider, error) {
	if c.DNSCredentialID == nil {
		return nil, errors.New("dns-01 certificate has no DNS credential")
	}
	cred, err := m.st.DNSCredential(ctx, *c.DNSCredentialID)
	if err != nil {
		return nil, fmt.Errorf("load DNS credential: %w", err)
	}
	plugin, ok := m.Plugins.Get(cred.Provider)
	if !ok {
		return nil, fmt.Errorf("the DNS plugin %q of credential %q is not installed", cred.Provider, cred.Name)
	}
	raw, err := m.box.Open(cred.ConfigEnc, purposeDNSConfig)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, err
	}
	return plugin.New(values)
}

// writeFiles replaces both files atomically (write beside, then rename), so
// nginx never reads half a file. The key lands first: a new certificate with
// the old key would fail to load, the reverse order cannot be avoided, and a
// reload only happens after both are in place.
func (m *Manager) writeFiles(id int64, chain, key []byte) error {
	return writeCertFiles(m.certDir(id), chain, key)
}

func writeCertFiles(dir string, chain, key []byte) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		body []byte
		mode os.FileMode
	}{{"privkey.pem", key, 0o600}, {"fullchain.pem", chain, 0o644}} {
		tmp := filepath.Join(dir, f.name+".tmp")
		if err := os.WriteFile(tmp, f.body, f.mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
}

// matchOwner gives paths the owner and group of ref. It only has an effect
// when running as root; otherwise the files already belong to the caller.
func matchOwner(ref string, paths ...string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Stat(ref)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		for _, p := range paths {
			os.Chown(p, int(st.Uid), int(st.Gid))
		}
	}
}

// renewTime is when a certificate is due for renewal: after two thirds of
// its validity, whatever that is. A 90-day certificate renews at day 60, a
// 45-day one at day 30, a 6-day one at day 4. A third of the lifetime is
// left for retries if the certificate authority cannot be reached.
func renewTime(notBefore, notAfter time.Time) time.Time {
	return notBefore.Add(notAfter.Sub(notBefore) * 2 / 3)
}
