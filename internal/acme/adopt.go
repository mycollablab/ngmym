package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mycollablab/ngmym/internal/store"
)

// AdoptRequest describes a certificate that another tool obtained from an
// ACME certificate authority and that ngmym is to manage from now on: it is
// recorded like a certificate ngmym requested itself, so ngmym renews it. Chain
// and Key are the files as they are today; they may be missing or expired.
type AdoptRequest struct {
	Request
	Chain, Key []byte // PEM; empty when the files are not available
}

// Adopt takes over an existing ACME certificate. With usable files the
// certificate is served at once and renewed when due (immediately, if it has
// expired); without them it is recorded as pending and requested anew. The
// second result says whether the files were taken over. Nothing is
// contacted; the manager does not have to be running.
func (m *Manager) Adopt(ctx context.Context, r AdoptRequest) (store.Certificate, bool, error) {
	var leaf *x509.Certificate
	if len(r.Chain) > 0 && len(r.Key) > 0 {
		if pair, err := tls.X509KeyPair(r.Chain, r.Key); err == nil {
			leaf, _ = x509.ParseCertificate(pair.Certificate[0])
		}
	}
	// Keep the kind of key the certificate has, unless told otherwise.
	if r.KeyType == "" {
		r.KeyType = "ec256"
		if leaf != nil {
			switch k := leaf.PublicKey.(type) {
			case *ecdsa.PublicKey:
				if k.Curve.Params().BitSize == 384 {
					r.KeyType = "ec384"
				}
			case *rsa.PublicKey:
				r.KeyType = "rsa2048"
				if k.N.BitLen() > 2048 {
					r.KeyType = "rsa4096"
				}
			}
		}
	}
	accountID, err := m.prepare(ctx, &r.Request)
	if err != nil {
		return store.Certificate{}, false, err
	}
	c, err := m.st.CreateCertificate(ctx, store.Certificate{Name: r.Name, Domains: r.Domains, ACMEAccountID: &accountID,
		Challenge: r.Challenge, DNSCredentialID: r.DNSCredentialID, KeyType: r.KeyType})
	if err != nil || leaf == nil {
		return c, false, err // pending: requested when ngmym runs
	}
	dir := m.certDir(c.ID)
	if err := writeCertFiles(dir, r.Chain, r.Key); err != nil {
		os.RemoveAll(dir)
		return c, false, fmt.Errorf("write certificate files: %w", err)
	}
	// When run as root (the importer), hand the files to whoever owns the
	// certificate directory, normally the ngmym service user.
	matchOwner(m.opt.CertsDir, dir, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
	// The same rule as for certificates ngmym issued: renew after two thirds
	// of the lifetime. For an expired certificate that moment is long past,
	// so it is renewed as soon as ngmym runs.
	renewAfter := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
	sum := sha256.Sum256(leaf.Raw)
	if err := m.st.CertificateIssued(ctx, c.ID, leaf.NotBefore.Unix(), leaf.NotAfter.Unix(), renewAfter.Unix(), hex.EncodeToString(sum[:])); err != nil {
		return c, false, err
	}
	c, err = m.st.Certificate(ctx, c.ID)
	return c, true, err
}

// DNSCredentialConfig returns a stored DNS credential's values, decrypted.
// It exists so that an import can be checked (the values arrived and this
// installation's master key opens them); nothing in the API serves it.
func (m *Manager) DNSCredentialConfig(ctx context.Context, id int64) (map[string]string, error) {
	cred, err := m.st.DNSCredential(ctx, id)
	if err != nil {
		return nil, err
	}
	raw, err := m.box.Open(cred.ConfigEnc, purposeDNSConfig)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, err
	}
	plugin, ok := m.Plugins.Get(cred.Provider)
	if !ok {
		return nil, fmt.Errorf("the DNS plugin %q is not installed", cred.Provider)
	}
	// Building the provider proves the values are complete. Nothing is contacted.
	if _, err := plugin.New(values); err != nil {
		return nil, err
	}
	return values, nil
}
