package acme

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/store"
)

// StoreCustomCertificate validates an uploaded certificate chain and its
// private key, writes them where nginx reads them, and records the
// certificate. The key must belong to the first certificate of the chain.
// ngmym does not renew such a certificate.
func StoreCustomCertificate(ctx context.Context, st *store.Store, certsDir, name string, chainPEM, keyPEM []byte) (store.Certificate, error) {
	bad := func(format string, a ...any) (store.Certificate, error) {
		return store.Certificate{}, fmt.Errorf("%w: %s", ErrBadRequest, fmt.Sprintf(format, a...))
	}
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		// Covers unreadable PEM, an encrypted key, and a key that does not
		// match the certificate.
		return bad("the certificate and key do not form a pair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return bad("unreadable certificate: %v", err)
	}
	if time.Now().After(leaf.NotAfter) {
		return bad("the certificate expired on %s", leaf.NotAfter.Format("2006-01-02"))
	}
	domains := append([]string(nil), leaf.DNSNames...)
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}
	for i := range domains {
		domains[i] = strings.ToLower(domains[i])
	}
	if name = strings.TrimSpace(name); name == "" {
		if len(domains) == 0 {
			return bad("give the certificate a name: it lists no domain to name it after")
		}
		name = domains[0]
	}
	if len(name) > 200 {
		return bad("name too long")
	}
	sum := sha256.Sum256(leaf.Raw)
	c, err := st.CreateCustomCertificate(ctx, name, domains, leaf.NotBefore.Unix(), leaf.NotAfter.Unix(), hex.EncodeToString(sum[:]))
	if err != nil {
		return c, err
	}
	dir := filepath.Join(certsDir, strconv.FormatInt(c.ID, 10))
	if err := writeCertFiles(dir, chainPEM, keyPEM); err != nil {
		st.DeleteCertificate(ctx, c.ID)
		os.RemoveAll(dir)
		return store.Certificate{}, fmt.Errorf("write certificate files: %w", err)
	}
	// When run as root (the importer), hand the files to whoever owns the
	// certificate directory, normally the ngmym service user.
	matchOwner(certsDir, dir, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
	return c, nil
}

// ImportCustom stores an uploaded certificate for this manager.
func (m *Manager) ImportCustom(ctx context.Context, name string, chainPEM, keyPEM []byte) (store.Certificate, error) {
	return StoreCustomCertificate(ctx, m.st, m.opt.CertsDir, name, chainPEM, keyPEM)
}
