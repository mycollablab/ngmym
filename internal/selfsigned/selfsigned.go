// Package selfsigned makes the certificate ngmym's own admin interface is
// served with until an administrator assigns a real one. It is issued for
// the server's name and also lists the machine's addresses, so reaching the
// interface by IP address presents a certificate that names that address.
package selfsigned

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	// Lifetime stays under the 825 days some clients accept for
	// certificates a user chose to trust.
	Lifetime    = 820 * 24 * time.Hour
	renewBefore = 30 * 24 * time.Hour
)

// LocalIPs returns the addresses of this machine's interfaces, loopback
// included, sorted. Link-local addresses are left out.
func LocalIPs() []net.IP {
	out := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() || ipnet.IP.IsLinkLocalMulticast() {
			continue
		}
		out = append(out, ipnet.IP)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// Generate returns a certificate and key in PEM for name (a host name or an
// IP address) that is also valid for ips.
func Generate(name string, ips []net.IP, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"ngmym self-signed"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(Lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           ips,
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = append([]net.IP{ip}, ips...)
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// Info describes the certificate in a directory.
type Info struct {
	Name        string
	NotAfter    time.Time
	Fingerprint string // SHA-256 of the certificate, hex with colons, as browsers show it
}

func read(dir string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no certificate in fullchain.pem")
	}
	return x509.ParseCertificate(block.Bytes)
}

// Read reports on the certificate in dir.
func Read(dir string) (Info, error) {
	c, err := read(dir)
	if err != nil {
		return Info{}, err
	}
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return Info{Name: c.Subject.CommonName, NotAfter: c.NotAfter, Fingerprint: strings.Join(parts, ":")}, nil
}

// Ensure makes sure dir holds a usable self-signed certificate for name. A
// new one is written when there is none, when the name changed, when it
// expires within 30 days, or when the machine has an address the
// certificate does not list. It reports whether it wrote one.
func Ensure(dir, name string, now time.Time) (changed bool, err error) {
	ips := LocalIPs()
	if c, err := read(dir); err == nil && c.Subject.CommonName == name && now.Add(renewBefore).Before(c.NotAfter) {
		if _, kerr := os.Stat(filepath.Join(dir, "privkey.pem")); kerr == nil && covers(c, ips) {
			return false, nil
		}
	}
	certPEM, keyPEM, err := Generate(name, ips, now)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, err
	}
	// Key first, each file written beside its target and renamed, so nginx
	// never reads half a file.
	for _, f := range []struct {
		name string
		body []byte
		mode os.FileMode
	}{{"privkey.pem", keyPEM, 0o600}, {"fullchain.pem", certPEM, 0o644}} {
		tmp := filepath.Join(dir, f.name+".tmp")
		if err := os.WriteFile(tmp, f.body, f.mode); err != nil {
			return false, err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			return false, err
		}
	}
	// Written by the installer as root: hand it to the owner of the parent
	// directory, the ngmym service user.
	if os.Geteuid() == 0 {
		if fi, err := os.Stat(filepath.Dir(dir)); err == nil {
			if owner, ok := fi.Sys().(*syscall.Stat_t); ok {
				for _, p := range []string{dir, filepath.Join(dir, "privkey.pem"), filepath.Join(dir, "fullchain.pem")} {
					os.Chown(p, int(owner.Uid), int(owner.Gid))
				}
			}
		}
	}
	return true, nil
}

func covers(c *x509.Certificate, ips []net.IP) bool {
	for _, want := range ips {
		found := false
		for _, have := range c.IPAddresses {
			found = found || have.Equal(want)
		}
		if !found {
			return false
		}
	}
	return true
}
