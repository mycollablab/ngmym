package selfsigned

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnsure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs", "admin")
	now := time.Now()

	changed, err := Ensure(dir, "ngmym.example.com", now)
	if err != nil || !changed {
		t.Fatalf("first Ensure: changed=%v err=%v", changed, err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	keyPEM, _ := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("certificate and key do not form a pair: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "privkey.pem")); fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", fi.Mode())
	}
	block, _ := pem.Decode(certPEM)
	cert, _ := x509.ParseCertificate(block.Bytes)
	// Valid for the name, and for reaching the machine by address.
	if cert.VerifyHostname("ngmym.example.com") != nil || cert.VerifyHostname("127.0.0.1") != nil {
		t.Errorf("names: %v, addresses: %v", cert.DNSNames, cert.IPAddresses)
	}
	for _, ip := range LocalIPs() {
		if cert.VerifyHostname(ip.String()) != nil {
			t.Errorf("the certificate does not cover local address %s", ip)
		}
	}
	if cert.IsCA || cert.NotAfter.Sub(now) > 825*24*time.Hour || cert.NotAfter.Sub(now) < 800*24*time.Hour {
		t.Errorf("CA=%v, valid until %v", cert.IsCA, cert.NotAfter)
	}

	info, err := Read(dir)
	if err != nil || info.Name != "ngmym.example.com" || len(strings.Split(info.Fingerprint, ":")) != 32 {
		t.Errorf("Read: %+v %v", info, err)
	}

	// Nothing to do: the same certificate stays.
	if changed, _ := Ensure(dir, "ngmym.example.com", now); changed {
		t.Error("a valid certificate was replaced")
	}
	// A new name, an approaching expiry and a missing key each renew it.
	if changed, _ := Ensure(dir, "other.example.com", now); !changed {
		t.Error("a changed name did not renew the certificate")
	}
	if changed, _ := Ensure(dir, "other.example.com", now.Add(Lifetime-10*24*time.Hour)); !changed {
		t.Error("a certificate 10 days from expiry was kept")
	}
	os.Remove(filepath.Join(dir, "privkey.pem"))
	if changed, _ := Ensure(dir, "other.example.com", now.Add(Lifetime-10*24*time.Hour)); !changed {
		t.Error("a missing key was not noticed")
	}

	// An address as the name is listed as an address, not as a DNS name.
	certPEM, _, err = Generate("203.0.113.7", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	block, _ = pem.Decode(certPEM)
	cert, _ = x509.ParseCertificate(block.Bytes)
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Errorf("address certificate: names %v, addresses %v", cert.DNSNames, cert.IPAddresses)
	}
}
