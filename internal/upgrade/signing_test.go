package upgrade

import (
	"context"
	"os"
	"os/exec"
	"testing"
)

// testdata holds a checksum file signed with the release key.
func TestVerifySignature(t *testing.T) {
	if _, err := exec.LookPath("gpgv"); err != nil {
		t.Skip("gpgv is not installed")
	}
	data, _ := os.ReadFile("testdata/SHA256SUMS")
	sig, _ := os.ReadFile("testdata/SHA256SUMS.asc")
	ctx := context.Background()
	if err := verifySignature(ctx, data, sig); err != nil {
		t.Fatalf("a good signature was refused: %v", err)
	}
	tampered := append([]byte{}, data...)
	tampered[0] = '1'
	if err := verifySignature(ctx, tampered, sig); err == nil {
		t.Fatal("a changed checksum file passed")
	}
	if err := verifySignature(ctx, data, []byte("-----BEGIN PGP SIGNATURE-----\nnope\n-----END PGP SIGNATURE-----\n")); err == nil {
		t.Fatal("a bad signature passed")
	}
}
