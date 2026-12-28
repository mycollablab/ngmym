package upgrade

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Releases carry SHA256SUMS.asc, an OpenPGP signature of SHA256SUMS made
// with the key that also signs the apt repository (fingerprint
// 516747D0E83B8E45F2DB8EFC567B906C6442F80D, published as
// site/apt/ngmym.asc). A checksum file from the same release only shows the
// download is complete; the signature shows who made it, so someone who can
// replace release files cannot hand out a build of their own.

// SigningFingerprint identifies the release signing key.
const SigningFingerprint = "516747D0E83B8E45F2DB8EFC567B906C6442F80D"

// signingKeyring is the public key, in the binary form gpgv reads.
const signingKeyring = "mDMEaxlXAxYJKwYBBAHaRw8BAQdAjo+u7qJouLZDQgebkhp3RuO7CSxoD4Qoj7VT5SHkgHm0RG5nbXltIGFwdCByZXBvc2l0b3J5IDw0MTEyMTc5MitteWNvbGxhYmxhYkB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+iJMEExYKADsWIQRRZ0fQ6DuORfLbjvxWe5BsZEL4DQUCaxlXAwIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRBWe5BsZEL4DRH5AP9DR7iZgf7arIrkpYHXnt40lQZMyTOZaJsk3LPzS4yrKwEA3vtwVJM/vUWg9/yYqIIiSY9MFAdH53cyrrCF0I1FNQA="

// errNoGpgv: verifying needs gpgv (part of every Debian and Ubuntu system:
// apt depends on it).
var errNoGpgv = errors.New("gpgv is needed to check the release signature (install the gpgv package)")

// verify is verifySignature; tests stand in their own.
var verify = verifySignature

// verifySignature checks that sig is a good signature of data by the
// release key.
func verifySignature(ctx context.Context, data, sig []byte) error {
	gpgv, err := exec.LookPath("gpgv")
	if err != nil {
		return errNoGpgv
	}
	dir, err := os.MkdirTemp("", "ngmym-verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	key, _ := base64.StdEncoding.DecodeString(signingKeyring)
	for name, b := range map[string][]byte{"key.gpg": key, "SHA256SUMS": data, "SHA256SUMS.asc": sig} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return err
		}
	}
	out, err := exec.CommandContext(ctx, gpgv, "--keyring", filepath.Join(dir, "key.gpg"),
		filepath.Join(dir, "SHA256SUMS.asc"), filepath.Join(dir, "SHA256SUMS")).CombinedOutput()
	if err != nil {
		return fmt.Errorf("the release's signature is not valid, so nothing was installed: %s", strings.TrimSpace(tail(string(out), 300)))
	}
	return nil
}
