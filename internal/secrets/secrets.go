// Package secrets encrypts values stored in SQLite (ACME account keys, DNS
// credentials) with AES-256-GCM, so a copy of the database alone does not
// reveal them.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// EnvKey may hold the base64 master key instead of the key file.
const EnvKey = "NGMYM_MASTER_KEY"

// Box encrypts and decrypts stored secrets with the master key. The key can
// be replaced while running (a node joining a cluster takes over the
// cluster's key); everything that holds the Box follows.
type Box struct {
	mu   sync.RWMutex
	aead cipher.AEAD
}

// ReplaceKey switches the Box to another master key and stores it at path
// (mode 0600), keeping the previous key file beside it.
func (b *Box) ReplaceKey(path string, key []byte) error {
	if len(key) != 32 {
		return errors.New("the master key must be 32 bytes")
	}
	fresh, err := New(key)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(path+".before-join", old, 0o600); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	b.mu.Lock()
	b.aead = fresh.aead
	b.mu.Unlock()
	return nil
}

// ReadKey returns the master key stored at path (or in NGMYM_MASTER_KEY).
func ReadKey(path string) ([]byte, error) {
	encoded := os.Getenv(EnvKey)
	if encoded == "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		encoded = string(b)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(key) != 32 {
		return nil, errors.New("the master key must be 32 bytes, base64 encoded")
	}
	return key, nil
}

// Load reads the master key from NGMYM_MASTER_KEY or from path, creating the
// file (mode 0600) with a random key on first use.
func Load(path string) (*Box, error) {
	var encoded string
	if v := os.Getenv(EnvKey); v != "" {
		encoded = v
	} else if b, err := os.ReadFile(path); err == nil {
		encoded = string(b)
	} else if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		encoded = base64.StdEncoding.EncodeToString(key)
		// O_EXCL: never overwrite a key another process just created.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("create master key: %w", err)
		}
		if _, err := f.WriteString(encoded + "\n"); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(key) != 32 {
		return nil, errors.New("the master key must be 32 bytes, base64 encoded")
	}
	return New(key)
}

func New(key []byte) (*Box, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext. purpose is bound to the ciphertext, so a value
// sealed for one column cannot be swapped into another.
func (b *Box) Seal(plaintext []byte, purpose string) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plaintext, []byte(purpose)), nil
}

func (b *Box) Open(sealed []byte, purpose string) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("sealed value is too short")
	}
	out, err := b.aead.Open(nil, sealed[:n], sealed[n:], []byte(purpose))
	if err != nil {
		return nil, errors.New("cannot decrypt stored secret (was the master key changed?)")
	}
	return out, nil
}
