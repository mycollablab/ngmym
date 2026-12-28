// Package cluster keeps the configuration of several ngmym servers the same
// and lets one of them ask the others for their status and analytics. The
// nodes talk through ngmym's own HTTP interface; nothing is replicated at the
// database level.
package cluster

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mycollablab/ngmym/internal/secrets"
	"io"
	"net/http"
	"strings"
	"time"
)

// RPCPath is where nodes reach each other.
const RPCPath = "/cluster/v1/rpc"

// maxMessage bounds one message between nodes (the configuration with its
// certificates and static files).
const maxMessage = 64 << 20

// Nodes trust each other through the cluster secret alone: every message is
// encrypted and authenticated with a key derived from it. That is why it
// does not matter that a node's HTTPS certificate is self-signed, and why
// the same messages may travel over plain HTTP between test instances.
type sealer struct{ aead cipher.AEAD }

func newSealer(secret []byte) (*sealer, error) {
	if len(secret) < 32 {
		return nil, errors.New("the cluster secret is too short")
	}
	key := sha256.Sum256(append([]byte("ngmym cluster v1 message key\x00"), secret...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sealer{aead}, nil
}

// The direction is bound to the ciphertext, so a request cannot be played
// back as a response.
func (s *sealer) seal(plain []byte, direction string) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plain, []byte(direction)), nil
}

var errSealed = errors.New("the message is not from a node of this cluster")

func (s *sealer) open(sealed []byte, direction string) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errSealed
	}
	out, err := s.aead.Open(nil, sealed[:n], sealed[n:], []byte(direction))
	if err != nil {
		return nil, errSealed
	}
	return out, nil
}

type request struct {
	Op   string          `json:"op"`
	From string          `json:"from"` // node id of the sender
	At   int64           `json:"at"`   // sender's clock, to refuse old messages
	Args json.RawMessage `json:"args,omitempty"`
}

type response struct {
	Error string          `json:"error,omitempty"`
	Code  string          `json:"code,omitempty"` // machine-readable reason, e.g. not_member
	Data  json.RawMessage `json:"data,omitempty"`
}

// responseAAD binds a response to the request it answers, so a recorded
// response cannot be handed back for another request.
func responseAAD(sealedRequest []byte) string {
	h := sha256.Sum256(sealedRequest)
	return "response " + hex.EncodeToString(h[:])
}

// maxSkew is how far two nodes' clocks may differ. Messages outside it are
// refused, which also bounds how long a recorded message could be replayed.
const maxSkew = 5 * time.Minute

// rpcError is a refusal by the other node.
type rpcError struct{ Code, Msg string }

func (e *rpcError) Error() string { return e.Msg }

var client = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		// See sealer: the message itself is what is trusted, not the channel.
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     time.Minute,
	},
}

// call sends one request to the node at url and decodes its answer into out.
func call(ctx context.Context, s *sealer, url, from, op string, args, out any) error {
	rawArgs, err := json.Marshal(args)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(request{Op: op, From: from, At: time.Now().Unix(), Args: rawArgs})
	if err != nil {
		return err
	}
	body, err := s.seal(plain, "request")
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(url, "/")+RPCPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMessage+1))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusForbidden {
		return &rpcError{Code: "wrong_secret", Msg: "the other node does not accept this cluster's key"}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the other node answered HTTP %d (is ngmym reachable at %s?)", resp.StatusCode, url)
	}
	plain, err = s.open(raw, responseAAD(body))
	if err != nil {
		return err
	}
	var r response
	if err := json.Unmarshal(plain, &r); err != nil {
		return err
	}
	if r.Error != "" {
		return &rpcError{Code: r.Code, Msg: r.Error}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.Data, out)
}

func readMasterKey(path string) ([]byte, error) { return secrets.ReadKey(path) }
