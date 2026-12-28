package cluster

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
)

// Member is one node of the cluster.
type Member struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"` // where the other nodes reach its ngmym
	JoinedAt int64  `json:"joined_at"`
}

// Version orders configurations. Every change made on a node raises N; when
// two nodes change things at the same moment the later change wins, and the
// node id settles an exact tie.
type Version struct {
	N      int64  `json:"n"`
	Origin string `json:"origin"`
	At     int64  `json:"at"`
}

func (v Version) newer(o Version) bool {
	if v.N != o.N {
		return v.N > o.N
	}
	if v.At != o.At {
		return v.At > o.At
	}
	return v.Origin > o.Origin
}

// Settings keys. The member list and the certificate node are part of the
// shared configuration, so they spread like any other change. What makes
// this server a node (its id, the cluster secret, the version it has) stays
// with it.
const (
	membersKey  = "cluster.members"
	acmeNodeKey = "cluster.acme_node"
	localKey    = "cluster.local.node"
)

type local struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	URL       string  `json:"url"`
	SecretEnc string  `json:"secret_enc"` // the cluster secret, sealed with the master key
	Version   Version `json:"version"`
	Hash      string  `json:"hash"`
}

// Options are what a Node needs from the rest of ngmym.
type Options struct {
	Store    *store.Store
	Box      *secrets.Box
	KeyPath  string // the master key file
	ConfDir  string // certificates live in <ConfDir>/certs; "" when nginx is not managed
	Software string // ngmym version
	Log      *slog.Logger
	Interval time.Duration // how often nodes compare notes; 0 = 5s

	// Apply makes nginx match the configuration after it changed.
	Apply func(ctx context.Context)
	// CertsChanged tells the certificate manager to look for work.
	CertsChanged func()
	// NodeInfo describes this node for the status page (nginx state and so on).
	NodeInfo func(ctx context.Context) any
	// Analytics runs one analytics request on this node on behalf of the
	// caller (who, with what scopes and limits; encoded by the API).
	Analytics func(ctx context.Context, caller json.RawMessage, method, target string, body []byte) (status int, response []byte)
	// Challenge returns the answer to an ACME challenge this node is running.
	Challenge func(token string) (string, bool)
}

type peerState struct {
	Reachable bool
	Error     string
	LastSeen  time.Time
	Info      *statusReply
}

// Node is this server's part in a cluster. Without a cluster it is idle.
type Node struct {
	opt     Options
	started time.Time

	mu     sync.Mutex // guards loc, seal, peers, and serializes snapshot/import
	loc    *local     // nil: this server is not part of a cluster
	seal   *sealer
	peers  map[string]*peerState
	schema int

	poke chan struct{}
}

func New(opt Options) *Node {
	if opt.Interval == 0 {
		opt.Interval = 5 * time.Second
	}
	n := &Node{opt: opt, started: time.Now(), peers: map[string]*peerState{}, poke: make(chan struct{}, 1)}
	var l local
	if err := opt.Store.Setting(context.Background(), localKey, &l); err == nil && l.ID != "" {
		if s, err := n.unseal(l.SecretEnc); err != nil {
			opt.Log.Error("this node's cluster secret cannot be read; clustering is off until it rejoins", "err", err)
		} else {
			n.loc, n.seal = &l, s
		}
	}
	return n
}

func (n *Node) unseal(enc string) (*sealer, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, err
	}
	secret, err := n.opt.Box.Open(raw, "cluster.secret")
	if err != nil {
		return nil, err
	}
	return newSealer(secret)
}

// Enabled reports whether this server is part of a cluster.
func (n *Node) Enabled() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.loc != nil
}

// SelfID is this node's id, or "" outside a cluster.
func (n *Node) SelfID() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return ""
	}
	return n.loc.ID
}

// Members lists the nodes of the cluster.
func (n *Node) Members(ctx context.Context) []Member {
	var m []Member
	n.opt.Store.Setting(ctx, membersKey, &m)
	return m
}

// IssuesCertificates reports whether this node is the one that requests and
// renews certificates. Outside a cluster every server does.
func (n *Node) IssuesCertificates() bool {
	id := n.SelfID()
	if id == "" {
		return true
	}
	return n.acmeNode(context.Background()) == id
}

// acmeNode is the id of the node that issues certificates: the chosen one,
// or the longest-standing member if that one left.
func (n *Node) acmeNode(ctx context.Context) string {
	var chosen string
	n.opt.Store.Setting(ctx, acmeNodeKey, &chosen)
	members := n.Members(ctx)
	for _, m := range members {
		if m.ID == chosen {
			return chosen
		}
	}
	sort.Slice(members, func(i, j int) bool {
		if members[i].JoinedAt != members[j].JoinedAt {
			return members[i].JoinedAt < members[j].JoinedAt
		}
		return members[i].ID < members[j].ID
	})
	if len(members) > 0 {
		return members[0].ID
	}
	return ""
}

func randomHex(nbytes int) string {
	b := make([]byte, nbytes)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ErrInput is a mistake in what was entered.
var ErrInput = errors.New("invalid input")

func checkMember(name, rawURL string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n\t") {
		return "", "", fmt.Errorf("%w: give the node a name of at most 64 characters", ErrInput)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", fmt.Errorf("%w: the node address must look like https://name-or-ip[:port]", ErrInput)
	}
	return name, u.Scheme + "://" + u.Host, nil
}

func (n *Node) saveLocal(ctx context.Context) error {
	return n.opt.Store.SetSetting(ctx, localKey, n.loc)
}

// Create turns this server into the first node of a new cluster.
func (n *Node) Create(ctx context.Context, name, rawURL string) error {
	name, addr, err := checkMember(name, rawURL)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc != nil {
		return fmt.Errorf("%w: this server is already part of a cluster", ErrInput)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	if err := n.adopt(ctx, randomHex(6), name, addr, secret); err != nil {
		return err
	}
	self := Member{ID: n.loc.ID, Name: name, URL: addr, JoinedAt: time.Now().Unix()}
	if err := n.opt.Store.SetSetting(ctx, membersKey, []Member{self}); err != nil {
		return err
	}
	if err := n.opt.Store.SetSetting(ctx, acmeNodeKey, self.ID); err != nil {
		return err
	}
	_, err = n.noteLocalChange(ctx)
	return err
}

// adopt makes this server a node with the given identity and secret.
func (n *Node) adopt(ctx context.Context, id, name, addr string, secret []byte) error {
	enc, err := n.opt.Box.Seal(secret, "cluster.secret")
	if err != nil {
		return err
	}
	s, err := newSealer(secret)
	if err != nil {
		return err
	}
	n.loc = &local{ID: id, Name: name, URL: addr, SecretEnc: base64.StdEncoding.EncodeToString(enc)}
	n.seal = s
	n.peers = map[string]*peerState{}
	return n.saveLocal(ctx)
}

type joinToken struct {
	URL    string `json:"u"`
	Secret []byte `json:"s"`
}

// JoinToken is what another server needs to join: where to find this node,
// and the cluster secret. Whoever has it can read and change the whole
// configuration, so it is shown to administrators only.
func (n *Node) JoinToken() (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return "", fmt.Errorf("%w: this server is not part of a cluster", ErrInput)
	}
	raw, _ := base64.StdEncoding.DecodeString(n.loc.SecretEnc)
	secret, err := n.opt.Box.Open(raw, "cluster.secret")
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(joinToken{URL: n.loc.URL, Secret: secret})
	return "ngmymjoin_" + base64.RawURLEncoding.EncodeToString(b), nil
}

type joinReply struct {
	MasterKey []byte `json:"master_key"`
	Bundle    bundle `json:"bundle"`
}

// Join makes this server a node of the cluster the token is from. Its own
// configuration is replaced by the cluster's.
func (n *Node) Join(ctx context.Context, token, name, rawURL string) error {
	name, addr, err := checkMember(name, rawURL)
	if err != nil {
		return err
	}
	enc, ok := strings.CutPrefix(strings.TrimSpace(token), "ngmymjoin_")
	var jt joinToken
	if raw, derr := base64.RawURLEncoding.DecodeString(enc); !ok || derr != nil || json.Unmarshal(raw, &jt) != nil || len(jt.Secret) < 32 || jt.URL == "" {
		return fmt.Errorf("%w: that is not a join token", ErrInput)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc != nil {
		return fmt.Errorf("%w: this server is already part of a cluster; leave it first", ErrInput)
	}
	s, err := newSealer(jt.Secret)
	if err != nil {
		return err
	}
	self := Member{ID: randomHex(6), Name: name, URL: addr, JoinedAt: time.Now().Unix()}
	var reply joinReply
	if err := call(ctx, s, jt.URL, self.ID, "join", self, &reply); err != nil {
		return fmt.Errorf("the cluster node at %s could not be joined: %w", jt.URL, err)
	}
	// Stored secrets (DNS credentials, ACME account keys) are encrypted with
	// the master key, so the cluster shares one.
	if err := n.opt.Box.ReplaceKey(n.opt.KeyPath, reply.MasterKey); err != nil {
		return fmt.Errorf("take over the cluster's master key: %w", err)
	}
	if err := n.adopt(ctx, self.ID, name, addr, jt.Secret); err != nil {
		return err
	}
	if err := n.importBundle(ctx, reply.Bundle); err != nil {
		n.detach(ctx)
		return fmt.Errorf("take over the cluster's configuration: %w", err)
	}
	n.Poke()
	return nil
}

// Remove takes a node out of the cluster. Removing this node itself is Leave.
func (n *Node) Remove(ctx context.Context, id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return fmt.Errorf("%w: this server is not part of a cluster", ErrInput)
	}
	if id == n.loc.ID {
		return fmt.Errorf("%w: to take this node out, use \"leave\" on it", ErrInput)
	}
	var gone Member
	for _, m := range n.Members(ctx) {
		if m.ID == id {
			gone = m
		}
	}
	if err := n.dropMember(ctx, id); err != nil {
		return err
	}
	delete(n.peers, id)
	// Tell the removed node, so it stops at once instead of finding out at
	// its next comparison. If it cannot be reached it learns then.
	if b, err := n.exportBundle(ctx); err == nil && gone.URL != "" {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		call(cctx, n.seal, gone.URL, n.loc.ID, "push", b, nil)
		cancel()
	}
	n.Poke()
	return nil
}

func (n *Node) dropMember(ctx context.Context, id string) error {
	var keep []Member
	found := false
	for _, m := range n.Members(ctx) {
		if m.ID == id {
			found = true
		} else {
			keep = append(keep, m)
		}
	}
	if !found {
		return store.ErrNotFound
	}
	if err := n.opt.Store.SetSetting(ctx, membersKey, keep); err != nil {
		return err
	}
	_, err := n.noteLocalChange(ctx)
	return err
}

// Leave takes this node out of its cluster. It keeps the configuration it
// has and continues as a single server.
func (n *Node) Leave(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return fmt.Errorf("%w: this server is not part of a cluster", ErrInput)
	}
	self := n.loc.ID
	if err := n.dropMember(ctx, self); err == nil {
		// Tell the others now; if one cannot be reached it learns from them.
		if b, err := n.exportBundle(ctx); err == nil {
			for _, m := range n.Members(ctx) {
				cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				call(cctx, n.seal, m.URL, self, "push", b, nil)
				cancel()
			}
		}
	}
	n.detach(ctx)
	return nil
}

// detach forgets the cluster. The configuration stays as it is.
func (n *Node) detach(ctx context.Context) {
	for _, k := range []string{localKey, membersKey, acmeNodeKey} {
		if err := n.opt.Store.DeleteSetting(ctx, k); err != nil {
			n.opt.Log.Warn("leaving the cluster: could not clear a setting", "key", k, "err", err)
		}
	}
	n.loc, n.seal, n.peers = nil, nil, map[string]*peerState{}
	if n.opt.CertsChanged != nil {
		n.opt.CertsChanged() // this server issues its own certificates again
	}
}

// SetCertificateNode chooses the node that requests and renews certificates.
func (n *Node) SetCertificateNode(ctx context.Context, id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return fmt.Errorf("%w: this server is not part of a cluster", ErrInput)
	}
	ok := false
	for _, m := range n.Members(ctx) {
		ok = ok || m.ID == id
	}
	if !ok {
		return store.ErrNotFound
	}
	if err := n.opt.Store.SetSetting(ctx, acmeNodeKey, id); err != nil {
		return err
	}
	if _, err := n.noteLocalChange(ctx); err != nil {
		return err
	}
	if n.opt.CertsChanged != nil {
		n.opt.CertsChanged()
	}
	n.Poke()
	return nil
}

// ---- the configuration as it travels ----

type bundle struct {
	Version Version           `json:"version"`
	Shared  json.RawMessage   `json:"shared"`
	Files   map[string][]byte `json:"files"` // certs/<id>/<file>
}

var certFile = regexp.MustCompile(`^certs/[0-9]+/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// snapshot reads the shared configuration and the certificate files, and
// their fingerprint.
func (n *Node) snapshot(ctx context.Context) (shared []byte, files map[string][]byte, hash string, err error) {
	sh, err := n.opt.Store.ExportShared(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	n.schema = sh.Schema
	if shared, err = json.Marshal(sh); err != nil {
		return nil, nil, "", err
	}
	files = map[string][]byte{}
	if n.opt.ConfDir != "" {
		for _, t := range sh.Tables {
			if t.Name != "certificates" {
				continue
			}
			for _, row := range t.Rows {
				id := fmt.Sprint(row[0])
				entries, _ := os.ReadDir(filepath.Join(n.opt.ConfDir, "certs", id))
				for _, e := range entries {
					name := "certs/" + id + "/" + e.Name()
					if !e.Type().IsRegular() || !certFile.MatchString(name) || strings.HasSuffix(name, ".tmp") {
						continue
					}
					if b, err := os.ReadFile(filepath.Join(n.opt.ConfDir, name)); err == nil {
						files[name] = b
					}
				}
			}
		}
	}
	h := sha256.New()
	h.Write(shared)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		sum := sha256.Sum256(files[name])
		fmt.Fprintf(h, "\x00%s\x00%x", name, sum)
	}
	return shared, files, hex.EncodeToString(h.Sum(nil)), nil
}

// noteLocalChange compares the configuration with the fingerprint this node
// last recorded. A difference is a change made here (through the interface,
// the API, the command line or a certificate renewal): it gets the next
// version. It reports whether there was one. The caller holds n.mu.
func (n *Node) noteLocalChange(ctx context.Context) (bool, error) {
	_, _, hash, err := n.snapshot(ctx)
	if err != nil {
		return false, err
	}
	if hash == n.loc.Hash {
		return false, nil
	}
	n.loc.Version = Version{N: n.loc.Version.N + 1, Origin: n.loc.ID, At: time.Now().Unix()}
	n.loc.Hash = hash
	return true, n.saveLocal(ctx)
}

func (n *Node) exportBundle(ctx context.Context) (bundle, error) {
	shared, files, _, err := n.snapshot(ctx)
	if err != nil {
		return bundle{}, err
	}
	return bundle{Version: n.loc.Version, Shared: shared, Files: files}, nil
}

var errRemoved = errors.New("this node was removed from the cluster")

// importBundle replaces the shared configuration of this node. The caller
// holds n.mu.
func (n *Node) importBundle(ctx context.Context, b bundle) error {
	sh, err := store.DecodeShared(b.Shared)
	if err != nil {
		return err
	}
	// A configuration that no longer lists this node means it was removed.
	var members []Member
	json.Unmarshal([]byte(sh.Settings[membersKey]), &members)
	in := false
	for _, m := range members {
		in = in || m.ID == n.loc.ID
	}
	if !in {
		return errRemoved
	}
	for name := range b.Files {
		if !certFile.MatchString(name) {
			return fmt.Errorf("unexpected file %q", name)
		}
	}
	guard, guarded := n.opt.Store.AdminAccessList(ctx)
	if err := n.opt.Store.ImportShared(ctx, sh); err != nil {
		return err
	}
	// The admin interface is this node's own setting, pointing at a shared
	// access list: make it follow the list it meant.
	if err := n.opt.Store.ReconcileAdminAccess(ctx, guard, guarded); err != nil {
		n.opt.Log.Error("admin interface access list after a cluster update", "err", err)
	}
	if n.opt.ConfDir != "" {
		if err := n.writeCertFiles(b.Files); err != nil {
			return err
		}
	}
	_, _, hash, err := n.snapshot(ctx)
	if err != nil {
		return err
	}
	n.loc.Version, n.loc.Hash = b.Version, hash
	if err := n.saveLocal(ctx); err != nil {
		return err
	}
	n.opt.Log.Info("configuration taken over from the cluster", "version", b.Version.N, "from", b.Version.Origin)
	if n.opt.Apply != nil {
		go n.opt.Apply(context.WithoutCancel(ctx))
	}
	if n.opt.CertsChanged != nil {
		n.opt.CertsChanged()
	}
	return nil
}

// writeCertFiles makes <ConfDir>/certs hold exactly the given certificate
// files (the admin interface's own certificate, not numbered, is left alone).
func (n *Node) writeCertFiles(files map[string][]byte) error {
	root := filepath.Join(n.opt.ConfDir, "certs")
	want := map[string]bool{}
	for name, body := range files {
		path := filepath.Join(n.opt.ConfDir, name)
		want[filepath.Base(filepath.Dir(path))] = true
		if old, err := os.ReadFile(path); err == nil && string(old) == string(body) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.Contains(filepath.Base(path), "key") {
			mode = 0o600
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, body, mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
	}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if e.IsDir() && regexp.MustCompile(`^[0-9]+$`).MatchString(e.Name()) && !want[e.Name()] {
			os.RemoveAll(filepath.Join(root, e.Name()))
		}
	}
	return nil
}
