package cluster

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
)

type testNode struct {
	*Node
	st      *store.Store
	srv     *httptest.Server
	conf    string
	keyPath string
	applies atomic.Int64
}

func newTestNode(t *testing.T) *testNode {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tn := &testNode{st: st, conf: filepath.Join(dir, "conf"), keyPath: filepath.Join(dir, "master.key")}
	box, err := secrets.Load(tn.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	tn.Node = New(Options{Store: st, Box: box, KeyPath: tn.keyPath, ConfDir: tn.conf, Software: "test",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Interval: time.Hour,
		Apply: func(context.Context) { tn.applies.Add(1) }})
	mux := http.NewServeMux()
	mux.Handle(RPCPath, tn.Handler())
	tn.srv = httptest.NewServer(mux)
	t.Cleanup(tn.srv.Close)
	return tn
}

func (tn *testNode) addHost(t *testing.T, domain string) store.ProxyHost {
	t.Helper()
	h, err := tn.st.CreateProxyHost(context.Background(), store.ProxyHost{Enabled: true, Domains: []string{domain}, ForwardScheme: "http", Mode: "proxy",
		Upstreams: []store.Upstream{{Host: "10.0.0.1", Port: 80, Weight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (tn *testNode) domains(t *testing.T) []string {
	hosts, err := tn.st.ListProxyHosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, h := range hosts {
		out = append(out, h.Domains...)
	}
	return out
}

func sameSet(a []string, b ...string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	for _, x := range b {
		if !m[x] {
			return false
		}
	}
	return true
}

func TestClusterKeepsNodesTheSame(t *testing.T) {
	ctx := context.Background()
	a, b := newTestNode(t), newTestNode(t)
	a.st.CreateFirstUser(ctx, "admin@example.com", "Admin", "hash")
	a.addHost(t, "one.example.com")
	b.st.CreateFirstUser(ctx, "local@example.com", "Local", "hash")
	b.addHost(t, "only-on-b.example.com")

	if err := a.Create(ctx, "alpha", a.srv.URL); err != nil {
		t.Fatal(err)
	}
	token, err := a.JoinToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Join(ctx, "ngmymjoin_bm90IGEgdG9rZW4", "beta", b.srv.URL); err == nil {
		t.Fatal("a made-up token was accepted")
	}
	if err := b.Join(ctx, token, "beta", b.srv.URL); err != nil {
		t.Fatalf("join: %v", err)
	}
	// Joining replaces B's configuration with the cluster's and gives it the cluster's master key.
	if got := b.domains(t); !sameSet(got, "one.example.com") {
		t.Fatalf("B after joining: %v", got)
	}
	if _, err := b.st.UserByEmail(ctx, "admin@example.com"); err != nil {
		t.Errorf("users did not arrive on B: %v", err)
	}
	ka, _ := os.ReadFile(a.keyPath)
	kb, _ := os.ReadFile(b.keyPath)
	if !bytes.Equal(ka, kb) {
		t.Error("the nodes do not share a master key")
	}
	if len(a.Members(ctx)) != 2 || len(b.Members(ctx)) != 2 {
		t.Fatalf("members: %v / %v", a.Members(ctx), b.Members(ctx))
	}
	if !a.IssuesCertificates() || b.IssuesCertificates() {
		t.Error("exactly the first node should issue certificates")
	}

	// A change on A reaches B, with its certificate files.
	cert, _ := a.st.CreateCustomCertificate(ctx, "c", []string{"two.example.com"}, 1, 2, "fp")
	dir := filepath.Join(a.conf, "certs", "1")
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "fullchain.pem"), []byte("CHAIN"), 0o644)
	os.WriteFile(filepath.Join(dir, "privkey.pem"), []byte("KEY"), 0o600)
	a.addHost(t, "two.example.com")
	before := b.applies.Load()
	a.round(ctx)
	if got := b.domains(t); !sameSet(got, "one.example.com", "two.example.com") {
		t.Fatalf("B after a change on A: %v", got)
	}
	if body, _ := os.ReadFile(filepath.Join(b.conf, "certs", "1", "privkey.pem")); string(body) != "KEY" {
		t.Errorf("certificate key on B: %q", body)
	}
	if fi, err := os.Stat(filepath.Join(b.conf, "certs", "1", "privkey.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("certificate key mode on B: %v %v", fi, err)
	}
	for deadline := time.Now().Add(2 * time.Second); b.applies.Load() == before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("B did not apply the configuration it received")
		}
	}

	// A change on B reaches A: any node takes changes.
	b.addHost(t, "three.example.com")
	b.round(ctx)
	if got := a.domains(t); !sameSet(got, "one.example.com", "two.example.com", "three.example.com") {
		t.Fatalf("A after a change on B: %v", got)
	}
	// Deleting travels too, files included.
	if err := a.st.DeleteCertificate(ctx, cert.ID); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	a.round(ctx)
	if _, err := os.Stat(filepath.Join(b.conf, "certs", "1")); !os.IsNotExist(err) {
		t.Errorf("files of a deleted certificate stayed on B: %v", err)
	}

	// Both in step, and they say so.
	a.round(ctx)
	b.round(ctx)
	for _, n := range []*testNode{a, b} {
		st := n.Status(ctx)
		if !st.Enabled || len(st.Nodes) != 2 {
			t.Fatalf("status: %+v", st)
		}
		for _, ns := range st.Nodes {
			if !ns.Reachable || !ns.InSync || ns.Behind != 0 {
				t.Errorf("node %s seen from %s: reachable=%v in_sync=%v behind=%d error=%q", ns.Name, st.Self, ns.Reachable, ns.InSync, ns.Behind, ns.Error)
			}
		}
	}

	// Changes on both before they talk: one of the two wins as a whole, and
	// both nodes end up with the same thing.
	a.addHost(t, "from-a.example.com")
	b.addHost(t, "from-b.example.com")
	a.round(ctx)
	b.round(ctx)
	a.round(ctx)
	da, db := a.domains(t), b.domains(t)
	wonA := sameSet(db, "one.example.com", "two.example.com", "three.example.com", "from-a.example.com")
	wonB := sameSet(db, "one.example.com", "two.example.com", "three.example.com", "from-b.example.com")
	if !sameSet(da, db...) || wonA == wonB {
		t.Errorf("after changes on both nodes: A %v, B %v; want both to hold exactly one of the two changes", da, db)
	}

	// An unreachable node shows as such and catches up when it is back.
	b.srv.Config.Handler = http.NotFoundHandler()
	a.addHost(t, "while-b-was-away.example.com")
	a.round(ctx)
	for _, ns := range a.Status(ctx).Nodes {
		if !ns.Self && (ns.Reachable || ns.InSync || ns.Error == "") {
			t.Errorf("an unreachable node is reported as fine: %+v", ns)
		}
	}
	mux := http.NewServeMux()
	mux.Handle(RPCPath, b.Handler())
	b.srv.Config.Handler = mux
	b.round(ctx)
	if got := b.domains(t); !sameSet(got, a.domains(t)...) {
		t.Errorf("B did not catch up: %v", got)
	}

	// Removed from the cluster: B keeps what it has and stands alone.
	if err := a.Remove(ctx, b.SelfID()); err != nil {
		t.Fatal(err)
	}
	// (B was told directly; it did not have to ask.)
	if b.Enabled() || len(a.Members(ctx)) != 1 {
		t.Errorf("after removal: B enabled=%v, A members=%v", b.Enabled(), a.Members(ctx))
	}
	if !b.IssuesCertificates() {
		t.Error("a server on its own issues its own certificates")
	}
	if len(b.domains(t)) == 0 {
		t.Error("a removed node lost its configuration")
	}
}

func TestStrangersAreRefused(t *testing.T) {
	ctx := context.Background()
	a, c := newTestNode(t), newTestNode(t)
	if err := a.Create(ctx, "alpha", a.srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, "other", c.srv.URL); err != nil {
		t.Fatal(err)
	}
	// Another cluster's secret: refused before anything is read.
	c.mu.Lock()
	seal, self := c.seal, c.loc.ID
	c.mu.Unlock()
	if err := call(ctx, seal, a.srv.URL, self, "pull", nil, nil); err == nil {
		t.Fatal("a node of another cluster could pull the configuration")
	}
	resp, err := http.Post(a.srv.URL+RPCPath, "application/octet-stream", bytes.NewReader([]byte("hello")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("garbage: HTTP %d", resp.StatusCode)
	}
	// The right secret but not a member: only joining is allowed.
	a.mu.Lock()
	aseal := a.seal
	a.mu.Unlock()
	if err := call(ctx, aseal, a.srv.URL, "not-a-member", "pull", nil, nil); err == nil {
		t.Error("a non-member could pull the configuration")
	}
	// A server outside any cluster does not answer at all.
	lone := newTestNode(t)
	resp, _ = http.Post(lone.srv.URL+RPCPath, "application/octet-stream", bytes.NewReader([]byte("x")))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("standalone server: HTTP %d", resp.StatusCode)
	}
}
