package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"time"
)

// Poke makes the node compare notes with the others now instead of at its
// next round. Called after every change made through the API.
func (n *Node) Poke() {
	select {
	case n.poke <- struct{}{}:
	default:
	}
}

// Run keeps this node in step with the others until ctx is cancelled.
func (n *Node) Run(ctx context.Context) error {
	t := time.NewTicker(n.opt.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-n.poke:
		}
		n.round(ctx)
	}
}

// round is one pass: notice changes made here, then compare with each node.
func (n *Node) round(ctx context.Context) {
	n.mu.Lock()
	if n.loc == nil {
		n.mu.Unlock()
		return
	}
	if _, err := n.noteLocalChange(ctx); err != nil && ctx.Err() == nil {
		n.opt.Log.Warn("cluster: reading the configuration failed", "err", err)
	}
	self, seal := n.loc.ID, n.seal
	n.mu.Unlock()

	for _, m := range n.Members(ctx) {
		if m.ID == self || ctx.Err() != nil {
			continue
		}
		n.syncWith(ctx, seal, self, m)
	}
	// Forget nodes that are no longer members.
	n.mu.Lock()
	members := map[string]bool{}
	for _, m := range n.Members(ctx) {
		members[m.ID] = true
	}
	for id := range n.peers {
		if !members[id] {
			delete(n.peers, id)
		}
	}
	n.mu.Unlock()
}

// statusReply is what a node says about itself.
type statusReply struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Software string  `json:"software"`
	Schema   int     `json:"schema"`
	Version  Version `json:"version"`
	Hash     string  `json:"hash"`
	Time     int64   `json:"time"`
	Started  int64   `json:"started"`
	Node     any     `json:"node,omitempty"` // nginx state and the like
}

func (n *Node) syncWith(ctx context.Context, seal *sealer, self string, m Member) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var st statusReply
	err := call(cctx, seal, m.URL, self, "status", nil, &st)
	if err == nil {
		err = n.reconcile(cctx, seal, self, m, st)
	}
	var refused *rpcError
	if errors.As(err, &refused) && refused.Code == "not_member" {
		// The others agree this node is no longer part of the cluster.
		n.mu.Lock()
		if n.loc != nil && n.loc.ID == self {
			n.opt.Log.Warn("this node was removed from the cluster; it continues as a single server", "told_by", m.Name)
			n.detach(ctx)
		}
		n.mu.Unlock()
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return
	}
	p := n.peers[m.ID]
	if p == nil {
		p = &peerState{}
		n.peers[m.ID] = p
	}
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if p.Reachable || p.Error != err.Error() {
			n.opt.Log.Warn("cluster: node not in step", "node", m.Name, "err", err)
		}
		p.Reachable, p.Error = false, err.Error()
		return
	}
	p.Reachable, p.Error, p.LastSeen, p.Info = true, "", time.Now(), &st
}

// reconcile brings this node and one other to the same configuration:
// whoever has the newer version gives it to the other.
func (n *Node) reconcile(ctx context.Context, seal *sealer, self string, m Member, st statusReply) error {
	n.mu.Lock()
	if n.loc == nil {
		n.mu.Unlock()
		return nil
	}
	ours, hash := n.loc.Version, n.loc.Hash
	n.mu.Unlock()
	if skew := time.Since(time.Unix(st.Time, 0)); skew > maxSkew || skew < -maxSkew {
		return errors.New("the clocks of the two nodes differ by more than five minutes")
	}
	switch {
	case st.Hash == hash && st.Version == ours:
		return nil
	case st.Version.newer(ours):
		var b bundle
		if err := call(ctx, seal, m.URL, self, "pull", nil, &b); err != nil {
			return err
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.loc == nil {
			return nil
		}
		// Something may have changed here while the answer travelled.
		if _, err := n.noteLocalChange(ctx); err != nil {
			return err
		}
		if !b.Version.newer(n.loc.Version) {
			return nil
		}
		err := n.importBundle(ctx, b)
		if errors.Is(err, errRemoved) {
			return &rpcError{Code: "not_member", Msg: err.Error()}
		}
		return err
	default:
		// Ours is newer, or the versions match while the content does not
		// (which only a failed import leaves): send ours.
		n.mu.Lock()
		if n.loc == nil {
			n.mu.Unlock()
			return nil
		}
		b, err := n.exportBundle(ctx)
		n.mu.Unlock()
		if err != nil {
			return err
		}
		return call(ctx, seal, m.URL, self, "push", b, nil)
	}
}

// ---- what a node answers ----

// Handler serves RPCPath. It needs no login: a message that was not sealed
// with the cluster secret is refused before anything is looked at.
func (n *Node) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		seal := n.seal
		n.mu.Unlock()
		if r.Method != http.MethodPost || seal == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
		if err != nil {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		plain, err := seal.open(raw, "request")
		var req request
		if err != nil || json.Unmarshal(plain, &req) != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var resp response
		if skew := time.Since(time.Unix(req.At, 0)); skew > maxSkew || skew < -maxSkew {
			resp = response{Error: "the clocks of the two nodes differ by more than five minutes", Code: "clock"}
		} else if data, err := n.serve(r.Context(), req); err != nil {
			resp = response{Error: err.Error()}
			var re *rpcError
			if errors.As(err, &re) {
				resp.Code = re.Code
			}
		} else {
			resp.Data, _ = json.Marshal(data)
		}
		out, _ := json.Marshal(resp)
		sealed, err := seal.seal(out, responseAAD(raw))
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(sealed)
	})
}

func (n *Node) serve(ctx context.Context, req request) (any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return nil, &rpcError{Code: "not_member", Msg: "this server is not part of a cluster"}
	}
	if req.Op == "join" {
		return n.serveJoin(ctx, req)
	}
	member := false
	for _, m := range n.Members(ctx) {
		member = member || m.ID == req.From
	}
	if !member {
		return nil, &rpcError{Code: "not_member", Msg: "the sending node is not a member of this cluster"}
	}
	switch req.Op {
	case "status":
		return n.statusLocked(ctx), nil
	case "pull":
		if _, err := n.noteLocalChange(ctx); err != nil {
			return nil, err
		}
		return n.exportBundle(ctx)
	case "push":
		var b bundle
		if err := json.Unmarshal(req.Args, &b); err != nil {
			return nil, err
		}
		if _, err := n.noteLocalChange(ctx); err != nil {
			return nil, err
		}
		if !b.Version.newer(n.loc.Version) {
			return map[string]any{"taken": false}, nil
		}
		err := n.importBundle(ctx, b)
		if errors.Is(err, errRemoved) {
			// This is how a node learns it was taken out.
			n.opt.Log.Warn("this node was removed from the cluster; it continues as a single server")
			n.detach(ctx)
			return map[string]any{"taken": false}, nil
		}
		return map[string]any{"taken": err == nil}, err
	case "analytics":
		var a struct {
			Caller json.RawMessage `json:"caller"`
			Method string          `json:"method"`
			Target string          `json:"target"`
			Body   []byte          `json:"body"`
		}
		if err := json.Unmarshal(req.Args, &a); err != nil {
			return nil, err
		}
		if n.opt.Analytics == nil {
			return nil, errors.New("analytics are not available on this node")
		}
		// Not under the lock: a query can take a while.
		n.mu.Unlock()
		status, body := n.opt.Analytics(ctx, a.Caller, a.Method, a.Target, a.Body)
		n.mu.Lock()
		return map[string]any{"status": status, "body": body}, nil
	case "challenge":
		var token string
		json.Unmarshal(req.Args, &token)
		if n.opt.Challenge != nil {
			if k, ok := n.opt.Challenge(token); ok {
				return k, nil
			}
		}
		return nil, &rpcError{Code: "unknown", Msg: "no such challenge"}
	}
	return nil, errors.New("unknown request")
}

func (n *Node) serveJoin(ctx context.Context, req request) (any, error) {
	var m Member
	if err := json.Unmarshal(req.Args, &m); err != nil || m.ID == "" || m.ID != req.From {
		return nil, errors.New("malformed join request")
	}
	name, addr, err := checkMember(m.Name, m.URL)
	if err != nil {
		return nil, err
	}
	members := n.Members(ctx)
	if len(members) >= 16 {
		return nil, errors.New("a cluster has at most 16 nodes")
	}
	var keep []Member
	for _, old := range members {
		if old.URL == addr {
			continue // the same server joining again replaces its old entry
		}
		if old.Name == name {
			return nil, errors.New("another node already has that name")
		}
		keep = append(keep, old)
	}
	keep = append(keep, Member{ID: m.ID, Name: name, URL: addr, JoinedAt: time.Now().Unix()})
	if err := n.opt.Store.SetSetting(ctx, membersKey, keep); err != nil {
		return nil, err
	}
	if _, err := n.noteLocalChange(ctx); err != nil {
		return nil, err
	}
	key, err := readMasterKey(n.opt.KeyPath)
	if err != nil {
		return nil, err
	}
	b, err := n.exportBundle(ctx)
	if err != nil {
		return nil, err
	}
	n.opt.Log.Info("a node joined the cluster", "name", name, "url", addr)
	n.Poke()
	return joinReply{MasterKey: key, Bundle: b}, nil
}

func (n *Node) statusLocked(ctx context.Context) statusReply {
	st := statusReply{ID: n.loc.ID, Name: n.loc.Name, Software: n.opt.Software, Schema: n.schema,
		Version: n.loc.Version, Hash: n.loc.Hash, Time: time.Now().Unix(), Started: n.started.Unix()}
	if n.opt.NodeInfo != nil {
		st.Node = n.opt.NodeInfo(ctx)
	}
	return st
}

// ---- what the interface shows ----

// NodeStatus is one row of the cluster status page.
type NodeStatus struct {
	Member
	Self               bool   `json:"self"`
	IssuesCertificates bool   `json:"issues_certificates"`
	Reachable          bool   `json:"reachable"`
	Error              string `json:"error,omitempty"`
	LastSeen           int64  `json:"last_seen,omitempty"`
	Software           string `json:"software,omitempty"`
	ConfigVersion      int64  `json:"config_version"`
	ConfigFrom         string `json:"config_from,omitempty"` // name of the node the version was made on
	ConfigAt           int64  `json:"config_at,omitempty"`
	InSync             bool   `json:"in_sync"` // same configuration as this node
	Behind             int64  `json:"behind"`  // versions behind this node (negative: ahead)
	ClockOffsetSeconds int64  `json:"clock_offset_seconds"`
	UptimeSeconds      int64  `json:"uptime_seconds,omitempty"`
	SoftwareMismatch   bool   `json:"software_mismatch"`
	Node               any    `json:"node,omitempty"`
}

// Status is what the cluster status page shows.
type Status struct {
	Enabled bool         `json:"enabled"`
	Self    string       `json:"self,omitempty"`
	Version int64        `json:"config_version,omitempty"`
	Nodes   []NodeStatus `json:"nodes"`
}

func (n *Node) Status(ctx context.Context) Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.loc == nil {
		return Status{Nodes: []NodeStatus{}}
	}
	members := n.Members(ctx)
	names := map[string]string{}
	for _, m := range members {
		names[m.ID] = m.Name
	}
	acme := n.acmeNode(ctx)
	self := n.statusLocked(ctx)
	out := Status{Enabled: true, Self: n.loc.ID, Version: n.loc.Version.N}
	fill := func(ns *NodeStatus, st statusReply) {
		ns.Software, ns.ConfigVersion, ns.ConfigAt = st.Software, st.Version.N, st.Version.At
		ns.ConfigFrom = names[st.Version.Origin]
		ns.InSync = st.Hash == self.Hash
		ns.Behind = self.Version.N - st.Version.N
		ns.UptimeSeconds = st.Time - st.Started
		ns.SoftwareMismatch = st.Software != self.Software || st.Schema != self.Schema
		ns.Node = st.Node
	}
	for _, m := range members {
		ns := NodeStatus{Member: m, IssuesCertificates: m.ID == acme}
		if m.ID == n.loc.ID {
			ns.Self, ns.Reachable, ns.LastSeen = true, true, self.Time
			fill(&ns, self)
		} else if p := n.peers[m.ID]; p != nil {
			ns.Reachable, ns.Error = p.Reachable, p.Error
			if !p.LastSeen.IsZero() {
				ns.LastSeen = p.LastSeen.Unix()
			}
			if p.Info != nil {
				fill(&ns, *p.Info)
				ns.ClockOffsetSeconds = p.Info.Time - p.LastSeen.Unix()
				if !p.Reachable {
					ns.InSync = false // what is known is old
				}
			}
		} else {
			ns.Error = "not contacted yet"
		}
		out.Nodes = append(out.Nodes, ns)
	}
	sort.Slice(out.Nodes, func(i, j int) bool {
		if out.Nodes[i].Self != out.Nodes[j].Self {
			return out.Nodes[i].Self
		}
		return out.Nodes[i].Name < out.Nodes[j].Name
	})
	return out
}

// Analytics runs an analytics request on another node, as the given caller.
func (n *Node) Analytics(ctx context.Context, nodeID string, caller json.RawMessage, method, target string, body []byte) (int, []byte, error) {
	n.mu.Lock()
	if n.loc == nil {
		n.mu.Unlock()
		return 0, nil, errors.New("this server is not part of a cluster")
	}
	seal, self := n.seal, n.loc.ID
	n.mu.Unlock()
	for _, m := range n.Members(ctx) {
		if m.ID != nodeID {
			continue
		}
		var out struct {
			Status int    `json:"status"`
			Body   []byte `json:"body"`
		}
		err := call(ctx, seal, m.URL, self, "analytics", map[string]any{"caller": caller, "method": method, "target": target, "body": body}, &out)
		return out.Status, out.Body, err
	}
	return 0, nil, errors.New("no such node")
}

// FetchChallenge asks the node that issues certificates for the answer to
// an ACME challenge that arrived here.
func (n *Node) FetchChallenge(ctx context.Context, token string) (string, bool) {
	n.mu.Lock()
	if n.loc == nil {
		n.mu.Unlock()
		return "", false
	}
	seal, self := n.seal, n.loc.ID
	n.mu.Unlock()
	target := n.acmeNode(ctx)
	if target == self {
		return "", false
	}
	for _, m := range n.Members(ctx) {
		if m.ID == target {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			var key string
			if err := call(cctx, seal, m.URL, self, "challenge", token, &key); err == nil && key != "" {
				return key, true
			}
		}
	}
	return "", false
}

// Bind connects the node to the parts of ngmym it asks on behalf of others.
// Called once, before Run.
func (n *Node) Bind(nodeInfo func(ctx context.Context) any, analytics func(ctx context.Context, caller json.RawMessage, method, target string, body []byte) (int, []byte)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.opt.NodeInfo, n.opt.Analytics = nodeInfo, analytics
}

// BindCertificates connects the node to the certificate manager.
func (n *Node) BindCertificates(changed func(), challenge func(token string) (string, bool)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.opt.CertsChanged, n.opt.Challenge = changed, challenge
}

// SyncNow runs one round with every node and returns when it is done.
func (n *Node) SyncNow(ctx context.Context) { n.round(ctx) }

// BindApply sets what makes nginx match the configuration after a sync.
func (n *Node) BindApply(apply func(ctx context.Context)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.opt.Apply = apply
}
