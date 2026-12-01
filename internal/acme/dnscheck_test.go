package acme

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// serveDNS answers every query the way a root server (direct) or a
// redirecting resolver would.
func serveDNS(t *testing.T, resolver bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative, m.RecursionAvailable = !resolver, resolver
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestProbeDNS(t *testing.T) {
	if ok, why := probeDNS([]string{serveDNS(t, false)}, time.Second); !ok {
		t.Errorf("a nameserver answering for itself: %q", why)
	}
	if ok, why := probeDNS([]string{serveDNS(t, true)}, time.Second); ok || why == "" {
		t.Error("a resolver answering in a nameserver's place went unnoticed")
	}
	// Nothing answers at all.
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	dead := pc.LocalAddr().String()
	pc.Close()
	if ok, why := probeDNS([]string{dead}, 300*time.Millisecond); ok || why == "" {
		t.Error("blocked DNS went unnoticed")
	}
	// One good server is enough, whatever the others do.
	if ok, _ := probeDNS([]string{dead, serveDNS(t, false)}, 300*time.Millisecond); !ok {
		t.Error("a reachable nameserver after an unreachable one should count")
	}
}
