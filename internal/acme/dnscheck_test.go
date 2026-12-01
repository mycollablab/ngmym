package acme

import (
	"errors"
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

func TestPatientCheck(t *testing.T) {
	clock := time.Unix(1000, 0)
	var gaveUp []string
	wrap := patientCheck(time.Minute, func() time.Time { return clock }, func(fqdn string, _ error) { gaveUp = append(gaveUp, fqdn) })
	missing := func(string, string) (bool, error) { return false, errors.New("NXDOMAIN") }
	there := func(string, string) (bool, error) { return true, nil }

	// Not there yet: the answer is passed on while the grace period runs.
	if ok, err := wrap("example.com", "_acme-challenge.example.com.", "v", missing); ok || err == nil {
		t.Fatalf("early: %v %v", ok, err)
	}
	clock = clock.Add(59 * time.Second)
	if ok, _ := wrap("example.com", "_acme-challenge.example.com.", "v", missing); ok {
		t.Fatal("gave up before the grace period ended")
	}
	// Another record has its own clock.
	clock = clock.Add(2 * time.Second)
	if ok, _ := wrap("other.example", "_acme-challenge.other.example.", "v", missing); ok {
		t.Fatal("a record first asked about just now counted as ready")
	}
	// After the grace period the authority is asked anyway.
	if ok, err := wrap("example.com", "_acme-challenge.example.com.", "v", missing); !ok || err != nil {
		t.Fatalf("after the grace period: %v %v", ok, err)
	}
	if len(gaveUp) != 1 || gaveUp[0] != "_acme-challenge.example.com." {
		t.Errorf("gaveUp = %v", gaveUp)
	}
	// A record that is visible passes at once, with no report.
	if ok, _ := wrap("third.example", "_acme-challenge.third.example.", "v", there); !ok || len(gaveUp) != 1 {
		t.Error("a visible record should simply pass")
	}
}

func TestRenewTime(t *testing.T) {
	issued := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for _, c := range []struct{ life, renewAt time.Duration }{
		{90 * day, 60 * day}, {45 * day, 30 * day}, {6 * day, 4 * day}, {398 * day, 398 * day * 2 / 3},
	} {
		if got := renewTime(issued, issued.Add(c.life)).Sub(issued); got != c.renewAt {
			t.Errorf("a certificate valid for %v renews after %v, want %v", c.life, got, c.renewAt)
		}
	}
}
