package acme

import (
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/miekg/dns"
)

// Before asking the certificate authority to validate a DNS challenge, the
// ACME library asks the domain's own nameservers whether the record is
// there. That only works where this machine can reach nameservers on the
// internet directly. Many networks redirect every outgoing DNS query to a
// local resolver (or block them): the answers then come from that resolver's
// cache, which can go on saying "no such record" for a quarter of an hour
// after the record was created. The check would fail although everything is
// in order, so on such a network it is replaced by a plain wait and the
// authority, which is the one that has to see the record, decides.

// blindWait is how long to wait instead of checking. Providers confirm the
// change themselves before it starts (Route 53 reports it as in sync).
const blindWait = 60 * time.Second

// issueDeadline bounds one issuance, so that nothing can sit in "Issuing"
// forever or hold up the certificates queued behind it.
const issueDeadline = 30 * time.Minute

// Root nameservers: they answer for "." themselves and never offer recursion.
var dnsProbeServers = []string{"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53"}

type dnsReach struct {
	mu     sync.Mutex
	at     time.Time
	direct bool
	why    string
}

// directDNS reports whether queries to nameservers on the internet arrive
// there, and if not, what happens to them. The answer is kept for ten minutes.
func (d *dnsReach) directDNS(now time.Time) (bool, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.at.IsZero() && now.Sub(d.at) < 10*time.Minute {
		return d.direct, d.why
	}
	d.at = now
	d.direct, d.why = probeDNS(dnsProbeServers, 3*time.Second)
	return d.direct, d.why
}

func probeDNS(servers []string, timeout time.Duration) (bool, string) {
	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeNS)
	q.RecursionDesired = false
	c := &dns.Client{Timeout: timeout}
	answered := false
	for _, s := range servers {
		r, _, err := c.Exchange(q, s)
		if err != nil || r == nil {
			continue
		}
		answered = true
		// The real thing is authoritative and does not recurse. A resolver
		// standing in for it offers recursion.
		if r.Authoritative && !r.RecursionAvailable {
			return true, ""
		}
	}
	if answered {
		return false, "this network redirects DNS queries to its own resolver"
	}
	return false, "this network blocks DNS queries to nameservers on the internet"
}

// checkGrace is how long the record may stay invisible from here before the
// certificate authority is asked regardless. Interception is not always
// detectable (some networks redirect only part of the traffic), and a stale
// cache anywhere on the way has the same effect. Failing at that point would
// gain nothing: the authority's own lookup is the one that counts, and if
// the record really is missing it says so.
const checkGrace = 75 * time.Second

// patientCheck wraps the library's check of a challenge record: it passes
// the result on, except that a record still not seen after grace counts as
// ready. gaveUp is told once per record.
func patientCheck(grace time.Duration, now func() time.Time, gaveUp func(fqdn string, lastErr error)) dns01.WrapPreCheckFunc {
	var mu sync.Mutex
	first := map[string]time.Time{}
	return func(_, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
		mu.Lock()
		start, seen := first[fqdn+" "+value]
		if !seen {
			start = now()
			first[fqdn+" "+value] = start
		}
		mu.Unlock()
		ok, err := check(fqdn, value)
		if ok || now().Sub(start) < grace {
			return ok, err
		}
		if gaveUp != nil {
			gaveUp(fqdn, err)
		}
		return true, nil
	}
}
