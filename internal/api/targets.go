package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/store"
)

// Where non-administrators may point a proxy host or a stream.
//
// nginx connects from this machine, so a backend on a loopback or
// link-local address reaches services that are only meant for this
// machine: ngmym's own TCP listener (the admin API without the protection
// of the admin site), nginx's status probe, local databases, and the cloud
// metadata service at 169.254.169.254. Private networks stay allowed: that
// is where backends normally live. Administrators can configure anything
// (they can write raw nginx configuration anyway).

var errTargetForbidden = &statusError{http.StatusForbidden,
	"only an administrator can forward to this machine itself (loopback) or to link-local addresses such as 169.254.169.254"}

// statusError is an error with the HTTP status it should be answered with.
type statusError struct {
	status int
	msg    string
}

func (e *statusError) Error() string { return e.msg }

// forbiddenTarget reports whether nginx must not be pointed at a.
func forbiddenTarget(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() ||
		a.Is4() && a.As4()[0] == 0 // 0.0.0.0/8 reaches this machine on Linux
}

// lookupTarget resolves a backend name; a variable so tests can replace it.
var lookupTarget = func(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// checkTargets refuses backends a non-administrator may not use. A name is
// resolved now; one that does not resolve is let through (nginx will not
// load it either, and it may only resolve where nginx runs).
func (s *server) checkTargets(ctx context.Context, id *identity, hosts ...string) error {
	if id.User.IsAdmin {
		return nil
	}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
		if h == "" {
			continue
		}
		if h == "localhost" || strings.HasSuffix(h, ".localhost") {
			return errTargetForbidden
		}
		if a, err := netip.ParseAddr(h); err == nil {
			if forbiddenTarget(a) {
				return errTargetForbidden
			}
			continue
		}
		addrs, err := lookupTarget(ctx, h)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(addrs, forbiddenTarget) {
			return errTargetForbidden
		}
	}
	return nil
}

// hostTargets lists the backends of a proxy host.
func hostTargets(h store.ProxyHost) []string {
	var out []string
	for _, u := range h.Upstreams {
		out = append(out, u.Host)
	}
	for _, l := range h.Locations {
		out = append(out, l.ForwardHost)
	}
	return out
}

// DirectOnly guards ngmym's own TCP listener. Programs on this machine may
// use it (the address is loopback by default), but a request that nginx
// forwarded there from a proxy host is not the admin interface being used
// directly: it would skip everything the admin site enforces. Such a
// request comes from this machine and names a site in its Host header, so
// a loopback peer must also use a loopback name.
func DirectOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if peerIsLoopback(r.RemoteAddr) && !loopbackHost(r.Host) {
			writeError(w, http.StatusForbidden, "this address only serves programs on this machine; use the admin interface's own address")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func peerIsLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}
