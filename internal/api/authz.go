package api

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/mycollablab/ngmym/internal/store"
)

// Roles a non-administrator can hold. An administrator has all of them,
// everywhere, plus the administrator-only actions.
const (
	RoleConfigRead  = "config_read"
	RoleConfigWrite = "config_write" // includes reading
	RoleAnalytics   = "analytics"
	RoleMCP         = "mcp" // use ngmym through the MCP service (AI assistants)
)

// ValidRoles is the set a user may be given.
var ValidRoles = map[string]bool{RoleConfigRead: true, RoleConfigWrite: true, RoleAnalytics: true, RoleMCP: true}

// can reports whether the identity holds a role.
// For a token this is what its scopes allow, not only its user's roles.
func (id *identity) can(role string) bool {
	switch role {
	case RoleAnalytics:
		return id.has(ScopeAnalyticsRead)
	case RoleConfigRead:
		return id.has(ScopeNginxRead) || id.has(ScopeHostsRead)
	case RoleConfigWrite:
		return id.has(ScopeNginxWrite) || id.has(ScopeHostsWrite)
	}
	return false
}

// all reports whether the identity's roles apply to everything, not only to
// some domains. Objects that belong to no domain (access lists, streams,
// rollbacks) need this to be changed.
func (id *identity) all() bool {
	if id.limit != nil {
		return false
	}
	if id.User.IsAdmin {
		return true
	}
	for _, s := range id.User.Scope {
		if s == "*" {
			return true
		}
	}
	return false
}

// userAll is all() for the user alone, without the token's limit.
func (id *identity) userAll() bool {
	if id.User.IsAdmin {
		return true
	}
	return slices.Contains(id.User.Scope, "*")
}

// covers reports whether one domain is inside the identity's scope. A scope
// entry is an exact name, or "*.example.com" for every name below
// example.com (at any depth, and the wildcard host "*.example.com" itself).
func (id *identity) covers(domain string) bool {
	if id.all() {
		return true
	}
	if !id.userAll() && !domainMatches(id.User.Scope, domain) {
		return false
	}
	return id.limit == nil || domainMatches(id.limit, domain)
}

func domainMatches(patterns []string, domain string) bool {
	domain = strings.ToLower(domain)
	base := strings.TrimPrefix(domain, "*.")
	for _, pattern := range patterns {
		pattern = strings.ToLower(pattern)
		if pattern == "*" || pattern == domain {
			return true
		}
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok && strings.HasSuffix(base, "."+suffix) {
			return true
		}
	}
	return false
}

// coversAll reports whether every domain is in scope. A host with one
// domain outside the scope is outside it: otherwise a scoped user could
// change how a domain they were not given behaves.
func (id *identity) coversAll(domains []string) bool {
	if id.all() {
		return true
	}
	if len(domains) == 0 {
		return false
	}
	for _, d := range domains {
		if !id.covers(d) {
			return false
		}
	}
	return true
}

const errOutOfScope = "that is outside the domains your account is limited to"

type identityKey struct{}

func withIdentity(r *http.Request, id *identity) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), identityKey{}, id))
}

func identityFrom(ctx context.Context) *identity {
	id, _ := ctx.Value(identityKey{}).(*identity)
	return id
}

// scopeKey distinguishes cached analytics results of differently scoped users.
func (id *identity) scopeKey() string {
	if id == nil || id.all() {
		return "*"
	}
	key := "*"
	if !id.userAll() {
		key = strings.Join(id.User.Scope, ",")
	}
	if id.limit != nil {
		key += "|" + strings.Join(id.limit, ",")
	}
	return key
}

// analyticsHosts returns the proxy host ids a scoped identity may see
// analytics for; nil means no restriction. Redirection and 404 hosts are
// logged as host 0 and are visible only without a scope.
func (s *server) analyticsHosts(ctx context.Context, id *identity) ([]uint32, error) {
	if id == nil || id.all() {
		return nil, nil
	}
	hosts, err := s.Store.ListProxyHosts(ctx)
	if err != nil {
		return nil, err
	}
	allowed := []uint32{}
	for _, h := range hosts {
		if id.coversAll(h.Domains) {
			allowed = append(allowed, uint32(h.ID))
		}
	}
	return allowed, nil
}

func visibleHosts(id *identity, hosts []store.ProxyHost) []store.ProxyHost {
	out := hosts[:0:0]
	for _, h := range hosts {
		if id.coversAll(h.Domains) {
			out = append(out, h)
		}
	}
	if out == nil {
		out = []store.ProxyHost{}
	}
	return out
}

// certAllowed reports whether who may put certificate certID on a host: an
// account limited to some domains can only use certificates for names inside
// its scope. A certificate the host already had may stay.
func (s *server) certAllowed(r *http.Request, who *identity, certID, had *int64) bool {
	if certID == nil || who.all() || (had != nil && *had == *certID) {
		return true
	}
	c, err := s.Store.Certificate(r.Context(), *certID)
	return err == nil && who.coversAll(c.Domains)
}

const errCertScope = "that certificate is for domains outside your account's scope"
