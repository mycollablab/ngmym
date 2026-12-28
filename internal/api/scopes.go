package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/mycollablab/ngmym/internal/store"
)

// Scopes. Every request needs one, worked out from the route (see
// requiredScope). A session has the scopes of its user's roles; a token or
// OAuth access token has the scopes it was given, never more than its user's
// roles allow at the time of the request.
const (
	ScopeHostsRead     = "hosts:read"  // proxy, redirection and 404 hosts, streams, access lists, error pages
	ScopeHostsWrite    = "hosts:write" //
	ScopeCertsRead     = "certs:read"  // certificates, certificate authorities, DNS credentials
	ScopeCertsWrite    = "certs:write"
	ScopeNginxRead     = "nginx:read" // nginx options, status, revisions, the admin site, the cluster view
	ScopeNginxWrite    = "nginx:write"
	ScopeBotsRead      = "bots:read" // bot protection status and bans
	ScopeBotsWrite     = "bots:write"
	ScopeAnalyticsRead = "analytics:read" // dashboards, GraphQL, Prometheus metrics
	ScopeAdmin         = "admin"          // users, settings, audit log, upgrades, cluster, OAuth clients, identity providers
	ScopeMCP           = "mcp"            // use ngmym through the MCP service
	ScopeOpenID        = "openid"         // OpenID Connect: an id_token for the signed-in user
	ScopeProfile       = "profile"        // name in the id_token and userinfo
	ScopeEmail         = "email"          // email in the id_token and userinfo
	ScopeOfflineAccess = "offline_access" // a refresh token
)

// ScopeInfo describes a scope for people.
type ScopeInfo struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// PermissionScopes are the scopes that grant access to the API, in the
// order the interface lists them.
var PermissionScopes = []ScopeInfo{
	{ScopeHostsRead, "View hosts, streams, access lists and error pages"},
	{ScopeHostsWrite, "Change hosts, streams, access lists and error pages"},
	{ScopeCertsRead, "View certificates, certificate authorities and DNS credentials"},
	{ScopeCertsWrite, "Request, upload and delete certificates; manage CAs and DNS credentials"},
	{ScopeNginxRead, "View nginx options, status, revisions and the admin site"},
	{ScopeNginxWrite, "Change nginx options, apply, roll back, and control the nginx service"},
	{ScopeBotsRead, "View bot protection status and bans"},
	{ScopeBotsWrite, "Ban and unban addresses"},
	{ScopeAnalyticsRead, "View analytics and metrics"},
	{ScopeAdmin, "Administer ngmym: users, settings, audit log, upgrades, cluster, OAuth"},
	{ScopeMCP, "Use ngmym through the MCP service (AI assistants)"},
}

// IdentityScopes are the OpenID Connect scopes: about the user, not the API.
var IdentityScopes = []ScopeInfo{
	{ScopeOpenID, "Confirm who you are"},
	{ScopeProfile, "Your name"},
	{ScopeEmail, "Your email address"},
	{ScopeOfflineAccess, "Keep access while you are away (refresh token)"},
}

func knownScope(s string) bool {
	for _, set := range [][]ScopeInfo{PermissionScopes, IdentityScopes} {
		for _, x := range set {
			if x.Name == s {
				return true
			}
		}
	}
	return false
}

func isPermissionScope(s string) bool {
	for _, x := range PermissionScopes {
		if x.Name == s {
			return true
		}
	}
	return false
}

// parseScopes reads a space-separated scope list, rejecting unknown names,
// and returns it sorted without repeats. The old token values "read" and
// "write" are accepted when legacy is set.
func parseScopes(s string, legacy bool) ([]string, error) {
	if legacy {
		switch strings.TrimSpace(s) {
		case "read":
			return legacyRead(), nil
		case "write":
			return legacyWrite(), nil
		}
	}
	var out []string
	for _, x := range strings.Fields(s) {
		if !knownScope(x) {
			return nil, fmt.Errorf("unknown scope %q", x)
		}
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out, nil
}

// legacyRead and legacyWrite are what the token values from before scopes
// meant: everything the user can see, or everything the user can do.
func legacyRead() []string {
	return []string{ScopeAnalyticsRead, ScopeBotsRead, ScopeCertsRead, ScopeHostsRead, ScopeNginxRead}
}

func legacyWrite() []string {
	out := []string{}
	for _, x := range PermissionScopes {
		out = append(out, x.Name)
	}
	slices.Sort(out)
	return out
}

// roleScopes are the scopes a user's roles grant.
func roleScopes(u store.User) map[string]bool {
	out := map[string]bool{}
	if u.Disabled {
		return out
	}
	if u.IsAdmin {
		for _, x := range PermissionScopes {
			out[x.Name] = true
		}
		return out
	}
	for _, r := range u.Roles {
		switch r {
		case RoleConfigWrite:
			for _, x := range []string{ScopeHostsWrite, ScopeCertsWrite, ScopeNginxWrite, ScopeBotsWrite} {
				out[x] = true
			}
			fallthrough
		case RoleConfigRead:
			for _, x := range []string{ScopeHostsRead, ScopeCertsRead, ScopeNginxRead, ScopeBotsRead} {
				out[x] = true
			}
		case RoleAnalytics:
			out[ScopeAnalyticsRead] = true
		case RoleMCP:
			out[ScopeMCP] = true
		}
	}
	return out
}

// effectiveScopes is what a credential may do: the scopes it carries that
// its user's roles also grant.
func effectiveScopes(u store.User, granted []string) map[string]bool {
	allowed := roleScopes(u)
	out := map[string]bool{}
	for _, s := range granted {
		if allowed[s] {
			out[s] = true
		}
	}
	return out
}

// sortedScopes lists a scope set.
func sortedScopes(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// areaOf maps a path to the area whose scopes guard it; "" for paths that
// belong to no area (they need "admin").
func areaOf(path string) string {
	for _, a := range []struct{ prefix, area string }{
		{"/api/v1/proxy-hosts", "hosts"}, {"/api/v1/redirection-hosts", "hosts"}, {"/api/v1/dead-hosts", "hosts"},
		{"/api/v1/streams", "hosts"}, {"/api/v1/access-lists", "hosts"}, {"/api/v1/error-pages", "hosts"},
		{"/api/v1/certificates", "certs"}, {"/api/v1/acme-cas", "certs"}, {"/api/v1/dns-credentials", "certs"}, {"/api/v1/dns-providers", "certs"},
		{"/api/v1/nginx", "nginx"}, {"/api/v1/admin-site", "nginx"}, {"/api/v1/cluster/sync", "nginx"},
		{"/api/v1/bots", "bots"},
		{"/api/analytics", "analytics"}, {"/api/graphql", "analytics"}, {"/metrics", "analytics"},
	} {
		if path == a.prefix || strings.HasPrefix(path, a.prefix+"/") {
			return a.area
		}
	}
	return ""
}

// requiredScope is the scope a request needs at a guard level. "" means
// none: public routes, and a signed-in identity's own account.
func requiredScope(lv level, r *http.Request) string {
	area := areaOf(r.URL.Path)
	mutating := r.Method != http.MethodGet && r.Method != http.MethodHead
	switch lv {
	case levelPublic, levelAuth:
		return ""
	case levelAnalytics:
		return ScopeAnalyticsRead
	case levelAdmin:
		// Administrator-only actions need the admin scope, also inside an area.
		return ScopeAdmin
	case levelRead, levelWrite:
		if area == "" {
			return ScopeAdmin
		}
		if area == "analytics" {
			return ScopeAnalyticsRead
		}
		if lv == levelWrite || mutating {
			return area + ":write"
		}
		return area + ":read"
	}
	return ScopeAdmin
}
