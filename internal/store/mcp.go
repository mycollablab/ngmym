package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
)

// MCPSite is how the MCP service is published through nginx. Like the admin
// interface it belongs to one node (each node of a cluster has its own name).
type MCPSite struct {
	Enabled       bool   `json:"enabled"`
	FQDN          string `json:"fqdn"`
	Port          int    `json:"port"`
	CertificateID *int64 `json:"certificate_id"` // nil: no certificate yet (the site is not published)
	// Who may reach it: the address rules of this access list; nil means
	// any address (cloud MCP clients connect from the internet).
	AccessListID *int64 `json:"access_list_id"`
	// NoPasswordLogin turns off signing in with a password at the MCP
	// address: only identity providers (single sign-on) remain there, so a
	// guessed password is no use from the internet.
	NoPasswordLogin bool `json:"no_password_login,omitempty"`
}

const mcpSiteKey = "mcp.site"

// MCPSite returns the MCP service settings (all zero when never saved).
func (s *Store) MCPSite(ctx context.Context) MCPSite {
	var m MCPSite
	s.Setting(ctx, mcpSiteKey, &m)
	return m
}

func (s *Store) SetMCPSite(ctx context.Context, m MCPSite) error {
	return s.SetSetting(ctx, mcpSiteKey, m)
}

// Published reports whether the MCP service should be served: enabled, with
// a name, a port and a certificate.
func (m MCPSite) Published() bool {
	return m.Enabled && m.FQDN != "" && m.Port != 0 && m.CertificateID != nil
}

// URL is where MCP clients connect.
func (m MCPSite) URL() string {
	host := m.FQDN
	if m.Port != 443 {
		host += ":" + strconv.Itoa(m.Port)
	}
	return "https://" + host + "/mcp"
}

// Origin is the scheme and host of URL.
func (m MCPSite) Origin() string { return strings.TrimSuffix(m.URL(), "/mcp") }

// CreateDynamicClient registers a client through RFC 7591.
func (s *Store) CreateDynamicClient(ctx context.Context, c OAuthClient) (OAuthClient, error) {
	saved, err := s.SaveOAuthClient(ctx, c, nil, false)
	if err != nil {
		return saved, err
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE oauth_clients SET dynamic = 1 WHERE id = ?", saved.ID)
		return err
	})
	saved.Dynamic = true
	return saved, err
}
