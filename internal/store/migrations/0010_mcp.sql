-- MCP service: clients that registered themselves (RFC 7591 dynamic client
-- registration) through the MCP address. They are public clients limited to
-- the MCP scopes; administrators see and delete them like any other.
ALTER TABLE oauth_clients ADD COLUMN dynamic INTEGER NOT NULL DEFAULT 0;

-- The audience (RFC 8707 resource) a refresh token's access tokens are for:
-- '' for ngmym's API, or the MCP address.
ALTER TABLE oauth_refresh_tokens ADD COLUMN resource TEXT NOT NULL DEFAULT '';
