-- Security review fixes.
-- users.tokens_revoked_at: OAuth sign-ins (refresh token families) that
-- started before it are refused; set when the password changes. It travels
-- with the user, so a node revokes the refresh tokens it issued itself.
ALTER TABLE users ADD COLUMN tokens_revoked_at INTEGER NOT NULL DEFAULT 0;
-- oauth_refresh_tokens.issued_at: when the token's family started.
ALTER TABLE oauth_refresh_tokens ADD COLUMN issued_at INTEGER NOT NULL DEFAULT 0;
UPDATE oauth_refresh_tokens SET issued_at = created_at;
-- Clients that registered through the MCP address may read certificates,
-- so the config tool can offer them.
UPDATE oauth_clients SET scopes = trim(scopes || ' certs:read')
  WHERE dynamic = 1 AND instr(' ' || scopes || ' ', ' certs:read ') = 0;
