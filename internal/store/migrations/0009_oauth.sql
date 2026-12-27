-- OAuth 2.0 and OpenID Connect.
--
-- Personal API tokens now carry fine-grained scopes (space separated, such
-- as 'hosts:read certs:write'); the old values 'read' and 'write' stay valid.
-- domains limits a token to some domains, on top of its user's scope.
ALTER TABLE api_tokens ADD COLUMN domains TEXT NOT NULL DEFAULT '*';

-- Accounts at external identity providers (OpenID Connect), linked to users.
-- A user created by a first sign-in has an empty password_hash: it cannot
-- sign in with a password.
CREATE TABLE user_identities (
  id            INTEGER PRIMARY KEY,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider      TEXT NOT NULL,             -- the provider's id in the settings
  subject       TEXT NOT NULL,             -- the "sub" claim: stable per provider
  email         TEXT NOT NULL DEFAULT '',  -- as the provider last said, for people
  created_at    INTEGER NOT NULL,
  UNIQUE (provider, subject),
  UNIQUE (user_id, provider)
);

-- Applications that use ngmym as their OAuth authorization server.
CREATE TABLE oauth_clients (
  id            INTEGER PRIMARY KEY,
  client_id     TEXT NOT NULL UNIQUE,
  name          TEXT NOT NULL,
  secret_hash   BLOB,                      -- NULL: a public client (PKCE, no secret)
  redirect_uris TEXT NOT NULL DEFAULT '',  -- space separated, exact match
  grants        TEXT NOT NULL,             -- authorization_code and/or client_credentials
  scopes        TEXT NOT NULL,             -- the most it may be given
  domains       TEXT NOT NULL DEFAULT '*', -- domain limit of its tokens
  enabled       INTEGER NOT NULL DEFAULT 1,
  created_by    INTEGER,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

-- What a user allowed an application, so the consent screen is not shown on
-- every sign-in. A request for more scopes asks again.
CREATE TABLE oauth_consents (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id  TEXT NOT NULL,
  scopes     TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, client_id)
);

-- Refresh tokens. Each use replaces the token with a new one of the same
-- family; using a replaced token again revokes the whole family (a stolen
-- token was used).
CREATE TABLE oauth_refresh_tokens (
  id          INTEGER PRIMARY KEY,
  token_hash  BLOB NOT NULL UNIQUE,
  family      TEXT NOT NULL,
  client_id   TEXT NOT NULL,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scopes      TEXT NOT NULL,
  domains     TEXT NOT NULL DEFAULT '*',
  expires_at  INTEGER NOT NULL,
  used_at     INTEGER,
  created_at  INTEGER NOT NULL
);
CREATE INDEX oauth_refresh_family ON oauth_refresh_tokens(family);
