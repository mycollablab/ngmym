-- identity
CREATE TABLE users (
  id            INTEGER PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name          TEXT NOT NULL,
  password_hash TEXT NOT NULL,              -- argon2id PHC string
  is_admin      INTEGER NOT NULL DEFAULT 0,
  disabled      INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,           -- unix seconds everywhere
  updated_at    INTEGER NOT NULL
);
CREATE TABLE sessions (
  id_hash     BLOB PRIMARY KEY,             -- sha256 of cookie token
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  user_agent  TEXT, ip TEXT
);
CREATE INDEX sessions_expires ON sessions(expires_at);
CREATE TABLE api_tokens (
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  token_hash  BLOB NOT NULL UNIQUE,
  scopes      TEXT NOT NULL DEFAULT 'read',  -- 'read' | 'write'
  last_used_at INTEGER, expires_at INTEGER, created_at INTEGER NOT NULL
);

-- runtime settings (retention, ACME defaults, ui prefs); typed by convention
CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL                        -- JSON
);
-- seeded: analytics.retention_hours = 72, analytics.flush_rows = 10000, acme.default_email, ...

-- certificates
CREATE TABLE acme_accounts (
  id          INTEGER PRIMARY KEY,
  email       TEXT NOT NULL,
  directory   TEXT NOT NULL,                 -- LE prod / staging / custom CA
  key_enc     BLOB NOT NULL,                 -- AES-GCM encrypted private key
  registration TEXT NOT NULL,                -- JSON from lego
  eab_kid     TEXT, eab_hmac_enc BLOB,
  created_at  INTEGER NOT NULL,
  UNIQUE(email, directory)
);
CREATE TABLE dns_credentials (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  provider    TEXT NOT NULL,                 -- lego provider code, e.g. 'cloudflare'
  config_enc  BLOB NOT NULL                  -- encrypted JSON of env-style vars
);
CREATE TABLE certificates (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL,
  source        TEXT NOT NULL CHECK (source IN ('acme','custom')),
  acme_account_id INTEGER REFERENCES acme_accounts(id),
  challenge     TEXT CHECK (challenge IN ('http-01','dns-01')),
  dns_credential_id INTEGER REFERENCES dns_credentials(id),
  key_type      TEXT NOT NULL DEFAULT 'ec256',
  status        TEXT NOT NULL DEFAULT 'pending', -- pending|valid|renewing|error|expired
  not_before    INTEGER, not_after INTEGER,
  renew_after   INTEGER,                     -- from ARI or not_after - 30d
  last_error    TEXT,
  fingerprint   TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE certificate_domains (
  certificate_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  domain         TEXT NOT NULL COLLATE NOCASE,
  PRIMARY KEY (certificate_id, domain)
);
CREATE INDEX certificates_renew ON certificates(status, renew_after);
-- PEM material lives on disk under certs/<id>/; DB stores metadata only.

-- access lists
CREATE TABLE access_lists (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE,
  satisfy_any  INTEGER NOT NULL DEFAULT 0,   -- nginx 'satisfy any|all'
  pass_auth_upstream INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE access_list_rules (
  id             INTEGER PRIMARY KEY,
  access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
  position       INTEGER NOT NULL,
  action         TEXT NOT NULL CHECK (action IN ('allow','deny')),
  cidr           TEXT NOT NULL               -- validated; 'all' allowed
);
CREATE TABLE access_list_users (
  id             INTEGER PRIMARY KEY,
  access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
  username       TEXT NOT NULL,
  password_crypt TEXT NOT NULL,              -- $6$ sha512-crypt, written into htpasswd
  UNIQUE(access_list_id, username)
);

-- hosts
CREATE TABLE proxy_hosts (
  id              INTEGER PRIMARY KEY,
  enabled         INTEGER NOT NULL DEFAULT 1,
  forward_scheme  TEXT NOT NULL CHECK (forward_scheme IN ('http','https')),
  certificate_id  INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  access_list_id  INTEGER REFERENCES access_lists(id) ON DELETE SET NULL,
  ssl_forced      INTEGER NOT NULL DEFAULT 0,
  http2           INTEGER NOT NULL DEFAULT 1,
  hsts            INTEGER NOT NULL DEFAULT 0,
  hsts_subdomains INTEGER NOT NULL DEFAULT 0,
  websockets      INTEGER NOT NULL DEFAULT 0,
  block_exploits  INTEGER NOT NULL DEFAULT 0,
  caching         INTEGER NOT NULL DEFAULT 0,
  analytics       INTEGER NOT NULL DEFAULT 1, -- emit syslog access_log
  file_log        INTEGER NOT NULL DEFAULT 0,
  advanced_config TEXT NOT NULL DEFAULT '',   -- raw nginx, validated by nginx -t
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE proxy_host_upstreams (           -- >1 row => generated upstream{} block
  id            INTEGER PRIMARY KEY,
  proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
  host          TEXT NOT NULL,
  port          INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  weight        INTEGER NOT NULL DEFAULT 1,
  backup        INTEGER NOT NULL DEFAULT 0,
  max_fails     INTEGER, fail_timeout_s INTEGER
);
CREATE TABLE proxy_host_locations (
  id            INTEGER PRIMARY KEY,
  proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
  position      INTEGER NOT NULL,
  match         TEXT NOT NULL,                -- e.g. '/api', '~ ^/img/'
  forward_scheme TEXT, forward_host TEXT, forward_port INTEGER,
  advanced_config TEXT NOT NULL DEFAULT ''
);
CREATE TABLE proxy_host_headers (
  id            INTEGER PRIMARY KEY,
  proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
  location_id   INTEGER REFERENCES proxy_host_locations(id) ON DELETE CASCADE,
  direction     TEXT NOT NULL CHECK (direction IN ('request','response')), -- proxy_set_header | add_header
  name          TEXT NOT NULL,
  value         TEXT NOT NULL
);
CREATE TABLE redirection_hosts (
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
  forward_scheme TEXT NOT NULL, forward_domain TEXT NOT NULL,
  http_code INTEGER NOT NULL DEFAULT 301, preserve_path INTEGER NOT NULL DEFAULT 1,
  certificate_id INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  ssl_forced INTEGER NOT NULL DEFAULT 0, advanced_config TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE dead_hosts (
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
  certificate_id INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
-- one table owns every server_name so uniqueness is enforced across host types
CREATE TABLE host_domains (
  domain      TEXT PRIMARY KEY COLLATE NOCASE,
  host_type   TEXT NOT NULL CHECK (host_type IN ('proxy','redirect','dead')),
  host_id     INTEGER NOT NULL
);
CREATE INDEX host_domains_owner ON host_domains(host_type, host_id);

CREATE TABLE streams (                        -- L4 TCP/UDP, later phase
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
  listen_port INTEGER NOT NULL, tcp INTEGER NOT NULL DEFAULT 1, udp INTEGER NOT NULL DEFAULT 0,
  forward_host TEXT NOT NULL, forward_port INTEGER NOT NULL,
  certificate_id INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  UNIQUE(listen_port, tcp, udp)
);

-- apply history and audit
CREATE TABLE config_revisions (
  id           INTEGER PRIMARY KEY,           -- == generation number
  content_hash TEXT NOT NULL,
  status       TEXT NOT NULL,                 -- applied|failed_test|failed_reload|rolled_back
  error        TEXT,
  created_by   INTEGER REFERENCES users(id),
  created_at   INTEGER NOT NULL
);
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL,
  object_type TEXT NOT NULL, object_id INTEGER, diff TEXT, created_at INTEGER NOT NULL
);
CREATE INDEX audit_log_time ON audit_log(created_at);
