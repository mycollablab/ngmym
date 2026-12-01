-- Roles and scope. An administrator can do everything; other users hold any
-- of: config_read, config_write (which includes reading), analytics.
-- scope is '*' for everything, or a comma-separated list of domains
-- ('app.example.com', '*.example.com') the user's roles are limited to.
-- Existing users keep what they could do before.
ALTER TABLE users ADD COLUMN roles TEXT NOT NULL DEFAULT 'config_read,config_write,analytics';
ALTER TABLE users ADD COLUMN scope TEXT NOT NULL DEFAULT '*';

-- A host can serve files of its own instead of forwarding to a backend
-- (a parked or "squatter" domain).
ALTER TABLE proxy_hosts ADD COLUMN mode TEXT NOT NULL DEFAULT 'proxy' CHECK (mode IN ('proxy', 'static'));
ALTER TABLE proxy_hosts ADD COLUMN static_fallback INTEGER NOT NULL DEFAULT 1; -- unknown paths show index.html
CREATE TABLE proxy_host_files (
  id            INTEGER PRIMARY KEY,
  proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
  path          TEXT NOT NULL,     -- relative, e.g. 'index.html' or 'css/site.css'
  body          TEXT NOT NULL,
  UNIQUE (proxy_host_id, path)
);
