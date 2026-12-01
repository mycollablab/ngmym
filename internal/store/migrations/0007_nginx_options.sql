-- Typed nginx options per proxy host, as JSON. A field that is absent is
-- inherited from the server-wide defaults (settings key 'nginx.options').
ALTER TABLE proxy_hosts ADD COLUMN options TEXT NOT NULL DEFAULT '{}';
