-- Custom error pages: one HTML document per status code, served by every
-- managed host in place of nginx's built-in page.
CREATE TABLE error_pages (
  code       INTEGER PRIMARY KEY CHECK (code BETWEEN 400 AND 599),
  body       TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
-- Per proxy host: use the custom pages at all, and whether they also replace
-- error responses that come from the backend itself.
ALTER TABLE proxy_hosts ADD COLUMN error_pages INTEGER NOT NULL DEFAULT 1;
ALTER TABLE proxy_hosts ADD COLUMN intercept_errors INTEGER NOT NULL DEFAULT 0;
