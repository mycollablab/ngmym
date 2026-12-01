-- Certificate authorities are data, so users can add their own (another
-- public CA, or a private one such as step-ca). acme_accounts.directory holds
-- the name of a row here.
CREATE TABLE acme_cas (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,          -- stable key, e.g. 'letsencrypt'
  label         TEXT NOT NULL,
  directory_url TEXT NOT NULL,
  eab_kid       TEXT,                          -- external account binding, if the CA requires it
  eab_hmac_enc  BLOB,                          -- AES-GCM encrypted
  ca_cert       TEXT,                          -- PEM trust anchor for a private CA's ACME endpoint
  builtin       INTEGER NOT NULL DEFAULT 0,    -- shipped with ngmym; cannot be deleted
  created_at    INTEGER NOT NULL
);
INSERT INTO acme_cas (name, label, directory_url, builtin, created_at) VALUES
  ('letsencrypt', 'Let''s Encrypt', 'https://acme-v02.api.letsencrypt.org/directory', 1, unixepoch()),
  ('letsencrypt-staging', 'Let''s Encrypt (staging)', 'https://acme-staging-v02.api.letsencrypt.org/directory', 1, unixepoch());
