-- Consecutive failed issue/renew attempts, for exponential backoff.
ALTER TABLE certificates ADD COLUMN failures INTEGER NOT NULL DEFAULT 0;
