-- Read-only export tokens (#29): scripts pull a scan's export.json without a browser session.
-- Only the SHA-256 of each token is stored; the token itself is shown once on creation.
CREATE TABLE api_tokens (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  token_hash   TEXT NOT NULL UNIQUE,
  created_at   TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at   TEXT
);
