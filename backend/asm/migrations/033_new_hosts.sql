-- Hosts a re-scan's own discovery found (#297), kept per target so a decision outlives the scan that found the host.
-- decision is NULL until a person decides. clone_scan reads it for the next run; a finished scan's scope is never changed.
CREATE TABLE IF NOT EXISTS new_hosts (
  root_domain TEXT NOT NULL,
  host        TEXT NOT NULL,
  grp         TEXT NOT NULL,              -- resolves / third_party, as in scope_items
  reasons     TEXT NOT NULL DEFAULT '[]',
  scan_id     TEXT NOT NULL,              -- the scan that found it first
  first_seen  TEXT NOT NULL,
  decision    TEXT CHECK (decision IN ('included','excluded')),
  decided_at  TEXT,
  PRIMARY KEY (root_domain, host)
);
