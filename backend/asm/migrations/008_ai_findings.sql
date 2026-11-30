-- Per-finding AI risk explainer output (read-only, advisory). One row per finding.
CREATE TABLE ai_findings (
  scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  finding_id  INTEGER NOT NULL,
  content     TEXT NOT NULL,
  provider_id TEXT,
  model       TEXT,
  created_at  TEXT NOT NULL,
  PRIMARY KEY (scan_id, finding_id)
);
