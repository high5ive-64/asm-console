-- Continuous monitoring: a cadence that re-runs a target by cloning its last confirmed scan.
CREATE TABLE schedules (
  id               TEXT PRIMARY KEY,
  template_scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  root_domain      TEXT NOT NULL,
  interval_hours   INTEGER NOT NULL,
  enabled          INTEGER NOT NULL DEFAULT 1,
  created_at       TEXT NOT NULL,
  last_run_at      TEXT,
  last_scan_id     TEXT,
  next_run_at      TEXT
);
