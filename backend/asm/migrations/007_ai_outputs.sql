-- 007: AI-generated outputs (M7). One row per (scan, feature). Regenerating replaces the row and
-- clears approval. board_narrative / appendix hold Markdown; triage_hints holds a JSON array.
-- `approved` gates whether a narrative/appendix is allowed into a built report. `redacted` records
-- whether the scan data was pseudonymised before it was sent to the model.
CREATE TABLE ai_outputs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  feature     TEXT NOT NULL CHECK (feature IN ('board_narrative','appendix','triage_hints')),
  content     TEXT NOT NULL,
  provider_id TEXT,
  model       TEXT,
  redacted    INTEGER NOT NULL DEFAULT 0,
  approved    INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL,
  UNIQUE (scan_id, feature)
);
