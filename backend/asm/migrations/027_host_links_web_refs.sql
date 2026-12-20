-- Declared dependencies per host (kept across scans), the hosts a front page refers to, and the owner's chosen actions.
-- host_links.source: 'manual' (typed on the finding's Triage page), 'csv' (an import) or 'servicenow' (the CMDB sync of cmdb_rel_ci).
CREATE TABLE host_links (
  host       TEXT NOT NULL,
  relation   TEXT NOT NULL CHECK (relation IN ('depends_on', 'used_by')),
  target     TEXT NOT NULL,
  note       TEXT,
  source     TEXT NOT NULL DEFAULT 'manual',
  created_at TEXT NOT NULL,
  PRIMARY KEY (host, relation, target)
);

-- web_refs: from the one front-page request the tech stage already makes per live host; names only, never fetched.
-- kind: script | style | form | frame | redirect | mention (an absolute address in the page text or its inline scripts)
CREATE TABLE web_refs (
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  host    TEXT NOT NULL,
  kind    TEXT NOT NULL,
  target  TEXT NOT NULL,
  PRIMARY KEY (scan_id, host, kind, target)
);
CREATE INDEX web_refs_target ON web_refs (scan_id, target);

-- the owner actions a person ticked off or added on the finding's Triage page: {"off": [fix text], "extra": [text]}
ALTER TABLE triage ADD COLUMN actions TEXT;
