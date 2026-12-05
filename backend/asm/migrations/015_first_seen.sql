-- When a finding / host was first seen for a target, inherited across a target's scans so "age" survives
-- rescans. Forward-only: rows from scans before this migration stay NULL (unknown).
ALTER TABLE findings ADD COLUMN first_seen TEXT;
ALTER TABLE assets ADD COLUMN first_seen TEXT;
