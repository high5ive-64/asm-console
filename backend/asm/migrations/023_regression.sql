-- #88: a finding that was resolved in the previous scan of the target and is seen again is a regression.
-- Set when a scan completes (scan_view.stamp_first_seen); stays set while the finding stays open in later scans.
ALTER TABLE findings ADD COLUMN regression INTEGER NOT NULL DEFAULT 0;
