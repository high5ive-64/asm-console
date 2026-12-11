-- Indexes for the hot reads (#119). Nearly every read filters findings by scan; the previous-scan lookup
-- and the trend series filter scans by root domain.
-- findings_scan is on scan_id alone on purpose: its entries stay in rowid order within a scan, so queries
-- with no ORDER BY keep returning findings in insertion order (adding status would reorder them by status).
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS scans_root ON scans(root_domain);
