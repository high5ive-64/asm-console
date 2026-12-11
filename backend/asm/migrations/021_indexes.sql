-- Indexes for the hot reads (#119). Nearly every read filters findings by scan (and open status);
-- the previous-scan lookup and the trend series filter scans by root domain.
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id, status);
CREATE INDEX IF NOT EXISTS scans_root ON scans(root_domain);
