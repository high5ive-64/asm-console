-- How a scan was launched: NULL/absent = manual, 'schedule' = created by the continuous-scan scheduler.
ALTER TABLE scans ADD COLUMN origin TEXT;
