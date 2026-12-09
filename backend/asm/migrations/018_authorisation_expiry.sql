-- Authorisation expiry and a visible reason when a scheduled run is blocked (#54).
-- valid_until: ISO date, last day the approval covers (inclusive). NULL = no end date (existing rows keep running).
ALTER TABLE authorisations ADD COLUMN valid_until TEXT;
ALTER TABLE schedules ADD COLUMN last_blocked_at TEXT;
ALTER TABLE schedules ADD COLUMN last_block_reason TEXT;
