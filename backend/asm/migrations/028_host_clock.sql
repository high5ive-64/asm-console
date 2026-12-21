-- One SLA clock per host (#264). finding_hosts.first_seen: when this host was first seen with this finding, so a host
-- added to an old finding doesn't start out overdue. host_clock: when the host's current priority clock started, so
-- resolving its oldest finding doesn't move the clock, and a raised priority can only bring the due date forward.
ALTER TABLE finding_hosts ADD COLUMN first_seen TEXT;
UPDATE finding_hosts SET first_seen = (SELECT first_seen FROM findings WHERE id = finding_hosts.finding_id);
CREATE TABLE host_clock (
  scan_id  TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  host     TEXT NOT NULL,
  priority TEXT NOT NULL,
  since    TEXT NOT NULL,
  PRIMARY KEY (scan_id, host)
);
