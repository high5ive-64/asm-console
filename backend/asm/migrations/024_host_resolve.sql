-- #139: each host a finding covers is resolved on its own (its ticket closing, or by hand); the finding resolves
-- once every host is. resolved_by: 'ticket' or 'manual', as on findings.
ALTER TABLE finding_hosts ADD COLUMN resolved_at TEXT;
ALTER TABLE finding_hosts ADD COLUMN resolved_by TEXT;
-- backfill: every host of an already-resolved finding; then, in open findings, the hosts whose linked ticket is
-- already closed. An open finding whose every host has a closed ticket was reopened by a person: left alone.
UPDATE finding_hosts SET resolved_at = COALESCE((SELECT status_at FROM findings f WHERE f.id = finding_hosts.finding_id), datetime('now')),
                         resolved_by = (SELECT COALESCE(resolved_by, 'manual') FROM findings f WHERE f.id = finding_hosts.finding_id)
 WHERE finding_id IN (SELECT id FROM findings WHERE status = 'resolved');
UPDATE finding_hosts SET resolved_at = COALESCE((SELECT t.decided_at FROM findings f JOIN triage t ON t.scan_id = f.scan_id AND t.host = finding_hosts.host
                                                 WHERE f.id = finding_hosts.finding_id), datetime('now')),
                         resolved_by = 'ticket'
 WHERE resolved_at IS NULL
   AND EXISTS (SELECT 1 FROM findings f JOIN triage t ON t.scan_id = f.scan_id AND t.host = finding_hosts.host
               WHERE f.id = finding_hosts.finding_id AND t.ticket_state = 'closed'
                 AND f.status NOT IN ('false_positive', 'resolved'))
   AND EXISTS (SELECT 1 FROM finding_hosts o JOIN findings f ON f.id = o.finding_id
               LEFT JOIN triage t ON t.scan_id = f.scan_id AND t.host = o.host
               WHERE o.finding_id = finding_hosts.finding_id AND COALESCE(t.ticket_state, '') != 'closed');
