-- #423: a finding set to resolved, then false positive, then open again kept every host marked resolved. It is open, so clear those
-- marks: a host's score follows the hosts a finding is still open on, and one host's fix must not close it on the others.
UPDATE finding_hosts SET resolved_at = NULL, resolved_by = NULL WHERE finding_id IN (
  SELECT id FROM findings WHERE status NOT IN ('false_positive', 'resolved')
  AND NOT EXISTS (SELECT 1 FROM finding_hosts fh WHERE fh.finding_id = findings.id AND fh.resolved_at IS NULL));
