-- Resolved findings and ticket auto-resolve (#31).
-- findings.status gains 'resolved' (no CHECK constraint on the column, so no table rebuild).
-- resolved_by: 'ticket' (the host's linked ticket closed) or 'manual'; resolved_from: the status before a
-- ticket resolved it, restored if the ticket reopens. triage.ticket_state: the last ticket state seen.
ALTER TABLE findings ADD COLUMN resolved_by TEXT;
ALTER TABLE findings ADD COLUMN resolved_from TEXT;
ALTER TABLE triage ADD COLUMN ticket_state TEXT;
