-- #544: when the ticket on a host was linked. Tickets linked before this keep NULL: "not known".
ALTER TABLE triage ADD COLUMN ticket_at TEXT;
