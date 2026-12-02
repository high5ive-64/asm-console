-- Workflow fields for triage: owner / team / ticket, surfaced when a host is marked "investigating".
ALTER TABLE triage ADD COLUMN owner TEXT;
ALTER TABLE triage ADD COLUMN team TEXT;
ALTER TABLE triage ADD COLUMN ticket TEXT;
