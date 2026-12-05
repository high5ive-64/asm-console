-- Operator-set business criticality per host, used by the unified risk score. NULL = standard (default).
ALTER TABLE triage ADD COLUMN criticality TEXT;
