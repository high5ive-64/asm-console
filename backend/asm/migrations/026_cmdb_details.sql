-- #36: a CMDB entry can say who owns the host and how critical it is, as a ServiceNow CMDB sync reports it.
-- source: 'import' (CSV or Triage's "Add to CMDB") or 'servicenow'.
ALTER TABLE cmdb_entries ADD COLUMN owner TEXT;
ALTER TABLE cmdb_entries ADD COLUMN team TEXT;
ALTER TABLE cmdb_entries ADD COLUMN criticality TEXT;
ALTER TABLE cmdb_entries ADD COLUMN source TEXT NOT NULL DEFAULT 'import';
