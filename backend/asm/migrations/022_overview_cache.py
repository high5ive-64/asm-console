"""A per-scan cache of the overview headline (RAG, values, severity) for Home and the trend chart (#120).

/api/history rebuilt every scan's full overview on each Home load. The headline is now stored here on first
read. Triggers on every table the overview reads clear a scan's row when any of its inputs change, so the
cache can't disagree with the Overview tab (a finding resolved, a host triaged, a stage re-run...).

A later migration that rebuilds one of these tables (create new, copy, drop, rename) drops its triggers with
it and must recreate them; ALTER TABLE ... ADD COLUMN keeps them.
"""

# table -> the scan of the changed row ({r} is NEW or OLD)
SCAN_OF = {
    "scans": "{r}.id",
    "stages": "{r}.scan_id",
    "findings": "{r}.scan_id",
    "assets": "{r}.scan_id",
    "triage": "{r}.scan_id",
    "scope_items": "{r}.scan_id",
    "dns_records": "{r}.scan_id",
    "finding_hosts": "(SELECT scan_id FROM findings WHERE id = {r}.finding_id)",
}


def upgrade(conn) -> None:
    conn.execute("CREATE TABLE overview_cache (scan_id TEXT PRIMARY KEY, summary TEXT NOT NULL)")
    for table, scan in SCAN_OF.items():
        for event, rows in (("INSERT", ["NEW"]), ("UPDATE", ["OLD", "NEW"]), ("DELETE", ["OLD"])):
            where = " OR ".join(f"scan_id = {scan.format(r=r)}" for r in rows)
            conn.execute(f"CREATE TRIGGER overview_cache_{table}_{event.lower()} AFTER {event} ON {table} "
                         f"BEGIN DELETE FROM overview_cache WHERE {where}; END")
