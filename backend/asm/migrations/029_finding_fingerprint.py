"""findings.fingerprint (#265): a finding's identity across scans, from stable facts instead of title text and the first
host. Old rows are backfilled with the same function record() uses."""
from asm.findings import fingerprint


def upgrade(conn) -> None:
    conn.execute("ALTER TABLE findings ADD COLUMN fingerprint TEXT")
    hosts: dict[int, list[str]] = {}
    for r in conn.execute("SELECT finding_id, host FROM finding_hosts"):
        hosts.setdefault(r["finding_id"], []).append(r["host"])
    for r in conn.execute("SELECT id, area, title, host, source_tool FROM findings").fetchall():
        hl = hosts.get(r["id"]) or ([r["host"]] if r["host"] else [])
        conn.execute("UPDATE findings SET fingerprint = ? WHERE id = ?",
                     (fingerprint(r["source_tool"], r["area"], r["title"], hl), r["id"]))
    conn.execute("CREATE INDEX idx_findings_fingerprint ON findings(fingerprint)")
