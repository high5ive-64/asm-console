"""Structured finding facts: KEV, EPSS, CVE ids, version confidence and every affected host become fields.

Before this, they were encoded in the title ("... (CISA KEV, unverified version match): CVE-...") and a
comma-joined `host`, and parsed back out by each reader. Existing findings are backfilled from that
encoding and their titles rewritten to the new form, so scan-to-scan comparisons stay like for like.
"""
import json

from asm.findings import legacy_facts


def upgrade(conn) -> None:
    conn.execute("ALTER TABLE findings ADD COLUMN kev INTEGER NOT NULL DEFAULT 0")
    conn.execute("ALTER TABLE findings ADD COLUMN epss REAL")
    conn.execute("ALTER TABLE findings ADD COLUMN cves TEXT NOT NULL DEFAULT '[]'")
    conn.execute("ALTER TABLE findings ADD COLUMN confidence TEXT")
    conn.execute("CREATE TABLE finding_hosts ("
                 " finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,"
                 " host TEXT NOT NULL,"
                 " PRIMARY KEY (finding_id, host))")
    conn.execute("CREATE INDEX finding_hosts_host ON finding_hosts(host)")
    rows = conn.execute("SELECT id, area, title, host, evidence_ref FROM findings").fetchall()
    for r in rows:
        f = legacy_facts(r["title"], r["area"], r["host"], r["evidence_ref"])
        conn.execute("UPDATE findings SET kev = ?, epss = ?, cves = ?, confidence = ?, title = ?, host = ? WHERE id = ?",
                     (int(f["kev"]), f["epss"], json.dumps(f["cves"]), f["confidence"], f["title"],
                      f["hosts"][0] if f["hosts"] else None, r["id"]))
        for h in f["hosts"]:
            conn.execute("INSERT OR IGNORE INTO finding_hosts (finding_id, host) VALUES (?, ?)", (r["id"], h))
