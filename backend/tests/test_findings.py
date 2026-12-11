"""Structured finding facts (migration 010): KEV, EPSS, CVEs, confidence and hosts are fields, not title text."""
import json

from asm import findings
from asm.db import DB, MIGRATIONS_DIR, _split_sql, connect, migrate

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)

LEGACY = [
    # (area, severity, title, host, evidence) as written before 010
    ("vulns", "high", "Known-exploited vulnerability reported (CISA KEV, unverified version match): CVE-2023-4448",
     "a.acme.com, b.acme.com, c.acme.com", "93.184.216.34 · Example WidgetServer: Memory corruption"),
    ("vulns", "high", "Known-exploited vulnerability for nginx 1.18.0 (CISA KEV, version confirmed in affected range): CVE-2021-23017",
     "www.acme.com", None),
    ("vulns", "medium", "Likely-exploited vulnerability for nginx 1.18.0 (EPSS 37%, version from page fingerprint): CVE-2019-9511",
     "www.acme.com", None),
    ("vulns", "info", "3 CVEs suggested by service banners (low exploit likelihood)", "mail.acme.com",
     "93.184.216.35: CVE-2020-0001, CVE-2020-0002, cve-2020-0003"),
    ("exposure", "high", "Redis exposed on port 6379", "x.acme.com, y.acme.com", "93.184.216.36:6379"),
]


def _db_at_009(path):
    conn = connect(path)
    conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    for p in sorted(MIGRATIONS_DIR.glob("00*.sql")):
        for st in _split_sql(p.read_text()):
            conn.execute(st)
    conn.execute("INSERT INTO schema_version (version) VALUES (9)")
    conn.execute("INSERT INTO scans (id, root_domain, created_at, run_dir) VALUES ('s1', 'acme.com', 'now', '/tmp/x')")
    for area, sev, title, host, ev in LEGACY:
        conn.execute("INSERT INTO findings (scan_id, area, severity, title, host, source_tool, evidence_ref) "
                     "VALUES ('s1', ?, ?, ?, ?, 'intel-cve', ?)", (area, sev, title, host, ev))
    conn.close()


def test_migration_010_lifts_facts_out_of_titles(tmp_path):
    p = tmp_path / "legacy.db"
    _db_at_009(p)
    assert migrate(p) >= 10
    db = DB(p)
    try:
        f = {x["title"]: x for x in findings.load(db, "s1")}
    finally:
        db.close()
    kev_ip = f["Known-exploited vulnerability reported: CVE-2023-4448"]
    assert kev_ip["kev"] and kev_ip["cves"] == ["CVE-2023-4448"] and kev_ip["confidence"] == "unconfirmed"
    # the comma-joined host string becomes every host; `host` keeps the first
    assert kev_ip["hosts"] == ["a.acme.com", "b.acme.com", "c.acme.com"] and kev_ip["host"] == "a.acme.com"
    kev_tech = f["Known-exploited vulnerability for nginx 1.18.0: CVE-2021-23017"]
    assert kev_tech["kev"] and kev_tech["confidence"] == "confirmed"
    likely = f["Likely-exploited vulnerability for nginx 1.18.0: CVE-2019-9511"]
    assert not likely["kev"] and likely["epss"] == 0.37 and likely["confidence"] == "probable"
    assert findings.likely_exploited(likely) and not findings.likely_exploited(kev_tech)
    banner = f["3 CVEs suggested by service banners (low exploit likelihood)"]
    assert banner["cves"] == ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"] and not banner["kev"]
    redis = f["Redis exposed on port 6379"]
    assert redis["confidence"] is None and redis["hosts"] == ["x.acme.com", "y.acme.com"]


def test_record_keeps_every_host_and_validates_confidence(tmp_path):
    p = tmp_path / "x.db"
    migrate(p)
    db = DB(p)
    try:
        db.run("INSERT INTO scans (id, root_domain, created_at, run_dir) VALUES ('s1', 'acme.com', 'now', '/tmp/x')")
        hosts = [f"h{i}.acme.com" for i in range(7)]
        fid = findings.record(db, "s1", "exposure", "high", "Redis exposed on port 6379", hosts, "internetdb", "1.2.3.4:6379")
        single = findings.record(db, "s1", "web", "low", "Something about CVE-2024-1234", "www.acme.com", "zap")
        got = {x["id"]: x for x in findings.load(db, "s1")}
        try:
            findings.record(db, "s1", "vulns", "high", "t", "h", "intel-cve", confidence="sure")
            raise AssertionError("expected ValueError")
        except ValueError:
            pass
    finally:
        db.close()
    assert got[fid]["hosts"] == hosts and got[fid]["host"] == "h0.acme.com"     # no 3-host cap
    assert got[single]["cves"] == ["CVE-2024-1234"] and got[single]["hosts"] == ["www.acme.com"]


def test_record_rejects_unknown_severity_and_ranks_share_one_order(tmp_path):
    """#117: a bad severity used to be stored, then crash scan_view's SEV_ORDER[...] lookups.
    #118: every severity rank derives from findings.SEVERITIES."""
    import pytest
    from asm import attackpaths, api_results, scan_view
    p = tmp_path / "x.db"
    migrate(p)
    db = DB(p)
    try:
        db.run("INSERT INTO scans (id, root_domain, created_at, run_dir) VALUES ('s1', 'acme.com', 'now', '/tmp/x')")
        with pytest.raises(ValueError, match="severity"):
            findings.record(db, "s1", "vulns", "urgent", "t", "h.acme.com", "zap")
        assert db.one("SELECT COUNT(*) AS n FROM findings")["n"] == 0
    finally:
        db.close()
    assert scan_view.SEV_ORDER == {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    assert api_results.SEV_RANK == {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    assert attackpaths._SEV_W == {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def test_overview_and_assets_read_fields(authed, tools):
    """KEV/EPSS counts and per-host risky ports come from the fields, whatever the title says."""
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    db = state.db()
    try:
        for host in ("www.acme.com", "api.acme.com"):
            db.run("INSERT OR IGNORE INTO assets (scan_id, host) VALUES (?, ?)", sid, host)
        findings.record(db, sid, "vulns", "high", "Some wording that never says it", "www.acme.com", "intel-cve",
                        kev=True, cves=["CVE-2023-0001"], confidence="unconfirmed")
        findings.record(db, sid, "vulns", "high", "Another", "api.acme.com", "intel-cve",
                        kev=True, cves=["CVE-2023-0001"], confidence="unconfirmed")     # same CVE: counted once
        findings.record(db, sid, "vulns", "medium", "Likely one", "api.acme.com", "intel-cve",
                        epss=0.5, cves=["CVE-2023-0002"], confidence="probable")
        findings.record(db, sid, "exposure", "high", "Redis exposed on port 6379", ["www.acme.com", "api.acme.com"],
                        "internetdb", "93.184.216.34:6379")
    finally:
        db.close()
    o = client.get(f"/api/scans/{sid}/overview").json()
    assert o["values"]["kev_cves"] == 1
    assets = {a["host"]: a for a in client.get(f"/api/scans/{sid}/assets").json()["assets"]}
    assert assets["www.acme.com"]["risky_ports"] == [6379] and assets["api.acme.com"]["risky_ports"] == [6379]
    f = client.get(f"/api/scans/{sid}/findings").json()["findings"]
    redis = next(x for x in f if x["title"] == "Redis exposed on port 6379")
    assert redis["hosts"] == ["www.acme.com", "api.acme.com"]
    kev = [x for x in f if x["kev"]]
    assert len(kev) == 2 and all(x["cves"] == ["CVE-2023-0001"] and x["version_confidence"] == "unconfirmed" for x in kev)
    assert json.dumps(f)   # serialisable as-is
