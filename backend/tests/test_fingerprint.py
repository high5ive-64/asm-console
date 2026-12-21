"""A finding keeps its first-seen date and verdict when only its title count, host order or roll-up contents change (#265)."""
import pytest

from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_view import stamp_first_seen


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "asm.db"
    migrate(p)
    d = DB(p)
    yield d
    d.close()


def _scan(db, sid, day):
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
           sid, f"2026-{day}T00:00:00+00:00", f"2026-{day}T01:00:00+00:00")
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)


def _two_scans(db, first, second):
    """Record `first` in scan a, call it a false positive, record `second` in scan b; return b's row and the host rows."""
    (t1, h1, tool, area), (t2, h2) = first, second
    _scan(db, "a", "01-01")
    fid = fmod.record(db, "a", area, "low", t1, h1, tool)
    stamp_first_seen(db, "a")
    db.run("UPDATE findings SET status = 'false_positive', note = 'known' WHERE id = ?", fid)
    _scan(db, "b", "02-01")
    fmod.record(db, "b", area, "low", t2, h2, tool)
    stamp_first_seen(db, "b")
    return db.one("SELECT id, first_seen, status, note FROM findings WHERE scan_id = 'b'")


def _kept(row):
    assert row["first_seen"].startswith("2026-01-01") and row["status"] == "false_positive" and row["note"] == "known"


def test_title_count_change_keeps_first_seen_and_verdict(db):
    _kept(_two_scans(db, ("CSP Header Not Set (3 instances)", "www.acme.com", "zap", "web"),
                     ("CSP Header Not Set (5 instances)", "www.acme.com")))


def test_host_list_reorder_keeps_first_seen_and_verdict(db):
    _kept(_two_scans(db, ("Exposed Redis on port 6379", ["a.acme.com", "b.acme.com"], "naabu", "exposure"),
                     ("Exposed Redis on port 6379", ["b.acme.com", "a.acme.com"])))


def test_rollup_gaining_a_cve_keeps_first_seen_and_verdict(db):
    _kept(_two_scans(db, ("1 CVE listed for nginx (low exploit likelihood)", "www.acme.com", "intel-cve", "vulns"),
                     ("2 CVEs listed for nginx (low exploit likelihood)", "www.acme.com")))


def test_a_different_port_is_a_different_finding(db):
    row = _two_scans(db, ("Redis exposed on port 6379", "a.acme.com", "naabu", "exposure"), ("Redis exposed on port 6380", "a.acme.com"))
    assert row["status"] == "observation" and row["first_seen"].startswith("2026-02-01")


def test_rows_without_a_fingerprint_fall_back_to_the_title_key(db):
    _scan(db, "a", "01-01")
    fid = fmod.record(db, "a", "web", "low", "Self-signed TLS certificate", "a.acme.com", "tlsx")
    db.run("UPDATE findings SET fingerprint = NULL WHERE id = ?", fid)
    stamp_first_seen(db, "a")
    _scan(db, "b", "02-01")
    fmod.record(db, "b", "web", "low", "Self-signed TLS certificate", "a.acme.com", "tlsx")
    stamp_first_seen(db, "b")
    assert db.one("SELECT first_seen FROM findings WHERE scan_id = 'b'")["first_seen"].startswith("2026-01-01")


def test_a_host_joining_a_finding_still_matches_by_title_key_and_starts_its_own_clock(db):
    row = _two_scans(db, ("Exposed Redis on port 6379", ["a.acme.com"], "naabu", "exposure"),
                     ("Exposed Redis on port 6379", ["a.acme.com", "b.acme.com"]))
    _kept(row)
    fh = {r["host"]: r["first_seen"] for r in db.all("SELECT host, first_seen FROM finding_hosts WHERE finding_id = ?", row["id"])}
    assert fh["a.acme.com"].startswith("2026-01-01") and fh["b.acme.com"].startswith("2026-02-01")


def test_migration_backfills_old_rows(db):
    from asm.db import MIGRATIONS_DIR, _load_py, connect
    _scan(db, "a", "01-01")
    fid = fmod.record(db, "a", "web", "low", "Self-signed TLS certificate", ["b.acme.com", "a.acme.com"], "tlsx")
    want = db.one("SELECT fingerprint FROM findings WHERE id = ?", fid)["fingerprint"]
    db.run("DROP INDEX idx_findings_fingerprint")
    db.run("ALTER TABLE findings DROP COLUMN fingerprint")
    conn = connect(db.path)
    _load_py(MIGRATIONS_DIR / "029_finding_fingerprint.py").upgrade(conn)
    conn.commit()
    assert conn.execute("SELECT fingerprint FROM findings WHERE id = ?", (fid,)).fetchone()["fingerprint"] == want
    conn.close()


def _host_joins(db, titles=("Exposed Redis on port 6379",) * 2):
    """Scan a has the finding on one host, scan b on two (so its fingerprint differs); a ticket closed on host a."""
    for sid, day, hosts in (("a", "01-01", ["a.acme.com"]), ("b", "02-01", ["a.acme.com", "b.acme.com"])):
        _scan(db, sid, day)
        db.run("INSERT INTO assets (scan_id,host,ips,in_cmdb,is_live,web_url,tech,tls,ports,cdn,third_party,http_status,edge,found_by) "
               "VALUES (?,?,'[]',0,1,NULL,'[]','{}','[]',0,0,200,'{}','[]')", sid, "a.acme.com")
        fmod.record(db, sid, "exposure", "high", titles[0 if sid == "a" else 1], hosts, "naabu")
    db.run("INSERT INTO triage (scan_id, host, decision, ticket, ticket_state) VALUES ('b', 'a.acme.com', 'ours_unrecorded', 'https://t/1', 'closed')")


def test_a_host_joining_a_finding_is_neither_new_nor_resolved_in_changes(db):
    from asm.scan_view import ScanView
    _host_joins(db)
    ch = ScanView.load(db, "b").changes(ScanView.load(db, "a"))
    assert ch["findings"]["new"] == [] and ch["findings"]["resolved"] == []


def test_a_host_joining_a_finding_keeps_the_ticket_outcome_and_history(db):
    from asm.scan_view import ScanView, scan_history
    from asm.scan_view.serialise import _outcomes
    _host_joins(db)
    view = ScanView.load(db, "b")
    # the finding the ticket covered is still open on the host: reopened, not verified
    assert _outcomes(db, view, {"a.acme.com": {"ticket_state": "closed"}}, ["a.acme.com"]) == {"a.acme.com": "reopened"}
    h = scan_history(db, dict(db.one("SELECT * FROM scans WHERE id = 'b'")))
    assert [(r["new"], r["fixed"]) for r in h] == [(1, 0), (0, 0)]
