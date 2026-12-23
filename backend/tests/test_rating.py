"""#422, #389: a finding that always scores critical, or an expired domain registration, is never left under a green rating."""
import pytest

from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_view import ScanView, build_findings_view

HOST = "www.acme.com"


@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    d.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('a', 'acme.com', 'completed', '2026-01-01T00:00:00+00:00', '/tmp')")
    yield d
    d.close()


def rating(db):
    o = ScanView.load(db, "a").overview
    return o["rag"], [(r["level"], r["count"], r["link"]["filter"]["tag"]) for r in o["reasons"]]


def record(db, title, tool, severity="high", area="exposure", **facts):
    return fmod.record(db, "a", area, severity, title, [HOST], tool, **facts)


@pytest.mark.parametrize("title,tool,facts", [
    ("Exposed environment file (.env)", "webfiles", {}),
    ("Exposed Git repository config", "webfiles", {}),
    ("Leaked secret", "trufflehog", {"confidence": "confirmed"}),
    ("Redis answers without a password", "service-auth", {"confidence": "confirmed"}),
    (fmod.ADMIN_KUDU, "admin-pages", {}),
])
def test_a_finding_that_always_scores_critical_makes_the_rating_red(db, title, tool, facts):
    fid = record(db, title, tool, **facts)
    rag, reasons = rating(db)
    assert rag == "red" and ("red", 1, "always_critical") in reasons
    f = build_findings_view(db, "a")["findings"][0]
    assert f["risk"] >= fmod.CRITICAL_FLOOR and "always_critical" in f["tags"]      # the link opens exactly what was counted
    db.run("UPDATE findings SET status = 'false_positive' WHERE id = ?", fid)
    assert rating(db) == ("green", [])


@pytest.mark.parametrize("confidence,rag", [("confirmed", "red"), ("probable", "red"), ("unconfirmed", "amber")])
def test_a_known_exploited_cve_is_red_only_when_its_version_was_read(db, confidence, rag):
    record(db, "Known-exploited vulnerability for x 1.0: CVE-2024-3400", "intel-cve", "critical", "vulns", kev=True, cves=["CVE-2024-3400"], confidence=confidence)
    assert rating(db)[0] == rag


def test_a_takeover_is_counted_by_its_own_rule_only(db):
    record(db, "Dangling CNAME", "dnsreaper")
    assert fmod.p0_floor(fmod.load(db, "a")[0])[0] == fmod.CRITICAL_FLOOR
    assert rating(db) == ("red", [("red", 1, "takeover")])


def test_a_high_finding_with_a_lower_floor_doesnt_turn_it_red(db):
    record(db, fmod.JS_KEY + "AWS access key", "js-keys")
    assert rating(db)[0] == "amber"


@pytest.mark.parametrize("title,severity,want", [
    ("Domain registration has expired", "high", ("red", [("red", 1, "domain_expired")])),
    ("Domain registration expires within 30 days", "medium", ("amber", [("amber", 1, "domain_expiring")])),
    ("Domain can be transferred to another registrar", "low", ("green", [])),
])
def test_domain_registration(db, title, severity, want):
    record(db, title, "rdap", severity, "dns")
    assert rating(db) == want


def test_an_upgrade_rates_saved_scans_again(tmp_path, monkeypatch):
    """Home and the trend chart keep a copy of each scan's rating: one made by the old rules must not survive them."""
    import json
    import shutil

    from asm import db as dbmod
    from asm.scan_view.serialise import overview_summary
    old = tmp_path / "m"
    old.mkdir()
    for p in dbmod.MIGRATIONS_DIR.iterdir():
        if p.name[:3].isdigit() and int(p.name[:3]) <= 33:
            shutil.copy(p, old / p.name)
    path, real = tmp_path / "asm.db", dbmod.MIGRATIONS_DIR
    monkeypatch.setattr(dbmod, "MIGRATIONS_DIR", old)
    dbmod.migrate(path)
    d = dbmod.DB(path)
    try:
        d.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('a', 'acme.com', 'completed', '2026-01-01T00:00:00+00:00', '/tmp')")
        record(d, "Exposed environment file (.env)", "webfiles")
        d.run("INSERT INTO overview_cache (scan_id, summary) VALUES ('a', ?)", json.dumps({"rag": "green", "values": {}, "severity": {}}))
        assert overview_summary(d, "a")["rag"] == "green"
        monkeypatch.setattr(dbmod, "MIGRATIONS_DIR", real)
        dbmod.migrate(path)
        assert overview_summary(d, "a")["rag"] == ScanView.load(d, "a").overview["rag"] == "red"
    finally:
        d.close()
