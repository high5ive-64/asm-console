"""P0 floors in the risk score (#257, #261, #263), carry-forward past a failed stage (#259), the server-side active
gate and passive-only schedules (#260). Found in the 2026-12-21 audit."""
from __future__ import annotations

import json

import pytest

from asm import findings as fmod
from asm.db import DB, migrate
from asm.risk import exposure_points, score_finding
from asm.settings_model import RiskWeights
from test_pipeline import AUTH, ready_scan, tools, wait_done  # noqa: F401  (fixture)


def _score(f: dict, criticality: str = "standard", **exp) -> dict:
    """Score a finding the way scan_view does: facts -> exploit tag and P0 floor -> score_finding."""
    ep, er = exposure_points(**{**dict(is_live=True, risky_ports=False, is_agent=False, takeover=False, no_tls=False), **exp})
    return score_finding(severity=f["severity"], exploit=fmod.exploit_tag(f), exposure_pts=ep, exposure_reasons=er,
                         criticality=criticality, age_days=0, floor=fmod.p0_floor(f))


KEV = {"severity": "high", "source_tool": "intel-cve", "cves": ["CVE-2024-3400"], "kev": True, "epss": 0.94, "cvss": 10.0}


# ---- floors ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("criticality", ["standard", "low"])
def test_kev_with_a_fingerprinted_version_is_critical_on_any_asset(criticality):
    out = _score({**KEV, "confidence": "probable"}, criticality)     # without the floor: 65 high, 39 medium
    assert (out["score"], out["band"]) == (70, "critical") and out["reasons"][0].startswith("P0: CISA KEV")


def test_kev_known_only_from_a_banner_floors_at_high():
    out = _score({**KEV, "confidence": "unconfirmed"}, "low")          # 39 -> 45
    assert out["band"] == "high" and "version not confirmed" in out["reasons"][0]


def test_floor_never_lowers_a_score():
    out = _score({**KEV, "confidence": "probable"}, "crown_jewel")     # 65 x 1.3 = 84.5, rounds to 84
    assert out["score"] == 84 and not any(r.startswith("P0") for r in out["reasons"])


def test_a_data_service_gets_the_same_floor_whoever_reports_it():
    f = {"severity": "high", "evidence_ref": "203.0.113.7:6379", "cves": []}
    seen = [_score({**f, "source_tool": t}, "low") for t in ("internetdb", "censys")]
    assert seen[0] == seen[1] and seen[1]["score"] == 45                                         # without the floor: 21
    assert fmod.p0_floor({**f, "source_tool": "censys", "evidence_ref": "203.0.113.7:21"}) is None     # FTP isn't a data service


def test_open_data_service_floors_at_high():
    f = {"severity": "high", "source_tool": "internetdb", "evidence_ref": "203.0.113.7:27017", "cves": []}
    out = _score(f, risky_ports=True)                                  # 30 + 8 + 5 = 43 -> 45
    assert out["band"] == "high" and "authentication not checked" in out["reasons"][0]
    ssh = {**f, "evidence_ref": "203.0.113.7:22", "severity": "medium"}
    assert fmod.p0_floor(ssh) is None                                  # not a data service


def test_dnsreaper_confirmed_takeover_is_critical():
    out = _score({"severity": "high", "source_tool": "dnsreaper", "cves": []}, is_live=False, takeover=True)
    assert out["band"] == "critical"                                   # 30 + 10 = 40 without the floor


@pytest.mark.parametrize("tool", ["baddns-live", "bbot:baddns"])
def test_baddns_takeover_is_critical_only_when_baddns_confirms_it(tool):
    confirmed = {"severity": "high", "source_tool": tool, "confidence": "confirmed", "cves": []}
    possible = {**confirmed, "confidence": "unconfirmed"}
    assert _score(confirmed, is_live=False, takeover=True)["band"] == "critical"
    assert _score(possible, is_live=False, takeover=True)["band"] == "high"


def test_leaked_repo_or_env_file_is_critical():
    f = {"severity": "medium", "source_tool": "webfiles", "cves": [],  # .svn is medium; .env / .git high
         "title": "Exposed Subversion metadata (/.svn/entries)"}
    assert _score(f)["band"] == "critical"


LEAKED = {"severity": "critical", "source_tool": "trufflehog", "confidence": "confirmed", "cves": [],
          "title": "Verified AWS secret in GitHub repository acme-corp/infra"}


@pytest.mark.parametrize(("criticality", "is_live"), [("standard", True), ("low", True), ("low", False)])
def test_a_verified_leaked_secret_is_critical_on_any_asset(criticality, is_live):
    out = _score(LEAKED, criticality, is_live=is_live)                 # without the floor: 45 high, 27 medium, 24 low (40 x 0.6)
    assert (out["score"], out["band"]) == (70, "critical") and out["reasons"][0].startswith("P0: leaked secret")


def test_only_a_verified_open_leaked_secret_is_floored():
    assert fmod.p0_floor({**LEAKED, "confidence": "unconfirmed"}) is None
    assert fmod.p0_floor({**LEAKED, "status": "resolved"}) is None


def test_closed_findings_get_no_floor():
    assert fmod.p0_floor({**KEV, "confidence": "confirmed", "status": "false_positive"}) is None


def test_bbot_confidence_is_read_from_the_description_or_the_data():
    from asm.scan_run.intake import bbot_confidence
    assert bbot_confidence({}, "Dangling CNAME, probable takeover. Confidence: [CONFIRMED] Signature: [x]") == "confirmed"
    assert bbot_confidence({"confidence": "HIGH"}, "") == "probable"
    assert bbot_confidence({}, "Dangling CNAME. Confidence: [MEDIUM]") == "unconfirmed"
    assert bbot_confidence({}, "no label") == "unconfirmed"


def test_weights_cannot_zero_out_critical():
    zero = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    with pytest.raises(ValueError):
        RiskWeights.model_validate({"severity": zero})
    RiskWeights.model_validate({"severity": {k: 20 for k in zero}})   # 20 + live 5 = 25: still allowed


# ---- first seen past a failed stage --------------------------------------------------------------------------------

@pytest.fixture
def db(tmp_path):
    p = tmp_path / "asm.db"
    migrate(p)
    d = DB(p)
    yield d
    d.close()


def _scan(db, sid, day, status):
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', ?, ?, ?, '/tmp')",
           sid, status, f"2026-{day}T00:00:00+00:00", f"2026-{day}T01:00:00+00:00")
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)


def test_failed_stage_does_not_reset_first_seen_or_verdict(db):
    from asm.scan_view import stamp_first_seen
    title = "Known-exploited vulnerability reported: CVE-2024-3400"
    _scan(db, "a", "01-01", "completed")
    fid = fmod.record(db, "a", "vulns", "high", title, "vpn.acme.com", "intel-cve", kev=True, cves=["CVE-2024-3400"])
    stamp_first_seen(db, "a")
    db.run("UPDATE findings SET status = 'false_positive', note = 'patched, banner stale' WHERE id = ?", fid)
    _scan(db, "b", "02-01", "completed_with_errors")         # intel failed: the finding is absent
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES ('b', 'intel', 'failed')")
    stamp_first_seen(db, "b")
    _scan(db, "c", "03-01", "completed")
    fmod.record(db, "c", "vulns", "high", title, "vpn.acme.com", "intel-cve", kev=True, cves=["CVE-2024-3400"])
    stamp_first_seen(db, "c")
    row = db.one("SELECT first_seen, status FROM findings WHERE scan_id = 'c'")
    assert row["first_seen"].startswith("2026-01-01") and row["status"] == "false_positive"


def test_a_finding_gone_after_a_clean_scan_starts_over(db):
    """Only a failed stage looks back: a finding absent from a scan whose stage ran is new when it returns."""
    from asm.scan_view import stamp_first_seen
    title = "Known-exploited vulnerability reported: CVE-2024-3400"
    _scan(db, "a", "01-01", "completed")
    fmod.record(db, "a", "vulns", "high", title, "vpn.acme.com", "intel-cve", kev=True)
    stamp_first_seen(db, "a")
    _scan(db, "b", "02-01", "completed")
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES ('b', 'intel', 'done')")
    stamp_first_seen(db, "b")
    _scan(db, "c", "03-01", "completed")
    fmod.record(db, "c", "vulns", "high", title, "vpn.acme.com", "intel-cve", kev=True)
    stamp_first_seen(db, "c")
    assert db.one("SELECT first_seen FROM findings WHERE scan_id = 'c'")["first_seen"].startswith("2026-03-01")


# ---- active traffic ------------------------------------------------------------------------------------------------

def test_start_needs_an_explicit_confirm_for_an_active_run(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    r = client.put(f"/api/scans/{sid}/options", json={"stages": ["bbot_light", "port_check"]}, headers=h)
    assert r.status_code == 200, r.text
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 428
    assert client.post(f"/api/scans/{sid}/start?confirm=active", headers=h).status_code == 202
    wait_done(client, sid)


def test_schedules_never_carry_active_work():
    from asm.scheduler import without_active
    opts = {"zap_active": True, "stages": ["bbot_light", "zap", "port_check", "agent_probe"],
            "run": {"bbot_active": True, "dns_bruteforce": True, "lookalike_probe": True, "opensquat_portcheck": True,
                    "zap_active": True, "stages": ["zap", "port_check"]}}
    out = without_active(opts)
    assert out["stages"] == ["bbot_light", "zap"] and out["run"]["stages"] == ["zap"]
    assert not any(out["run"][k] for k in ("bbot_active", "dns_bruteforce", "lookalike_probe", "opensquat_portcheck", "zap_active"))
    assert out["zap_active"] is False and opts["zap_active"] is True        # the template's options are not changed
    assert json.loads(json.dumps(out))                                     # still plain JSON
