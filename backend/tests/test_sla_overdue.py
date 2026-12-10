"""Issue #28: per-severity remediation SLA in Settings, and a derived overdue flag on findings (no stored state)."""
from datetime import datetime, timedelta, timezone

import pytest

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from asm import findings

SLA = {"critical": 7, "high": 30, "medium": 90, "low": 180}


def ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=1)).isoformat()


# ---- the derivation --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("sev,age,status,overdue", [
    ("critical", 7, "observation", False),    # the target day itself is still within SLA
    ("critical", 8, "observation", True),
    ("high", 31, "verified", True),
    ("high", 30, "observation", False),
    ("low", 181, "observation", True),
    ("info", 999, "observation", False),      # info has no target
    ("critical", 50, "false_positive", False),
])
def test_sla_status(sev, age, status, overdue):
    from asm.api_results import sla_status
    out = sla_status(sev, ago(age), status, SLA)
    assert out == {"age_days": age, "sla_days": SLA.get(sev), "overdue": overdue}


def test_sla_status_without_first_seen():
    from asm.api_results import sla_status
    assert sla_status("critical", None, "observation", SLA) == {"age_days": None, "sla_days": 7, "overdue": False}


# ---- settings --------------------------------------------------------------------------------------------------------

def test_default_sla_in_settings(authed):
    client, h, _ = authed
    assert client.get("/api/settings", headers=h).json()["sla_days"] == SLA


@pytest.mark.parametrize("bad", [{"critical": 0}, {"high": 4000}, {"urgent": 5}, {"info": 30}])
def test_sla_validation(authed, bad):
    client, h, _ = authed
    r = client.put("/api/settings", json={"sla_days": bad}, headers=h)
    assert r.status_code == 422, r.text


def test_partial_sla_keeps_defaults(authed):
    client, h, _ = authed
    r = client.put("/api/settings", json={"sla_days": {"critical": 3}}, headers=h)
    assert r.status_code == 200 and r.json()["sla_days"] == {**SLA, "critical": 3}


# ---- the endpoints ---------------------------------------------------------------------------------------------------

def _seed(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    db = state.db()
    try:
        old = findings.record(db, sid, "vulns", "critical", "Old critical", "www.acme.com", "test-tool")
        new = findings.record(db, sid, "vulns", "critical", "New critical", "api.acme.com", "test-tool")
        db.run("UPDATE findings SET first_seen = ? WHERE id = ?", ago(10), old)
        db.run("UPDATE findings SET first_seen = ? WHERE id = ?", ago(2), new)
    finally:
        db.close()
    return client, h, sid, old, new


def _by_id(client, h, sid):
    return {f["id"]: f for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]}


def test_findings_list_and_detail_carry_overdue(authed, tools):  # noqa: F811
    client, h, sid, old, new = _seed(authed, tools)
    rows = _by_id(client, h, sid)
    assert (rows[old]["overdue"], rows[old]["age_days"], rows[old]["sla_days"]) == (True, 10, 7)
    assert rows[new]["overdue"] is False and rows[new]["age_days"] == 2
    d = client.get(f"/api/scans/{sid}/findings/{old}", headers=h).json()
    assert d["overdue"] is True and d["sla_days"] == 7
    exp = {f["id"]: f for f in client.get(f"/api/scans/{sid}/export.json", headers=h).json()["findings"]}
    assert exp[old]["overdue"] is True and exp[new]["overdue"] is False


def test_custom_sla_changes_the_result(authed, tools):  # noqa: F811
    client, h, sid, old, new = _seed(authed, tools)
    assert client.put("/api/settings", json={"sla_days": {"critical": 30}}, headers=h).status_code == 200
    assert _by_id(client, h, sid)[old]["overdue"] is False
    assert client.put("/api/settings", json={"sla_days": {"critical": 1}}, headers=h).status_code == 200
    rows = _by_id(client, h, sid)
    assert rows[old]["overdue"] is True and rows[new]["overdue"] is True
