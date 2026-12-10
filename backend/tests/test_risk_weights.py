"""Issue #30: every risk-score table value is tunable in Settings, validated (range and documented order), and
applied when results are read: findings list, finding detail and assets. The pure scoring is in test_risk.py."""
import copy
import json
import re
from pathlib import Path

import pytest

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from asm import findings
from asm.risk import DEFAULT_WEIGHTS


# ---- settings ----------------------------------------------------------------------------------------------------

def test_default_weights_in_settings(authed):
    client, h, _ = authed
    assert client.get("/api/settings", headers=h).json()["risk_weights"] == DEFAULT_WEIGHTS


def test_partial_update_keeps_the_other_values(authed):
    client, h, _ = authed
    r = client.put("/api/settings", json={"risk_weights": {"criticality": {"crown_jewel": 1.5}}}, headers=h)
    assert r.status_code == 200, r.text
    expected = copy.deepcopy(DEFAULT_WEIGHTS)
    expected["criticality"]["crown_jewel"] = 1.5
    assert r.json()["risk_weights"] == expected


@pytest.mark.parametrize("bad,field", [
    ({"severity": {"critical": 101}}, "risk_weights.severity.critical"),
    ({"exposure": {"cap": -1}}, "risk_weights.exposure.cap"),
    ({"criticality": {"crown_jewel": 2.5}}, "risk_weights.criticality.crown_jewel"),
    ({"age": {"days": 0}}, "risk_weights.age.days"),
    ({"severity": {"urgent": 5}}, "risk_weights.severity.urgent"),
    ({"bonus": {}}, "risk_weights.bonus"),
    # the documented order
    ({"severity": {"high": 41}}, "risk_weights"),
    ({"severity": {"info": 9}}, "risk_weights"),
    ({"exploit": {"verify": 31}}, "risk_weights"),
    ({"criticality": {"crown_jewel": 0.9}}, "risk_weights"),
    ({"criticality": {"low": 1.1}}, "risk_weights"),
])
def test_weights_validated(authed, bad, field):
    client, h, _ = authed
    r = client.put("/api/settings", json={"risk_weights": bad}, headers=h)
    assert r.status_code == 422, r.text
    assert field in [i["field"] for i in r.json()["issues"]], r.text


def test_equal_values_allowed(authed):
    client, h, _ = authed
    flat = {"severity": {k: 20 for k in DEFAULT_WEIGHTS["severity"]}, "criticality": {"crown_jewel": 1.0, "low": 1.0}}
    assert client.put("/api/settings", json={"risk_weights": flat}, headers=h).status_code == 200


# ---- applied at read time -----------------------------------------------------------------------------------------

def _seed(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    host = "panel.acme.com"
    db = state.db()
    try:
        db.run("INSERT INTO assets (scan_id,host,ips,in_cmdb,is_live,web_url,tech,tls,ports,cdn,third_party,http_status,edge,found_by,ports_confirmed) "
               "VALUES (?,?,?,0,1,?, '[]','{}','[80]',0,0,200,'{}','[]',NULL)",
               sid, host, json.dumps(["192.0.2.10"]), f"http://{host}")
        fid = findings.record(db, sid, "web", "critical", "Exposed admin panel", host, "test-tool")
    finally:
        db.close()
    return client, h, sid, host, fid


def _scores(client, h, sid, host, fid):
    listed = next(f for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"] if f["id"] == fid)
    detail = client.get(f"/api/scans/{sid}/findings/{fid}", headers=h).json()
    asset = next(a for a in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"] if a["host"] == host)
    return listed, detail, asset


def test_weights_apply_to_list_detail_and_assets_and_reset_restores(authed, tools):  # noqa: F811
    client, h, sid, host, fid = _seed(authed, tools)
    listed, detail, asset = _scores(client, h, sid, host, fid)
    # defaults: critical 40 + internet-facing 5 + no TLS 4
    assert listed["risk"] == detail["risk"] == asset["risk"] == 49
    assert "custom weights" not in listed["risk_reasons"] + detail["risk_reasons"] + asset["risk_reasons"]

    tuned = {"severity": {"critical": 60}, "exposure": {"no_tls": 0}}
    assert client.put("/api/settings", json={"risk_weights": tuned}, headers=h).status_code == 200
    listed, detail, asset = _scores(client, h, sid, host, fid)
    assert listed["risk"] == detail["risk"] == asset["risk"] == 65     # 60 + 5, no-TLS weighted out
    for reasons in (listed["risk_reasons"], detail["risk_reasons"], asset["risk_reasons"]):
        assert "custom weights" in reasons and "no TLS" not in reasons
    assert listed["risk_band"] == "high"

    assert client.put("/api/settings", json={"risk_weights": DEFAULT_WEIGHTS}, headers=h).status_code == 200
    listed, detail, asset = _scores(client, h, sid, host, fid)
    assert listed["risk"] == detail["risk"] == asset["risk"] == 49 and "custom weights" not in listed["risk_reasons"]


# ---- the UI's reset values match the backend defaults --------------------------------------------------------------

def test_frontend_defaults_match_backend():
    ts = (Path(__file__).parents[2] / "frontend" / "src" / "riskWeights.ts").read_text()
    block = re.search(r"DEFAULT_RISK_WEIGHTS: RiskWeights = (\{.*?\n\});", ts, re.S).group(1)
    as_json = re.sub(r",(\s*[}\]])", r"\1", re.sub(r"(\w+):", r'"\1":', block))
    assert json.loads(as_json) == DEFAULT_WEIGHTS
