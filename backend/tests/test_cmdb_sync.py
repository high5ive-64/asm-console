"""#36: CMDB sync from ServiceNow (read-only), against the local fake Table API. Never a real instance."""
from urllib.parse import parse_qs, urlsplit

import pytest

from fake_servicenow import PASSWORD, USER, FakeServiceNow
from test_pipeline import tools  # noqa: F401  (fixture)
from test_results import finished_scan
from test_tickets import _set
from asm import cmdb
from asm.tickets import ConnectorError, servicenow

SN = lambda fake: {"servicenow_instance": fake.url, "servicenow_user": USER, "servicenow_password": PASSWORD}  # noqa: E731


@pytest.fixture
def sn():
    fake = FakeServiceNow().start()
    yield fake
    fake.stop()


@pytest.mark.parametrize("raw, level", [("1 - most critical", "crown_jewel"), ("2 - somewhat critical", "standard"),
                                        ("3 - less critical", "standard"), ("4 - not critical", "low"),
                                        ("", None), (None, None), ("high", None), ("5", None)])
def test_servicenow_criticality_maps_onto_three_levels(raw, level):
    assert cmdb.criticality_from(raw) == level


def test_a_name_match_beats_an_ip_match_and_an_empty_ci_matches_nothing():
    hosts, by_ip = ["www.acme.com", "api.acme.com"], {"203.0.113.10": {"www.acme.com", "api.acme.com"}}
    records = [
        {"ip": "203.0.113.10", "owner": "Shared LB team"},                     # both hosts by IP
        {"fqdn": "WWW.acme.com", "owner": "Web team", "criticality": "1 - most critical"},
        {"name": "api.acme.com"},                                              # says nothing: ignored
    ]
    out = cmdb.match(records, hosts, by_ip)
    assert out["www.acme.com"] == {"owner": "Web team", "team": None, "criticality": "crown_jewel"}
    assert out["api.acme.com"]["owner"] == "Shared LB team"


def test_the_lookup_is_read_only_batched_and_asks_for_display_values(sn, monkeypatch):
    monkeypatch.setattr(servicenow, "CMDB_BATCH", 2)
    sn.cmdb = [{"name": "a.acme.com", "owned_by": "Ana", "support_group": "Web", "busines_criticality": "2 - somewhat critical"}]
    out = servicenow.cmdb_records(SN(sn), ["a.acme.com", "b.acme.com", "c.acme.com"], ["203.0.113.10"])
    assert out == [{"name": "a.acme.com", "fqdn": None, "ip": None, "owner": "Ana", "team": "Web", "criticality": "2 - somewhat critical"}]
    assert {r["method"] for r in sn.requests} == {"GET"} and len(sn.requests) == 3     # 2 name batches + 1 IP batch
    q = parse_qs(urlsplit(sn.requests[0]["path"]).query)
    assert urlsplit(sn.requests[0]["path"]).path == "/api/now/table/cmdb_ci"
    assert q["sysparm_display_value"] == ["true"] and q["sysparm_exclude_reference_link"] == ["true"]
    assert q["sysparm_query"] == ["fqdnINa.acme.com,b.acme.com^ORnameINa.acme.com,b.acme.com"]


def test_a_rejected_account_gets_a_readable_reason(sn):
    with pytest.raises(ConnectorError, match="read access to cmdb_ci"):
        servicenow.cmdb_records({**SN(sn), "servicenow_password": "wrong"}, ["a.acme.com"], [])


def _triage(client, h, sid) -> dict:
    return {r["host"]: r for r in client.get(f"/api/scans/{sid}/triage", headers=h).json()["hosts"]}


def test_sync_fills_empty_triage_fields_and_never_overwrites_an_analysts(authed, tools, sn):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    assert client.post("/api/cmdb/sync", headers=h).status_code == 409            # no ServiceNow connection yet
    _set(client, h, SN(sn))
    assets = {a["host"]: a for a in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"]}
    mine, theirs = sorted(assets)[:2]
    risk_before = assets[theirs]["risk"]
    client.put(f"/api/scans/{sid}/triage", json={"hosts": [mine], "owner": "Analyst pick"}, headers=h)
    sn.cmdb = [{"fqdn": mine, "owned_by": "CMDB owner", "support_group": "Ops", "busines_criticality": "4 - not critical"},
               {"fqdn": theirs, "owned_by": "Dana Lee", "support_group": "Web Platform", "busines_criticality": "1 - most critical"}]

    r = client.post("/api/cmdb/sync", headers=h)
    assert r.status_code == 200, r.text
    assert r.json() == {"records": 2, "matched": 2, "triage_updated": 2}
    t = _triage(client, h, sid)
    assert (t[mine]["owner"], t[mine]["team"], t[mine]["criticality"]) == ("Analyst pick", "Ops", "low")   # only the blanks
    assert (t[theirs]["owner"], t[theirs]["team"], t[theirs]["criticality"]) == ("Dana Lee", "Web Platform", "crown_jewel")
    assert t[theirs]["in_cmdb"]
    after = {a["host"]: a for a in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"]}
    assert after[theirs]["risk"] > risk_before                                      # criticality feeds the score
    assert {q["method"] for q in sn.requests} == {"GET"}                            # read-only towards ServiceNow
    entries = {e["value"]: e for e in client.get("/api/cmdb", headers=h).json()["entries"]}
    assert entries[theirs]["source"] == "servicenow" and entries[theirs]["owner"] == "Dana Lee"

    assert client.post("/api/cmdb/sync", headers=h).json()["triage_updated"] == 0  # nothing left to fill


def test_a_completed_scan_takes_the_stored_cmdb_details(authed, tools):  # noqa: F811
    from asm.app import state
    db = state.db()
    try:
        cmdb.store(db, {"www.acme.com": {"owner": "Dana Lee", "team": "Web Platform", "criticality": "crown_jewel"}})
    finally:
        db.close()
    client, h, sid = finished_scan(authed, tools)
    t = _triage(client, h, sid)["www.acme.com"]
    assert (t["owner"], t["team"], t["criticality"]) == ("Dana Lee", "Web Platform", "crown_jewel")
