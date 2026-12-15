"""The By fix lens (#212): the Work queue grouped by the one change that closes its findings."""
from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from test_tickets import _finding
from asm.scan_view import work as wk


def _meta(priority, owner=None, team=None, left=None, stage="escalate", ticket=None, state=None):
    sla = None if left is None else {"left_days": left, "overdue": left < 0, "target_days": 14, "age_days": 14 - left, "due": "2030-01-01"}
    return {"stage": stage, "priority": priority, "owner": owner, "team": team, "ticket": ticket, "ticket_state": state, "sla": sla}


def test_fix_groups_merge_hosts_that_share_a_fix_and_order_by_urgency():
    redis = {"text": "Close Redis 6379 to the internet", "closes": ["Redis open"]}
    spring = {"text": "Patch Spring", "closes": ["Spring RCE", "Spring leak"]}
    acts = {"a.x": [redis, spring], "b.x": [redis], "c.x": [redis], "gone.x": [redis]}
    hosts = {"a.x": _meta("P2", "ann@x", left=3), "b.x": _meta("P1", team="Platform", left=-2), "c.x": _meta("P3"), "gone.x": _meta(None, stage="closed")}
    fixes = wk.fix_groups(acts, hosts)
    assert [f["fix"] for f in fixes] == ["Close Redis 6379 to the internet", "Patch Spring"]      # P1 host first
    r = fixes[0]
    assert r["priority"] == "P1" and r["counts"] == {"findings": 3, "hosts": 3, "owners": 2}       # closed host left out, no owner not counted
    assert [h["host"] for h in r["hosts"]] == ["b.x", "a.x", "c.x"] and r["hosts"][0]["findings"] == 1
    assert r["key"].startswith("fix-") and r["key"] == wk.fix_groups(acts, hosts)[0]["key"] != fixes[1]["key"]
    assert fixes[1]["counts"] == {"findings": 2, "hosts": 1, "owners": 1} and fixes[1]["titles"] == ["Spring RCE", "Spring leak"]


def test_fix_groups_tie_break_by_sla_then_findings():
    one = {"text": "A", "closes": ["t"]}
    two = {"text": "B", "closes": ["t", "u"]}
    fixes = wk.fix_groups({"a": [one], "b": [two], "c": [{"text": "C", "closes": ["t"]}]},
                          {"a": _meta("P2", left=9), "b": _meta("P2", left=9), "c": _meta("P2", left=1)})
    assert [f["fix"] for f in fixes] == ["C", "B", "A"]


def test_fix_text_falls_back_to_a_generic_step():
    assert wk.fix_text({"title": "T", "guidance": {"fix": "Do it"}}) == "Do it"
    assert wk.fix_text({"title": "T", "guidance": {"fix": ""}}) == "Review and fix: T"


def test_triage_payload_carries_the_fixes_and_drops_hosts_that_are_not_ours(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    _finding(sid, "Open admin panel", severity="critical")
    base = f"/api/scans/{sid}/triage"
    body = client.get(base, headers=h).json()
    assert len(body["fixes"]) == 1
    f = body["fixes"][0]
    assert f["counts"] == {"findings": 1, "hosts": 1, "owners": 0} and f["hosts"][0]["host"] == "acme.com" and f["hosts"][0]["stage"] == "identify"
    assert client.put(base, json={"hosts": ["acme.com"], "decision": "ours_unrecorded", "owner": "a@example.com", "ticket": "OPS-1"}, headers=h).status_code == 200
    f = client.get(base, headers=h).json()["fixes"][0]
    assert f["counts"]["owners"] == 1 and f["hosts"][0]["stage"] == "waiting" and f["hosts"][0]["ticket"] == "OPS-1"
    assert f["fix"] == client.get(f"{base}/brief?host=acme.com", headers=h).json()["work"]["actions"][0]["text"]   # same grouping as the brief
    assert client.put(base, json={"hosts": ["acme.com"], "decision": "not_ours"}, headers=h).status_code == 200
    assert client.get(base, headers=h).json()["fixes"] == []
