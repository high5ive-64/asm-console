"""The Work tab's logic (#205): stage, priority, SLA clock, crown-jewel links, owner suggestions and owner actions."""
from datetime import UTC, datetime, timedelta

import pytest

from asm.scan_view import work as wk


def _iso(days_ago: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_stage_follows_identify_owner_escalate_wait():
    assert wk.stage_of(None, None, None, None) == "identify"
    assert wk.stage_of("investigating", "a@x", None, None) == "identify"        # still unidentified, owner or not
    assert wk.stage_of("ours_unrecorded", None, None, None) == "owner"
    assert wk.stage_of("ours_unrecorded", None, "Platform", None) == "escalate"  # a team is an owner
    assert wk.stage_of("third_party_ours", "a@x", None, None) == "escalate"
    assert wk.stage_of("ours_unrecorded", "a@x", None, "OPS-1") == "waiting"
    assert wk.stage_of("not_ours", "a@x", None, "OPS-1") == "closed"
    assert wk.stage_of(None, None, None, None, in_cmdb=True) == "owner"          # a CMDB host is already known
    assert wk.stage_of("investigating", None, None, None, in_cmdb=True) == "identify"   # but Investigating still means unsure


def test_priority_is_the_band_moved_by_status_and_crown_jewel_links():
    p = lambda **k: wk.priority_of(**{"band": "medium", "decision": "ours_unrecorded", "open_issues": 3, "crown_linked": False, "is_crown": False, **k})[0]  # noqa: E731
    assert p(band="critical") == "P1" and p(band="high") == "P2" and p(band="medium") == "P3" and p(band="low") == "P4"
    assert p(band="high", crown_linked=True) == "P1"                  # one band up
    assert p(band="critical", crown_linked=True) == "P1"              # and no further
    assert p(band="low", decision=None) == "P3"                       # an unidentified host is not buried
    assert p(band="low", decision="investigating") == "P3"
    assert p(band="low", decision="ours_unrecorded") == "P4"
    assert p(band="low", decision=None, in_cmdb=True) == "P4"          # known through the CMDB, so not floored
    assert p(band="critical", decision="not_ours") is None
    assert p(open_issues=0, band="critical", decision="ours_unrecorded") == "P4"
    assert p(band="high", is_crown=True, crown_linked=True) == "P2"   # a crown jewel is not bumped for being near itself
    pri, why = wk.priority_of(band="high", decision="should_not_exist", open_issues=1, crown_linked=False, is_crown=False)
    assert pri == "P2" and any("decommission" in w for w in why)


def test_an_unowned_peripheral_host_moves_up_one_band_only_when_its_issues_matter():      # #383
    p = lambda **k: wk.priority_of(**{"band": "medium", "decision": None, "open_issues": 3, "crown_linked": False, "is_crown": False, "unowned_role": "partner", **k})[0]  # noqa: E731
    assert p() == "P2" and p(band="high") == "P1" and p(band="critical") == "P1"
    assert p(band="low") == "P3" and p(band="low", decision="ours_unrecorded") == "P4"      # an info finding or nothing much: as before
    assert p(open_issues=0, band="high", decision="ours_unrecorded") == "P4"
    assert p(crown_linked=True) == "P2"                               # one band up in all, not one for each reason
    assert p(is_crown=True) == "P3" and p(decision="not_ours") is None
    assert "nobody owns it" in " ".join(wk.priority_of(band="medium", decision=None, open_issues=1, crown_linked=False, is_crown=False, unowned_role="legacy")[1])


def test_sla_counts_from_first_seen_and_goes_negative_once_overdue():
    sla = {"P1": 7, "P2": 14}
    s = wk.sla_of("P1", _iso(4), sla)
    assert s and s["target_days"] == 7 and s["age_days"] == 4 and s["left_days"] == 3 and not s["overdue"]
    assert s["due"] == (datetime.now(UTC) + timedelta(days=3)).date().isoformat()
    o = wk.sla_of("P1", _iso(10), sla)
    assert o and o["overdue"] and o["left_days"] == -3
    assert wk.sla_of(None, _iso(4), sla) is None and wk.sla_of("P1", None, sla) is None and wk.sla_of("P3", _iso(4), sla) is None


def test_crown_links_come_from_a_shared_server_or_a_shared_path():
    links = wk.crown_links({"sso.x"}, [["a.x", "sso.x", "b.x"], ["c.x", "d.x"]], {"sso.x": ["shared.x"]})
    assert links == {"shared.x": ["sso.x"], "a.x": ["sso.x"], "b.x": ["sso.x"]}
    assert wk.crown_links(set(), [["a", "b"]], {}) == {}


def test_owner_suggestions_use_shared_servers_and_domains_and_never_the_host_itself():
    owners = {"app.x.com": {"owner": "a@x", "team": None}, "api.x.com": {"owner": None, "team": "Platform"},
              "other.org": {"owner": "z@z", "team": None}, "me.x.com": {"owner": "me@x", "team": None}, "bare.x.com": {"owner": None, "team": None}}
    got = wk.owner_suggestions("me.x.com", owners, ["other.org"])
    assert {g["owner"] or g["team"] for g in got} == {"a@x", "Platform", "z@z"}
    assert all("me@x" != g["owner"] for g in got)
    assert wk.owner_suggestions("lone.y.net", owners, []) == []


def test_owner_actions_group_issues_that_share_a_fix_and_end_with_a_reply_by_line():
    issues = [{"title": "A", "guidance": {"fix": "Patch it"}}, {"title": "B", "guidance": {"fix": "Patch it"}},
              {"title": "C", "guidance": {"fix": ""}}]
    a = wk.owner_actions(issues, decision="ours_unrecorded", due="2026-12-17")
    assert [x["text"] for x in a] == ["Patch it", "Review and fix: C", "Reply by 2026-12-17 to confirm it is done or give a date"]
    assert a[0]["closes"] == ["A", "B"]
    d = wk.owner_actions(issues, decision="should_not_exist", due=None)
    assert d[0]["text"].startswith("Decommission") and d[-1]["text"].startswith("Reply to confirm")


# ---- outcome and history (#212) ----------------------------------------------------------------------------------

K1, K2 = ("web", "a", "h"), ("web", "b", "h")


def test_outcome_needs_a_closed_ticket_and_something_to_confirm():
    assert wk.outcome_of("closed", {K1}, set()) == "verified"
    assert wk.outcome_of("closed", {K1, K2}, {K2}) == "reopened"
    assert wk.outcome_of("closed", {K1}, {K1, ("web", "new", "h")}) == "reopened"
    assert wk.outcome_of("closed", set(), {K1}) is None          # no previous scan or nothing covered: nothing to confirm
    assert wk.outcome_of("open", {K1}, set()) is None
    assert wk.outcome_of(None, {K1}, set()) is None


def test_history_is_new_and_fixed_against_the_scan_before_keeping_the_last_four():
    scans = [("s0", "d0", {K1}, [], 0), ("s1", "d1", {K1, K2}, [], 2), ("s2", "d2", {K2}, ["ticket"], 1), ("s3", "d3", set(), ["none"], 0), ("s4", "d4", {K1}, [], 0)]
    none = {"ticket": 0, "hand": 0, "none": 0}
    assert wk.history_of(scans) == [
        {"scan_id": "s1", "date": "d1", "new": 1, "fixed": 0, "fixed_by": none, "open": 2, "on_ticket": 2},
        {"scan_id": "s2", "date": "d2", "new": 0, "fixed": 1, "fixed_by": none | {"ticket": 1}, "open": 1, "on_ticket": 1},
        {"scan_id": "s3", "date": "d3", "new": 0, "fixed": 1, "fixed_by": none | {"none": 1}, "open": 0, "on_ticket": 0},
        {"scan_id": "s4", "date": "d4", "new": 1, "fixed": 0, "fixed_by": none, "open": 1, "on_ticket": 0}]
    assert [(r["scan_id"], r["new"]) for r in wk.history_of(scans[:1])] == [("s0", 1)]


def _scan(db, sid, n, finds, ticket_state="closed", resolved_by_ticket=()):
    """One scan of acme.com with findings on host h.acme.com (title -> status) and a triage row for it."""
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?,?,?,?,?,?)",
           sid, "acme.com", "completed", f"2026-01-0{n}T00:00:00Z", f"2026-01-0{n}T01:00:00Z", sid)
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    db.run("INSERT INTO assets (scan_id,host,ips,in_cmdb,is_live,web_url,tech,tls,ports,cdn,third_party,http_status,edge,found_by) "
           "VALUES (?,?,'[]',0,1,NULL,'[]','{}','[]',0,0,200,'{}','[]')", sid, "h.acme.com")
    for title, status in finds.items():
        db.run("INSERT INTO findings (scan_id,area,severity,title,host,source_tool,status,resolved_by) VALUES (?,?,?,?,?,?,?,?)",
               sid, "web", "high", title, "h.acme.com", "t", status, "ticket" if title in resolved_by_ticket else None)
    if ticket_state is not None:
        db.run("INSERT INTO triage (scan_id, host, decision, owner, ticket, ticket_state) VALUES (?,?,?,?,?,?)",
               sid, "h.acme.com", "ours_unrecorded", "o", "https://t/1", ticket_state)


def _outcome(authed, prev, cur, **kw):
    from asm.app import state
    from asm.scan_view import ScanView
    from asm.scan_view.serialise import host_work
    db = state.db()
    try:
        _scan(db, "p", 1, prev, ticket_state="closed", resolved_by_ticket=tuple(prev))
        if cur is not None:
            _scan(db, "c", 2, cur, **kw)
        sid = "c" if cur is not None else "p"
        return host_work(db, sid, ScanView.load(db, sid), ["h.acme.com"])["h.acme.com"]["outcome"]
    finally:
        db.close()


def test_outcome_verified_when_the_findings_the_ticket_closed_are_gone(authed):
    assert _outcome(authed, {"a": "resolved", "b": "resolved"}, {"c": "observation"}) == "verified"


def test_outcome_reopened_when_one_it_covered_is_still_open(authed):
    assert _outcome(authed, {"a": "resolved", "b": "resolved"}, {"a": "observation"}) == "reopened"


@pytest.mark.parametrize("cur,kw", [({"a": "observation"}, {"ticket_state": "open"}), ({"a": "observation"}, {"ticket_state": None}),
                                    (None, {})])   # the last: the first scan has no one before it
def test_outcome_none_without_a_closed_ticket_a_ticket_or_a_previous_scan(authed, cur, kw):
    assert _outcome(authed, {"a": "resolved"}, cur, **kw) is None


def test_scan_history_counts_new_and_fixed_for_the_last_four_scans(authed):
    from asm.app import state
    from asm.scan_view import scan_history, scan_row
    db = state.db()
    try:
        _scan(db, "p", 1, {"a": "observation"}, None)
        _scan(db, "c", 2, {"b": "observation", "z": "false_positive"}, None)
        out = scan_history(db, dict(scan_row(db, "c")))
    finally:
        db.close()
    assert [(r["scan_id"], r["new"], r["fixed"], r["open"]) for r in out] == [("p", 1, 0, 1), ("c", 1, 1, 1)]
    assert out[1]["date"] == "2026-01-02T01:00:00Z"


def test_an_owner_a_team_or_a_cmdb_record_ends_the_lift(authed):      # #383
    from asm.app import state
    from asm.scan_view.serialise import host_work
    from asm.scan_view.model import ScanView
    client, h = authed[0], authed[1]
    sid = client.post("/api/scans", json={"root_domain": "acme.com"}, headers=h).json()["id"]
    db = state.db()
    try:
        names = ["partners.acme.com", "legacy.acme.com", "hr.acme.com", "supplier.acme.com", "shop.acme.com"]
        for n in names:
            db.run("INSERT INTO assets (scan_id, host, is_live, in_cmdb) VALUES (?, ?, 1, ?)", sid, n, int(n.startswith("supplier")))
            db.run("INSERT INTO findings (scan_id, area, severity, title, host, source_tool, first_seen) VALUES (?, 'web', 'high', 'x', ?, 'zap', ?)", sid, n, _iso(1))
            db.run("INSERT INTO triage (scan_id, host, decision, owner, team) VALUES (?, ?, 'ours_unrecorded', ?, ?)", sid, n,
                   "a@x" if n.startswith("legacy") else None, "People" if n.startswith("hr") else None)
        got = host_work(db, sid, ScanView.load(db, sid), names)
        assert {n: got[n]["priority"] for n in names} == {"partners.acme.com": "P2", "legacy.acme.com": "P3", "hr.acme.com": "P3", "supplier.acme.com": "P3", "shop.acme.com": "P3"}
        db.run("UPDATE triage SET owner = 'b@x' WHERE scan_id = ? AND host = 'partners.acme.com'", sid)
        assert host_work(db, sid, ScanView.load(db, sid), names)["partners.acme.com"]["priority"] == "P3"
    finally:
        db.close()
