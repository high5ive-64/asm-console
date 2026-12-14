"""The Work tab's logic (#205): stage, priority, SLA clock, crown-jewel links, owner suggestions and owner actions."""
from datetime import UTC, datetime, timedelta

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
