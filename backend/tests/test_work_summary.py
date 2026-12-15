"""The work summary on each issue and finding (#214): where its hosts are in the pipeline, who owns them, which tickets exist."""
from asm.scan_view import work as wk
from test_pipeline import ready_scan, tools  # noqa: F401


def _row(host, stage, priority="P3", owner=None, team=None, ticket=None, state=None, outcome=None):
    return {"host": host, "stage": stage, "priority": priority, "owner": owner, "team": team, "ticket": ticket, "ticket_state": state, "sla": None,
            "outcome": outcome}


def test_summary_counts_stages_owners_tickets_and_worst_priority():
    rows = [_row("a", "escalate", "P2", owner="ann@x"), _row("b", "waiting", "P1", team="Platform", ticket="OPS-1", state="open"),
            _row("c", "identify", "P3"), _row("d", "waiting", None, owner="ann@x", ticket="OPS-1", state="open")]
    s = wk.work_summary(rows)
    assert s == {"hosts": 4, "stages": {"escalate": 1, "waiting": 2, "identify": 1}, "owners": ["Platform", "ann@x"],
                 "tickets": [{"ticket": "OPS-1", "state": "open"}], "priority": "P1"}


def test_summary_of_nothing_and_of_unprioritised_hosts():
    assert wk.work_summary([]) == {"hosts": 0, "stages": {}, "owners": [], "tickets": [], "priority": None}
    assert wk.work_summary([_row("a", "closed", None)])["priority"] is None


def test_host_row_reads_the_triage_row_or_none():
    hw = {"stage": "owner", "priority": "P2", "sla": None}
    assert wk.host_row("h", hw, None) == _row("h", "owner", "P2")
    tri = {"owner": "a@x", "team": None, "ticket": "T-1", "ticket_state": "closed"}
    assert wk.host_row("h", hw, tri)["ticket_state"] == "closed"
    # the outcome (#212) rides along, so the finding drawer's rail can show Verified or Reopened (#231)
    assert wk.host_row("h", {**hw, "outcome": "reopened"}, tri)["outcome"] == "reopened"


def test_findings_and_finding_detail_carry_the_summary(authed, tools):
    from asm import findings
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    db = state.db()
    try:
        for host in ("a.acme.com", "b.acme.com"):
            fid = findings.record(db, sid, "web", "high", "Redis exposed on port 6379", host, "intel-cve", "6379/tcp open")
        db.run("INSERT INTO triage (scan_id, host, decision, owner, ticket, ticket_state) VALUES (?, 'a.acme.com', 'ours_unrecorded', 'ann@x', 'OPS-1', 'open')", sid)
    finally:
        db.close()
    issues = client.get(f"/api/scans/{sid}/findings", headers=h).json()["issues"]
    w = next(i for i in issues if i["title"] == "Redis exposed on port 6379")["work"]
    assert w["hosts"] == 2 and w["stages"] == {"waiting": 1, "identify": 1}
    assert w["owners"] == ["ann@x"] and w["tickets"] == [{"ticket": "OPS-1", "state": "open"}] and w["priority"] in ("P1", "P2", "P3", "P4")
    d = client.get(f"/api/scans/{sid}/findings/{fid}", headers=h).json()["work"]
    assert [r["host"] for r in d["rows"]] == d_hosts(client, h, sid, fid)
    assert {r["host"]: r["stage"] for r in d["rows"]} == {"a.acme.com": "waiting", "b.acme.com": "identify"}
    assert d["stages"] == w["stages"]


def d_hosts(client, h, sid, fid):
    return client.get(f"/api/scans/{sid}/findings/{fid}", headers=h).json()["hosts"]
