"""#423, #428: a finding already resolved on a host is no longer that host's work, while it stays open on its other hosts."""
from pathlib import Path

import pytest

from asm import ai, reports
from asm import findings as fmod
from asm.attackpaths import simulate
from asm.db import MIGRATIONS_DIR, _split_sql
from asm.graph import build_graph
from asm.redaction import for_scan
from asm.scan_run.stages import js_keys as jk
from asm.scan_view import ScanView, build_brief, build_findings_view, build_ticket_context, stamp_first_seen
from asm.scan_view.serialise import build_assets_view, build_finding_view, host_work, overview_summary
from test_how_fixed import HOST, OTHER, by_hand, db, scan, ticket  # noqa: F401 (db is a fixture)

ENV = "Exposed environment file (.env)"        # always scores at least 70
BOTH = (HOST, OTHER)


def seen(db, sid="a"):
    """{host: (open issues' worst score in Assets, the same in the brief, priority, clock running)}"""
    assets = {a["host"]: a["risk"] for a in build_assets_view(db, sid, lambda _scan: Path("/nonexistent"))["assets"]}
    work = host_work(db, sid, ScanView.load(db, sid), list(BOTH))
    return {h: (assets[h], build_brief(db, sid, h)["risk"]["score"], work[h]["priority"], work[h]["sla"] is not None) for h in BOTH}


@pytest.mark.parametrize("how", ["hand", "ticket"])
def test_a_host_it_is_resolved_on_loses_its_score_priority_and_clock(db, how):
    fid, = scan(db, "a", "01", [ENV], BOTH)
    for h in BOTH:                                                # one nobody has identified never drops below P3
        db.run("INSERT INTO triage (scan_id, host, decision) VALUES ('a', ?, 'ours_unrecorded')", h)
    before = seen(db)
    assert before[HOST] == before[OTHER] and before[HOST][0] == before[HOST][1] >= 70 and before[HOST][3]
    if how == "hand":
        fmod.set_host_resolved(db, "a", fid, HOST, True)
    else:
        ticket(db, "a", HOST, "open")
        ticket(db, "a", HOST, "closed")
    after = seen(db)
    assert after[OTHER] == before[OTHER]                          # still open there: nothing changes
    assert after[HOST][0] == after[HOST][1] < 45 and after[HOST][2] == "P4" and not after[HOST][3]
    fmod.set_host_resolved(db, "a", fid, HOST, False)             # reopened: all of it comes back
    assert seen(db)[HOST][:2] == before[HOST][:2] and seen(db)[HOST][3]


def test_another_finding_still_open_on_the_host_keeps_counting(db):
    a, _b = scan(db, "a", "01", [ENV, "Exposed Git repository"], BOTH)
    before = seen(db)
    fmod.set_host_resolved(db, "a", a, HOST, True)
    assert seen(db) == before


def test_a_takeover_or_risky_port_resolved_on_a_host_no_longer_adds_to_its_exposure(db):
    scan(db, "a", "01")
    take = fmod.record(db, "a", "exposure", "high", "Possible subdomain takeover", list(BOTH), "baddns-live", confidence="confirmed")
    port = fmod.record(db, "a", "exposure", "high", "Risky service exposed: Redis on port 6379", list(BOTH), "naabu", evidence="203.0.113.5:6379")
    v = ScanView.load(db, "a")
    assert v.hosts_tagged("takeover") == set(BOTH) and set(v.risky_ports_by_host()) == set(BOTH)
    for f in (take, port):
        fmod.set_host_resolved(db, "a", f, HOST, True)
    v = ScanView.load(db, "a")
    assert v.hosts_tagged("takeover") == {OTHER} and v.risky_ports_by_host() == {OTHER: {6379}}


def closed_on(db, first, last):
    """Scan a: a shared finding, resolved on HOST by `first` and then on OTHER by `last`. HOST's ticket is closed either way."""
    fid, = scan(db, "a", "01", ["A"], BOTH)
    for h, how in ((HOST, first), (OTHER, last)):
        if how == "ticket":
            ticket(db, "a", h, "open")
            ticket(db, "a", h, "closed")
        else:
            fmod.set_host_resolved(db, "a", fid, h, True)


def host_outcome(db, sid="b", host=HOST):
    return host_work(db, sid, ScanView.load(db, sid), [host])[host]["outcome"]


@pytest.mark.parametrize("found,want", [((), "verified"), (("A",), "reopened")])
def test_the_outcome_goes_by_who_resolved_this_host_not_the_last_one(db, found, want):
    closed_on(db, "ticket", "hand")
    scan(db, "b", "02", found, BOTH)
    assert host_outcome(db) == want


def test_a_ticket_gets_no_credit_for_a_host_resolved_by_hand(db):
    closed_on(db, "hand", "ticket")
    db.run("INSERT INTO triage (scan_id, host, ticket, ticket_state) VALUES ('a', ?, 'https://t/2', 'closed')", HOST)
    scan(db, "b", "02", (), BOTH)
    assert host_outcome(db) is None


@pytest.mark.parametrize("hosts", [(HOST,), BOTH])
def test_a_ticket_closed_after_the_scan_found_it_is_not_verified(db, hosts):
    """The latest scan still found it, and nothing has looked since the ticket closed."""
    scan(db, "a", "01", ["A"], hosts)
    ticket(db, "a", HOST, "open")
    scan(db, "b", "02", ["A"], hosts)
    ticket(db, "b", HOST, "closed")
    assert host_outcome(db) is None


@pytest.mark.parametrize("how", ["hand", "ticket"])
@pytest.mark.parametrize("hosts", [(HOST,), BOTH])
def test_the_upgrade_reopens_an_open_finding_that_was_marked_done_on_every_host(db, hosts, how):
    """A saved scan can hold one, reopened by way of false positive. It is open, so it is open on its hosts."""
    fid, = scan(db, "a", "01", [ENV], hosts)
    part, gone, wrong = (fmod.record(db, "a", "exposure", "high", t, list(BOTH), "webfiles") for t in ("Partly", "Resolved", "Not real"))
    before = seen(db)
    fmod.set_all_hosts_resolved(db, "a", [fid, gone, wrong], True)
    fmod.set_host_resolved(db, "a", part, HOST, True)
    db.run("UPDATE findings SET status = 'resolved', resolved_by = 'manual' WHERE id = ?", gone)
    db.run("UPDATE findings SET status = 'false_positive' WHERE id = ?", wrong)
    for statement in _split_sql((MIGRATIONS_DIR / "035_reopen_marked_hosts.sql").read_text()):
        db.run(statement)
    assert fmod.resolved_hosts(db, "a") == {part: [HOST], gone: list(BOTH), wrong: list(BOTH)}      # only the open one is cleared
    assert seen(db) == before and before[HOST][0] >= 70
    if how == "hand":                                             # and one host's fix can't close it on the other
        fmod.set_host_resolved(db, "a", fid, HOST, True)
    else:
        ticket(db, "a", HOST, "open")
        ticket(db, "a", HOST, "closed")
    assert db.one("SELECT status FROM findings WHERE id = ?", fid)["status"] == ("resolved" if hosts == (HOST,) else "observation")
    assert seen(db)[OTHER][0] == before[OTHER][0]


def test_resolved_then_false_positive_then_open_clears_the_marks(authed):
    from asm.app import state
    client, h = authed[0], authed[1]
    sid = client.post("/api/scans", json={"root_domain": "acme.com"}, headers=h).json()["id"]
    d = state.db()
    try:
        fid = fmod.record(d, sid, "exposure", "high", ENV, list(BOTH), "webfiles")
        part = fmod.record(d, sid, "exposure", "high", "Exposed Git repository", list(BOTH), "webfiles")
        fmod.set_host_resolved(d, sid, part, HOST, True)
        for change in ({"status": "resolved"}, {"status": "false_positive", "reason": "expected", "note": "a decoy"}, {"status": "observation"}):
            assert client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [fid], **change}, headers=h).status_code == 200
        assert client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [part], "status": "verified"}, headers=h).status_code == 200
        assert fmod.resolved_hosts(d, sid) == {part: [HOST]}          # progress on a finding only partly done is kept
    finally:
        d.close()


def takeover(db, hosts=BOTH, **kw):
    return fmod.record(db, "a", "exposure", "high", "Possible subdomain takeover", list(hosts), "baddns-live", confidence="confirmed", **kw)


def issue(db, fid):
    """(score in the Findings list, the same in the finding's page)"""
    row = next(f for f in build_findings_view(db, "a")["findings"] if f["id"] == fid)
    return row["risk"], build_finding_view(db, "a", fid, lambda _scan: Path("/nonexistent"))["risk"]


def test_an_issues_risk_follows_the_hosts_it_is_still_open_on(db):                # #428
    fid, = scan(db, "a", "01", ["Internal page exposed"], BOTH)
    db.run("INSERT INTO triage (scan_id, host, criticality) VALUES ('a', ?, 'crown_jewel')", HOST)
    before = issue(db, fid)
    fmod.set_host_resolved(db, "a", fid, HOST, True)              # the crown jewel is done
    after = issue(db, fid)
    assert before[0] == before[1] > after[0] == after[1]
    fmod.set_host_resolved(db, "a", fid, OTHER, True)             # closed: nothing is open, so every host counts again
    assert issue(db, fid)[0] == before[0]


@pytest.mark.parametrize("status", ["resolved", "false_positive"])
def test_a_closed_finding_is_scored_on_its_own(db, status):                      # #439
    closed, = scan(db, "a", "01", ["Internal page exposed"])
    lone = issue(db, closed)
    other = fmod.record(db, "a", "exposure", "high", "Internal page exposed", [OTHER], "webfiles")
    stamp_first_seen(db, "a")
    db.run("INSERT INTO triage (scan_id, host, criticality) VALUES ('a', ?, 'crown_jewel')", OTHER)
    shared = issue(db, other)
    assert issue(db, closed) == shared and shared[0] > lone[0]     # open: the issue's score
    by_hand(db, "a", closed, status)
    assert issue(db, closed) == lone and issue(db, other) == shared
    assert "crown-jewel asset" not in build_finding_view(db, "a", closed, lambda _scan: Path("/nonexistent"))["risk_reasons"]
    fmod.set_all_hosts_resolved(db, "a", [closed], False)             # reopened: the issue's score again
    by_hand(db, "a", closed, "observation")
    assert issue(db, closed) == shared


def test_an_issue_with_a_floor_keeps_it(db):
    fid, = scan(db, "a", "01", [ENV], BOTH)
    fmod.set_host_resolved(db, "a", fid, HOST, True)
    assert issue(db, fid)[0] >= 70


def test_the_ratings_reasons_count_only_hosts_still_open(db):
    scan(db, "a", "01")
    fid = takeover(db)
    reason = lambda: next(r for r in ScanView.load(db, "a").overview["reasons"] if "takeover" in r["text"].lower())  # noqa: E731
    assert reason()["text"].startswith("2 ")
    fmod.set_host_resolved(db, "a", fid, HOST, True)
    assert reason()["text"].startswith("1 ") and ScanView.load(db, "a").overview["rag"] == "red"


def test_an_attack_path_moves_to_a_host_still_open(db):
    scan(db, "a", "01")
    fid = takeover(db)
    path = lambda: next(p for p in simulate(db, "a")["paths"] if p["id"] == f"takeover-{fid}")  # noqa: E731
    linked = lambda: {n.label for n in build_graph(db, "a").neighbours(f"finding:{fid}", "has_finding", incoming=True)}  # noqa: E731
    assert path()["nodes"] == [HOST] and linked() == set(BOTH)
    fmod.set_host_resolved(db, "a", fid, HOST, True)
    assert path()["nodes"] == [OTHER] and OTHER in path()["title"] and linked() == {OTHER}


@pytest.mark.parametrize("area,sev,title,tool,words", [
    ("email", "high", "No DMARC record: the domain can be spoofed", "checkdmarc", "without DMARC"),
    ("exposure", "medium", "Admin page reachable from the internet: VMware ESXi", "admin-pages", "admin sign-in page"),
    ("exposure", "medium", jk.IDENTITY_POOL, "js-keys", "identity pool in public code")])
def test_every_host_count_in_the_reasons_leaves_out_a_resolved_host(db, area, sev, title, tool, words):
    scan(db, "a", "01")
    fid = fmod.record(db, "a", area, sev, title, list(BOTH), tool)
    text = lambda: next(r["text"] for r in ScanView.load(db, "a").overview["reasons"] if words in r["text"])  # noqa: E731
    assert text().startswith("2 ")
    fmod.set_host_resolved(db, "a", fid, HOST, True)
    assert text().startswith("1 ")


def test_homes_copy_of_the_counts_follows_a_resolved_host_and_the_upgrade(db):
    scan(db, "a", "01")
    fid = takeover(db)
    assert overview_summary(db, "a")["values"]["takeover_risks"] == 2
    fmod.set_host_resolved(db, "a", fid, HOST, True)
    assert overview_summary(db, "a")["values"]["takeover_risks"] == 1
    db.run("UPDATE overview_cache SET summary = replace(summary, '\"takeover_risks\": 1', '\"takeover_risks\": 2')")     # as the old rule left it
    assert overview_summary(db, "a")["values"]["takeover_risks"] == 2
    for statement in _split_sql((MIGRATIONS_DIR / "036_count_again.sql").read_text()):
        db.run(statement)
    assert overview_summary(db, "a")["values"]["takeover_risks"] == 1


def test_lists_and_counts_leave_out_a_resolved_host(db, tmp_path):              # #430
    fid, = scan(db, "a", "01", [ENV], BOTH)
    cve = fmod.record(db, "a", "cve", "high", "CVE-2024-0001 on a service", list(BOTH), "intel-cve", cves=["CVE-2024-0001"])
    for f in (fid, cve):
        fmod.set_host_resolved(db, "a", f, HOST, True)
    view = ScanView.load(db, "a")
    assert [(i["hosts"], i["count"], i["hosts_resolved"]) for i in view.issues] == [([OTHER], 1, [HOST])] * 2
    assert all(t["hosts"] == [OTHER] for t in view.overview["top_risks"])

    d = reports.collect(db, "a")
    assert d["cves"]["CVE-2024-0001"]["hosts"] == {OTHER}
    assert all(f["host"] == OTHER for f in d["findings"])
    assert f"Most-affected hosts: {OTHER} (2)" in ai._board_input(d)
    assert OTHER in ai._appendix_input(d) and HOST not in ai._appendix_input(d)
    assert f"Affected hosts (1): {OTHER}" in ai._finding_input(db, "a", fid)
    assert build_ticket_context(db, "a", OTHER)["issues"][0]["other_hosts"] == []
    report = reports._sec_findings(d, for_scan(False, d))
    assert "2 host-instance(s)" in report and f"resolved on* 1 of 2 host(s): #text(size: 8.5pt)[#\"{HOST}\"]" in report
