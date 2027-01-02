"""#402: how each finding that is gone was fixed (with a ticket, by hand, or with no ticket), and which open ones a ticket covers."""
import json

import pytest

from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_view import build_findings_view, compute_changes, compute_overview, scan_history, scan_row, stamp_first_seen

HOST, OTHER = "www.acme.com", "api.acme.com"
TICKET = "https://tickets.acme.example/browse/ACME-1"


@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    yield d
    d.close()


def scan(db, sid, month, titles=(), hosts=(HOST,), status="done"):
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
           sid, f"2026-{month}-01T00:00:00+00:00", f"2026-{month}-01T01:00:00+00:00")
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'webfiles', ?)", sid, status)
    for h in (HOST, OTHER):
        db.run("INSERT INTO assets (scan_id, host) VALUES (?, ?)", sid, h)
    ids = [fmod.record(db, sid, "exposure", "high", t, list(hosts), "webfiles") for t in titles]
    stamp_first_seen(db, sid)
    return ids


def ticket(db, sid, host=HOST, state=None):
    db.run("INSERT INTO triage (scan_id, host, ticket) VALUES (?, ?, ?) ON CONFLICT (scan_id, host) DO UPDATE SET ticket = excluded.ticket", sid, host, TICKET)
    if state:
        fmod.apply_ticket_state(db, sid, host, state)


def by_hand(db, sid, fid, status="resolved"):
    if status == "resolved":
        fmod.set_all_hosts_resolved(db, sid, [fid], True)
    db.run("UPDATE findings SET status = ?, resolved_by = ? WHERE id = ?", status, "manual" if status == "resolved" else None, fid)


def resolved(db, new, old):
    return {f["title"]: (f["fixed_by"], f["ticket_open"]) for f in compute_changes(db, new, old)["findings"]["resolved"]}


def test_each_change_names_its_finding_and_the_scan_it_is_in(db):
    (gone,), (fresh,) = scan(db, "old", "01", ["Exposed .env"]), scan(db, "new", "02", ["Exposed .git"])
    f = compute_changes(db, "new", "old")["findings"]
    assert not any("id" in x for xs in f.values() for x in xs)     # workQueue.ts would take it for an open finding
    assert [(x["finding_id"], x["scan_id"]) for x in f["new"]] == [(fresh, "new")]
    assert [(x["finding_id"], x["scan_id"]) for x in f["resolved"]] == [(gone, "old")]


def last(db, sid):
    h = scan_history(db, dict(scan_row(db, sid)))[-1]
    return h["fixed"], h["fixed_by"], h["on_ticket"]


def by(ticket=0, hand=0, none=0):
    return {"ticket": ticket, "hand": hand, "none": none}


def test_gone_with_no_ticket(db):
    scan(db, "a", "01", ["A"])
    scan(db, "b", "02")
    assert resolved(db, "b", "a") == {"A": ("none", False)} and last(db, "b") == (1, by(none=1), 0)
    assert any("1 resolved (1 high): 1 with no ticket." in x for x in compute_changes(db, "b", "a")["headline"])


def test_gone_while_its_ticket_is_open_counts_for_the_ticket_and_says_so(db):
    scan(db, "a", "01", ["A"])
    ticket(db, "a", state="open")
    scan(db, "b", "02")
    assert resolved(db, "b", "a") == {"A": ("ticket", True)} and last(db, "b") == (1, by(ticket=1), 0)
    assert any("still has an open ticket" in x for x in compute_changes(db, "b", "a")["headline"])


def test_closed_by_its_ticket_counts_once_in_the_scan_it_was_closed_in(db):
    scan(db, "a", "01", ["A"])
    scan(db, "b", "02", ["A"])
    ticket(db, "b", state="closed")
    assert resolved(db, "b", "a") == {"A": ("ticket", False)} and last(db, "b") == (1, by(ticket=1), 0)
    scan(db, "c", "03")
    assert resolved(db, "c", "b") == {} and last(db, "c") == (0, by(), 0)


def test_found_and_closed_within_one_scan_is_not_missed(db):
    scan(db, "a", "01")
    scan(db, "b", "02", ["A"])
    ticket(db, "b", state="closed")
    assert resolved(db, "b", "a") == {"A": ("ticket", False)} and last(db, "b") == (1, by(ticket=1), 0)


def test_marked_resolved_by_a_person(db):
    scan(db, "a", "01", ["A"])
    by_hand(db, "b", *scan(db, "b", "02", ["A"]))
    assert resolved(db, "b", "a") == {"A": ("hand", False)} and last(db, "b") == (1, by(hand=1), 0)


def test_a_false_positive_is_not_a_fix(db):
    scan(db, "a", "01", ["A"])
    by_hand(db, "b", *scan(db, "b", "02", ["A"]), status="false_positive")
    assert resolved(db, "b", "a") == {} and last(db, "b") == (0, by(), 0)


def test_not_checked_is_not_a_fix_even_with_a_ticket(db):
    scan(db, "a", "01", ["A"])
    ticket(db, "a", state="open")
    scan(db, "b", "02", status="failed")
    ch = compute_changes(db, "b", "a")["findings"]
    assert ch["resolved"] == [] and len(ch["not_checked"]) == 1 and last(db, "b") == (0, by(), 0)


def test_a_ticket_that_closed_earlier_gets_no_credit_for_a_later_finding(db):
    scan(db, "a", "01", ["A"])
    ticket(db, "a", state="closed")
    scan(db, "b", "02", ["B"])            # the closed ticket is carried over with the host
    scan(db, "c", "03")
    assert resolved(db, "c", "b") == {"B": ("none", False)}


def test_one_host_with_a_ticket_is_enough(db):
    scan(db, "a", "01", ["A"], hosts=(HOST, OTHER))
    ticket(db, "a", OTHER, state="open")
    scan(db, "b", "02")
    assert resolved(db, "b", "a") == {"A": ("ticket", True)}


def test_comparing_with_an_older_scan_uses_what_happened_in_between(db):
    scan(db, "a", "01", ["A", "B", "C"])
    ids = scan(db, "b", "02", ["A", "B", "C"])
    by_hand(db, "b", ids[1])
    by_hand(db, "b", ids[2], status="false_positive")
    ticket(db, "b", state="closed")
    scan(db, "c", "03")
    assert resolved(db, "c", "a") == {"A": ("ticket", False), "B": ("hand", False)}


def test_open_findings_say_whether_a_ticket_covers_them(db):
    scan(db, "a", "01", ["A"])
    scan(db, "b", "02", ["A"], hosts=(HOST,))
    ticket(db, "b", state="open")
    fmod.record(db, "b", "exposure", "high", "B", OTHER, "webfiles")
    assert {f["title"]: f["on_ticket"] for f in build_findings_view(db, "b")["findings"]} == {"A": True, "B": False}
    assert last(db, "b") == (0, by(), 1)
    ticket(db, "b", state="closed")
    assert not any(f["on_ticket"] for f in build_findings_view(db, "b")["findings"])


def test_a_ticket_is_not_offered_for_closing_while_its_host_has_something_open(db):
    """Closing it would resolve that too: apply_ticket_state covers the whole host."""
    scan(db, "a", "01", ["A", "B"])
    ticket(db, "a", state="open")
    scan(db, "b", "02", ["B"])
    assert resolved(db, "b", "a") == {"A": ("ticket", False)}
    assert not any("open ticket" in x for x in compute_changes(db, "b", "a")["headline"])


def test_a_ticket_linked_after_the_finding_went_gets_no_credit(db):
    scan(db, "a", "01", ["A"])
    scan(db, "b", "02")
    ticket(db, "b", state="open")
    assert resolved(db, "b", "a") == {"A": ("none", False)}


@pytest.mark.parametrize("decision,offered", [("included", True), ("excluded", False)])
def test_a_host_that_disappeared_still_has_its_ticket_pointed_out_unless_it_was_excluded(db, decision, offered):
    scan(db, "a", "01", ["A"])
    ticket(db, "a", state="open")
    scan(db, "b", "02")
    db.run("DELETE FROM assets WHERE scan_id = 'b' AND host = ?", HOST)
    db.run("DELETE FROM triage WHERE scan_id = 'b'")
    db.run("INSERT INTO scope_items (scan_id, value, kind, decision) VALUES ('b', ?, 'subdomain', ?)", HOST, decision)
    assert resolved(db, "b", "a") == {"A": ("ticket", offered)}


def test_a_cancelled_scan_in_between_does_not_lose_the_ticket(db):
    scan(db, "a", "01", ["A"])
    ticket(db, "a", state="open")
    scan(db, "b", "02", ["A"])
    db.run("UPDATE scans SET status = 'cancelled' WHERE id = 'b'")      # one that was cancelled is never stamped
    db.run("DELETE FROM triage WHERE scan_id = 'b'")
    assert last(db, "b") == (0, by(), 1)
    scan(db, "c", "03")
    assert last(db, "c") == (1, by(ticket=1), 0)


def test_a_ticket_is_not_offered_for_closing_while_something_there_was_not_checked(db):
    scan(db, "a", "01", ["A"])
    fmod.record(db, "a", "email", "medium", "No DMARC record", HOST, "checkdmarc")      # no scan here has the email stage
    ticket(db, "a", state="open")
    scan(db, "b", "02")
    assert resolved(db, "b", "a") == {"A": ("ticket", False)}


def test_the_drawer_says_how_each_host_was_resolved(db):
    from asm.scan_view import build_finding_view
    fid = scan(db, "a", "01", ["A"], hosts=(HOST, OTHER))[0]
    ticket(db, "a", state="closed")
    fmod.set_host_resolved(db, "a", fid, OTHER, True)
    assert build_finding_view(db, "a", fid, lambda s: None)["hosts_resolved_by"] == {HOST: "ticket", OTHER: "manual"}


def test_the_report_lists_resolved_findings_escaped_and_redacted(db):
    from asm import reports
    from asm.redaction import for_scan
    scan(db, "a", "01", ['Bad #eval("x")'])
    ticket(db, "a", state="open")
    scan(db, "b", "02")
    d = reports.collect(db, "b")
    plain, hidden = (reports._sec_exec(d, for_scan(on, d)) for on in (False, True))
    assert "with a ticket (still open)" in plain and HOST in plain and HOST not in hidden
    assert '#"Bad #eval(\\"x\\")"' in plain


@pytest.mark.parametrize("status", ["resolved", "false_positive"])
def test_a_closed_finding_shows_its_own_hosts_not_its_issues_open_ones(db, status):    # #416
    from asm.ai import _finding_input
    from asm.scan_view import build_finding_view
    scan(db, "a", "01")
    closed, _ = (fmod.record(db, "a", "exposure", "high", "Exposed Git repository config", [h], "webfiles") for h in (HOST, OTHER))
    by_hand(db, "a", closed, status)
    v = build_finding_view(db, "a", closed, lambda s: None)
    done = [HOST] if status == "resolved" else []
    assert (v["status"], v["hosts"], v["hosts_resolved"], [m["id"] for m in v["members"]]) == (status, [HOST], done, [closed])
    assert v["risk"] == 30                        # its own, with no floor: not the open sibling's 70 (#439)
    assert f"Affected hosts (1): {HOST}" in _finding_input(db, "a", closed)


@pytest.mark.parametrize("ticket_first", [True, False])
def test_a_reopened_ticket_reopens_a_finding_a_person_resolved_on_its_other_host(db, ticket_first):
    """#417: whoever resolved the last host, the finding is open again on one of them."""
    fid = scan(db, "a", "01", ["A"], hosts=(HOST, OTHER))[0]
    fmod.set_host_resolved(db, "a", fid, OTHER, not ticket_first)
    ticket(db, "a", state="closed")
    fmod.set_host_resolved(db, "a", fid, OTHER, True)
    assert fmod.load(db, "a")[0]["status"] == "resolved"
    assert fmod.apply_ticket_state(db, "a", HOST, "open")["reopened"] == 1
    f = fmod.load(db, "a")[0]
    assert (f["status"], f["resolved_by"], f["hosts_resolved"]) == ("observation", None, [OTHER])
    assert fmod.p0_floor({**f, "kev": True, "confidence": "confirmed"}) and len(fmod.load(db, "a", include_closed=False)) == 1


def test_a_reopened_ticket_leaves_what_a_person_resolved_on_its_host(db):
    """The other host's ticket resolved the last one; this host was done by hand, so its own ticket changes nothing."""
    fid = scan(db, "a", "01", ["A"], hosts=(HOST, OTHER))[0]
    fmod.set_host_resolved(db, "a", fid, HOST, True)
    for h in (HOST, OTHER):
        ticket(db, "a", host=h, state="closed")
    assert fmod.apply_ticket_state(db, "a", HOST, "open")["reopened"] == 0
    assert fmod.load(db, "a")[0]["status"] == "resolved"


def test_a_reopened_ticket_never_touches_a_false_positive(db):
    fid = scan(db, "a", "01", ["A"], hosts=(HOST, OTHER))[0]
    ticket(db, "a", state="closed")
    by_hand(db, "a", fid, status="false_positive")
    assert fmod.apply_ticket_state(db, "a", HOST, "open")["reopened"] == 0 and fmod.load(db, "a")[0]["status"] == "false_positive"


def test_findings_of_a_bbot_pass_that_broke_off_are_not_checked_and_keep_their_verdict(db):      # #434
    def bbot_scan(sid, month, passes=(), partial=()):
        scan(db, sid, month)
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'bbot_light', 'done', ?)", sid,
               json.dumps({"partial_passes": list(partial)} if partial else {}))
        ids = {p: fmod.record(db, sid, "web", "medium", f"found by {p}", HOST, "bbot:http", efile=f"bbot/{p}/output.json") for p in passes}
        stamp_first_seen(db, sid)
        return ids

    first = bbot_scan("a", "01", ["light", "dnsonly"])
    by_hand(db, "a", first["light"], status="false_positive")
    bbot_scan("b", "02", partial=["light"])
    ch = compute_changes(db, "b", "a")["findings"]
    assert [f["title"] for f in ch["resolved"]] == ["found by dnsonly"]      # that pass finished, so this one is gone
    assert compute_changes(db, "b", "a")["findings"]["not_checked"] == []    # a false positive is neither
    assert scan_history(db, dict(scan_row(db, "b")))[-1]["fixed"] == 1
    bbot_scan("c", "03", ["light", "dnsonly"])
    rows = {f["title"]: f for f in fmod.load(db, "c")}
    assert rows["found by light"]["status"] == "false_positive" and rows["found by light"]["first_seen"].startswith("2026-01")
    assert rows["found by dnsonly"]["first_seen"].startswith("2026-03")      # gone from a pass that finished: new again


def test_an_open_finding_of_a_broken_off_pass_is_listed_as_not_checked(db):      # #434
    for sid, month, summary in (("a", "01", "{}"), ("b", "02", '{"partial_passes": ["light"]}')):
        scan(db, sid, month)
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'bbot_light', 'done', ?)", sid, summary)
    fmod.record(db, "a", "web", "medium", "found by light", HOST, "bbot:http", efile="bbot/light/output.json")
    ch = compute_changes(db, "b", "a")["findings"]
    assert ch["resolved"] == [] and [f["title"] for f in ch["not_checked"]] == ["found by light"]


def test_a_later_stages_findings_on_hosts_a_broken_off_pass_did_not_reach_are_not_checked(db):      # #441
    lost = {"partial_passes": ["light"], "not_reached": {"web": [HOST], "ip": [OTHER]}}
    for sid, month, summary in (("a", "01", {}), ("b", "02", lost)):
        scan(db, sid, month)
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'bbot_light', 'done', ?)", sid, json.dumps(summary))
        for stage in ("intel", "ports", "takeover"):
            db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, 'done')", sid, stage)
    for host in (HOST, OTHER):
        for tool in ("webfiles", "intel-cve", "internetdb", "dnsreaper"):
            fmod.record(db, "a", "web", "medium", f"{tool} {host}", host, tool)
    ch = compute_changes(db, "b", "a")["findings"]
    assert sorted(f["title"] for f in ch["not_checked"]) == sorted(
        [f"webfiles {HOST}", f"intel-cve {HOST}", f"intel-cve {OTHER}", f"internetdb {OTHER}"])
    assert len(ch["resolved"]) == 4
    assert scan_history(db, dict(scan_row(db, "b")))[-1]["fixed"] == 4


def test_re_enrichment_records_what_its_broken_off_pass_did_not_reach_too(db):      # #441
    for sid, month, summary in (("a", "01", {}), ("b", "02", {"not_reached": {"web": [HOST]}})):
        scan(db, sid, month)
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'reenrich', 'done', ?)", sid, json.dumps(summary))
    fmod.record(db, "a", "web", "medium", "A", HOST, "webfiles")
    assert [f["title"] for f in compute_changes(db, "b", "a")["findings"]["not_checked"]] == ["A"]


@pytest.mark.parametrize("stage, name, unchecked", [("bbot_light", "light", True), ("bbot_light", "active", True),
                                                    ("reenrich", "reenrich", True), ("bbot_light", "dnsonly", False)])
def test_ports_a_broken_off_pass_never_reached_are_not_called_closed(db, stage, name, unchecked):      # #442
    for sid, month, ports, summary in (("a", "01", "[443]", {}), ("b", "02", "[]", {"partial_passes": [name]})):
        scan(db, sid, month)
        db.run("UPDATE assets SET ports = ? WHERE scan_id = ? AND host = ?", ports, sid, HOST)
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'done', ?)", sid, stage, json.dumps(summary))
    ch = compute_changes(db, "b", "a")
    port = [{"host": HOST, "port": 443}]
    assert (ch["ports"]["closed"], ch["ports"]["not_checked"]) == (([], port) if unchecked else (port, []))
    assert any("its BBOT pass broke off" in x for x in ch["headline"]) == unchecked


def test_a_broken_off_pass_is_on_the_coverage_card_and_leaves_the_rating(db):      # #442
    from asm.scan_view import compute_overview
    line = "what a BBOT pass that broke off didn't reach"
    for sid, month, summary in (("a", "01", "{}"), ("b", "02", '{"partial_passes": ["light"]}')):
        scan(db, sid, month)
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'bbot_light', 'done', ?)", sid, summary)
    whole, broken = compute_overview(db, "a"), compute_overview(db, "b")
    assert line in broken["not_collected"] and line not in whole["not_collected"] and broken["rag"] == whole["rag"]
    assert not any("its BBOT pass broke off" in x for x in compute_changes(db, "a", "a")["headline"])


def test_an_older_comparison_suggests_closing_no_ticket(db):      # #414
    scan(db, "a", "01", ["A"])
    ticket(db, "a", state="open")
    scan(db, "b", "02")
    scan(db, "c", "03", ["B"])                                    # something open on the host since
    assert resolved(db, "b", "a") == {"A": ("ticket", False)}


def test_a_finding_neither_compared_scan_checked_holds_the_ticket_open(db):      # #414
    scan(db, "a", "01", ["A"])
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES ('a', 'zap', 'done')")
    fmod.record(db, "a", "web", "medium", "ZAP found", HOST, "zap")
    for sid, month, titles in (("b", "02", ["A"]), ("c", "03", [])):
        scan(db, sid, month, titles)
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'zap', 'failed')", sid)
    for sid in ("b", "c"):
        ticket(db, sid, state="open")
    assert resolved(db, "c", "b") == {"A": ("ticket", False)}


def test_a_closed_ticket_alone_does_not_cost_a_look_back(db, monkeypatch):      # #414
    from asm.scan_view import model
    monkeypatch.setattr(model, "unchecked_hosts", lambda *a: pytest.fail("looked back"))
    scan(db, "a", "01", ["A"])
    ticket(db, "a", state="closed")
    compute_changes(db, "a", "a")


def test_hosts_re_enrichment_reached_are_checked_by_the_stages_that_run_after_it(db):      # #441
    light = {"not_reached": {"web": [HOST], "ip": [HOST]}}
    again = {"reached": {"web": [HOST], "ip": [HOST]}}
    for sid, month, summaries in (("a", "01", {}), ("b", "02", {"bbot_light": light, "reenrich": again})):
        scan(db, sid, month)
        for stage in ("bbot_light", "reenrich", "zap", "tls_deep", "intel", "ports"):
            db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'done', ?)", sid, stage, json.dumps(summaries.get(stage, {})))
    for tool in ("webfiles", "internetdb", "zap", "testssl", "intel-cve"):
        fmod.record(db, "a", "web", "medium", tool, HOST, tool)
    ch = compute_changes(db, "b", "a")["findings"]
    # zap and tls_deep don't wait for re-enrichment, and intel reads what tech fetched, which doesn't either
    assert sorted(f["title"] for f in ch["not_checked"]) == ["intel-cve", "testssl", "zap"]
    assert sorted(f["title"] for f in ch["resolved"]) == ["internetdb", "webfiles"]


def test_a_probe_with_no_answer_is_counted_and_named_as_the_cause(db):      # #466
    scan(db, "a", "01", ["gone"])
    fmod.record(db, "a", "exposure", "high", "MCP open", [HOST], "agent-probe")
    fmod.record(db, "a", "exposure", "high", "Redis open", [HOST], "service-auth", "203.0.113.1:6379 auth_required: no")
    for sid in ("a", "b"):
        if sid == "b":
            scan(db, "b", "02", status="failed")
        for key, silent in (("agent_probe", [HOST]), ("service_auth", ["203.0.113.1:6379"])):
            db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'done', ?)",
                   sid, key, json.dumps({"no_answer": silent} if sid == "b" else {}))
    ch = compute_changes(db, "b", "a")
    assert len(ch["findings"]["not_checked"]) == 3
    said = [h for h in ch["headline"] if "checked" in h]
    assert said == ["2 earlier findings weren't checked, because the host or port gave no usable answer, or wasn't asked, in this scan.",
                    "1 earlier finding wasn't checked, because the stage that reports it didn't finish in this scan or had to leave a host out."]
    gaps = compute_overview(db, "b")["not_collected"]
    assert "the AI-agent check of 1 host (no answer, or not asked)" in gaps and "the data-service check of 1 port (no answer, or not asked)" in gaps
