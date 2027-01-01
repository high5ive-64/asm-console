"""#327: a stage that didn't run says nothing about the problems it reports, so they are neither fixed nor new."""
import json

import pytest

from asm import findings as fmod
from asm.db import DB, migrate
from asm.notifier import _summary
from asm.reports import collect
from asm.scan_run.intake import REENRICH_EVIDENCE, _clear, _clear_prefix, _upsert_asset
from asm.scan_view import compute_changes, scan_history, scan_row, stamp_first_seen
from asm.scan_view.age import CENSYS_MARK, NOT_CHECKED, gone_since, why_not_checked
from asm.scan_view.grouping import finding_keys
from asm.scan_view.model import ScanView
from asm.scan_view.serialise import _outcomes
from asm.stages import stage_of_finding

TITLE = "Exposed file: .env"
HOST = "www.acme.com"


@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    yield d
    d.close()


def scan(db, sid, month, status, found=False, other=False):
    """A finished scan where the web files stage had `status` (None: this scan never had it)."""
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
           sid, f"2026-{month}-01T00:00:00+00:00", f"2026-{month}-01T01:00:00+00:00")
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'email', 'done')", sid)
    if status:
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'webfiles', ?)", sid, status)
    fid = fmod.record(db, sid, "exposure", "high", TITLE, HOST, "webfiles") if found else None
    if other:
        fmod.record(db, sid, "email", "medium", "No DMARC record", HOST, "checkdmarc")
    stamp_first_seen(db, sid)
    return fid


NOT_RUN = pytest.mark.parametrize("status", ["skipped", "failed", "cancelled", None])


@NOT_RUN
def test_it_is_listed_as_not_checked_instead_of_resolved(db, status):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", status)
    ch = compute_changes(db, "b", "a")
    assert ch["findings"]["resolved"] == [] and [f["title"] for f in ch["findings"]["not_checked"]] == [TITLE]
    assert any("1 earlier finding wasn't checked" in line for line in ch["headline"])
    assert scan_history(db, dict(scan_row(db, "b")))[-1]["fixed"] == 0


def test_a_stage_that_ran_and_found_nothing_still_resolves_it(db):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", "done")
    ch = compute_changes(db, "b", "a")
    assert len(ch["findings"]["resolved"]) == 1 and ch["findings"]["not_checked"] == []
    assert scan_history(db, dict(scan_row(db, "b")))[-1]["fixed"] == 1


@pytest.mark.parametrize("status,outcome", [("skipped", None), ("done", "verified")])
def test_a_closed_ticket_is_confirmed_only_by_a_stage_that_ran(db, status, outcome):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", status)
    view = ScanView.load(db, "b")
    assert _outcomes(db, view, {HOST: {"ticket_state": "closed"}}, [HOST]) == {HOST: outcome}


@pytest.mark.parametrize("status,found,outcome", [("skipped", False, None), ("done", True, "reopened"), ("done", False, "verified")])
def test_a_closed_ticket_remembers_what_no_scan_has_checked_since(db, status, found, outcome):
    """Its other finding is gone, but the web files stage hasn't run since the ticket closed."""
    scan(db, "a", "01", "done", found=True, other=True)
    scan(db, "b", "02", "skipped", other=True)
    scan(db, "c", "03", status, found=found)
    assert _outcomes(db, ScanView.load(db, "c"), {HOST: {"ticket_state": "closed"}}, [HOST]) == {HOST: outcome}


def test_re_enrichments_bbot_findings_belong_to_its_own_stage():
    row = {"source_tool": "bbot:badsecrets", "evidence_file": REENRICH_EVIDENCE + "output.json"}
    assert stage_of_finding(row).key == "reenrich"
    assert stage_of_finding({**row, "evidence_file": "bbot/light/output.json"}).key == "bbot_light"
    assert stage_of_finding({**row, "evidence_file": None}).key == "bbot_light"


def test_an_older_verdict_doesnt_override_a_later_one_when_the_hosts_changed(db):
    scan(db, "a", "01", "done")
    old = fmod.record(db, "a", "exposure", "high", TITLE, [HOST, "b.acme.com"], "webfiles")
    db.run("UPDATE findings SET status = 'false_positive' WHERE id = ?", old)
    scan(db, "b", "02", "failed", found=True)       # failed part way: one host, and the user reopened it
    db.run("UPDATE findings SET status = 'observation' WHERE scan_id = 'b'")
    scan(db, "c", "03", None)
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES ('c', 'webfiles', 'done')")
    fmod.record(db, "c", "exposure", "high", TITLE, [HOST, "b.acme.com"], "webfiles")
    stamp_first_seen(db, "c")
    assert db.one("SELECT status FROM findings WHERE scan_id = 'c'")["status"] != "false_positive"


@NOT_RUN
def test_dates_and_verdicts_survive_several_scans_without_the_stage(db, status):
    fid = scan(db, "a", "01", "done", found=True)
    db.run("UPDATE findings SET status = 'false_positive', note = 'a decoy' WHERE id = ?", fid)
    for i, month in enumerate(("02", "03", "04")):
        scan(db, f"b{i}", month, status)
    scan(db, "c", "05", "done", found=True)
    row = db.one("SELECT first_seen, status, note FROM findings WHERE scan_id = 'c'")
    assert row["first_seen"].startswith("2026-01-01") and (row["status"], row["note"]) == ("false_positive", "a decoy")
    assert db.one("SELECT first_seen FROM finding_hosts WHERE finding_id = (SELECT id FROM findings WHERE scan_id = 'c')")["first_seen"].startswith("2026-01-01")


def test_the_look_back_stops_at_a_scan_where_the_stage_ran_and_found_nothing(db):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", "done")
    scan(db, "c", "03", "skipped")
    scan(db, "d", "04", "done", found=True)
    assert db.one("SELECT first_seen FROM findings WHERE scan_id = 'd'")["first_seen"].startswith("2026-04-01")


def test_the_latest_verdict_wins_over_an_older_scans(db):
    """The stage failed part way, after recording the finding, and the user then resolved it there."""
    scan(db, "a", "01", "done", found=True)
    fid = scan(db, "b", "02", "failed", found=True)
    db.run("UPDATE findings SET status = 'resolved' WHERE id = ?", fid)
    scan(db, "c", "03", "done", found=True)
    row = db.one("SELECT first_seen, regression FROM findings WHERE scan_id = 'c'")
    assert row["first_seen"].startswith("2026-01-01") and row["regression"] == 1


@NOT_RUN
def test_a_finding_the_older_scan_did_not_look_for_is_not_new(db, status):
    """#339: the scan before that had it, so nobody should be told it just appeared."""
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", status)
    scan(db, "c", "03", "done", found=True)
    ch = compute_changes(db, "c", "b")
    assert ch["findings"]["new"] == [] and [f["title"] for f in ch["findings"]["seen_before"]] == [TITLE]
    assert any("1 finding was seen before" in line for line in ch["headline"])


def test_what_stays_new(db):
    scan(db, "a", "01", "skipped")
    scan(db, "b", "02", "done", found=True)                                   # never seen before, though the older scan skipped the stage
    assert len(compute_changes(db, "b", "a")["findings"]["new"]) == 1
    db.run("UPDATE findings SET status = 'resolved' WHERE scan_id = 'b'")
    scan(db, "c", "03", "skipped")
    scan(db, "d", "04", "done", found=True)                                   # back after someone resolved it
    ch = compute_changes(db, "d", "c")
    assert [f["regression"] for f in ch["findings"]["new"]] == [True] and ch["findings"]["seen_before"] == []


@pytest.mark.parametrize("before,after,closed", [("done", "done", 1), ("done", "skipped", 0), ("done", "failed", 0), ("done", None, 0), ("skipped", "skipped", 1)])
@pytest.mark.parametrize("stage", ["ports", "cloud", "bbot_light", "reenrich"])
def test_a_port_is_closed_only_if_its_sources_ran_again(db, stage, before, after, closed):
    for sid, month, status, ports in (("a", "01", before, [22, 443]), ("b", "02", after, [443])):
        scan(db, sid, month, "done")
        _upsert_asset(db, sid, HOST, ports=ports)
        if status:
            db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, ?)", sid, stage, status)
    ch = compute_changes(db, "b", "a")
    assert len(ch["ports"]["closed"]) == closed and len(ch["ports"]["not_checked"]) == 1 - closed
    assert any("1 earlier port wasn't checked" in line for line in ch["headline"]) == (not closed)


def test_a_known_finding_that_spread_or_is_critical_is_still_new(db):
    """Neither may go unannounced because the scan in between skipped the stage."""
    for sid, month, hosts, sev in (("a", "01", [HOST], "high"), ("c", "03", [HOST, "b.acme.com"], "high"), ("e", "05", [HOST, "b.acme.com"], "critical")):
        scan(db, sid, month, None)
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'webfiles', 'done')", sid)
        fmod.record(db, sid, "exposure", sev, TITLE, hosts, "webfiles")
        stamp_first_seen(db, sid)
        scan(db, chr(ord(sid) + 1), f"{int(month) + 1:02}", "skipped")
    for sid, prev in (("c", "b"), ("e", "d")):
        ch = compute_changes(db, sid, prev)
        assert len(ch["findings"]["new"]) == 1 and ch["findings"]["seen_before"] == [], sid


def test_a_takeover_confirmed_since_it_was_last_seen_is_still_new(db):
    """Its severity stays high, but it now always ranks critical."""
    for sid, month, confidence in (("a", "01", "unconfirmed"), ("b", "02", None), ("c", "03", "confirmed")):
        scan(db, sid, month, None)
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'takeover', ?)", sid, "done" if confidence else "skipped")
        if confidence:
            fmod.record(db, sid, "exposure", "high", "Dangling CNAME", HOST, "baddns-live", confidence=confidence)
        stamp_first_seen(db, sid)
    ch = compute_changes(db, "c", "b")
    assert len(ch["findings"]["new"]) == 1 and ch["findings"]["seen_before"] == []


def test_the_netblock_count_survives_a_first_stage_that_fails_after_saving(db):
    """#376: its summary then holds only the error."""
    scan(db, "a", "01", None)
    db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES ('a', 'bbot_light', 'failed', ?)", '{"error": "BBOT pass dnsonly stopped"}')
    fmod.record(db, "a", "surface", "low", "Netblock worth checking as org-owned: 198.51.100.0/24 (AS64500 ACME)", "198.51.100.0/24", "asn")
    fmod.record(db, "a", "surface", "info", "Netblock on a shared platform: 93.184.216.0/24 (AS16509 AMAZON-02)", "93.184.216.0/24", "asn")
    values = ScanView.load(db, "a").overview["values"]
    assert (values["netblocks_own"], values["netblocks_all"]) == (1, 2)


@pytest.mark.parametrize("before,moved", [(False, True), (True, False)])
def test_a_host_that_moved_to_someone_elses_servers_was_not_checked(db, before, moved):
    """#395: the stage finished, but it left out a host now hosted by a third party. It never visits one, however long it has
    been theirs (#398); the ports of one that always was are judged as before."""
    a = scan(db, "a", "01", "done", found=True)
    with db.tx():
        _upsert_asset(db, "a", HOST, third_party=before, ports=[8443])
    scan(db, "b", "02", "done")
    with db.tx():
        _upsert_asset(db, "b", HOST, third_party=True)
    ch = compute_changes(db, "b", "a")
    assert a and len(ch["findings"]["not_checked"]) == 1 and ch["findings"]["resolved"] == []
    assert len(ch["ports"]["not_checked"]) == moved and len(ch["ports"]["closed"]) == (not moved)
    assert scan_history(db, dict(scan_row(db, "b")))[-1]["fixed"] == 0


@pytest.mark.parametrize("tool,stage,kept", [("intel-cve", "intel", True), ("attacker-ips", "attacker_ips", True), ("bbot:nuclei", "bbot_light", True),
                                             ("baddns-live", "takeover", False), ("bbot:baddns", "bbot_light", False), ("dnsreaper", "takeover", False)])
def test_only_dns_and_takeover_checks_still_cover_a_moved_host(db, tool, stage, kept):
    """A known-exploited CVE comes from what a visit found, though its own stage sends nothing."""
    scan(db, "a", "01", None)
    fmod.record(db, "a", "exposure", "critical", "Known-exploited vulnerability", HOST, tool)
    scan(db, "b", "02", None)
    for sid, theirs in (("a", False), ("b", True)):
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, 'done')", sid, stage)
        with db.tx():
            _upsert_asset(db, sid, HOST, third_party=theirs)
    ch = compute_changes(db, "b", "a")["findings"]
    assert len(ch["not_checked"]) == kept and len(ch["resolved"]) == (not kept)


def _left_out_scan(db, sid, month, summary=None, found=False, ran=("zap",)):
    scan(db, sid, month, None)
    db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'bbot_light', 'done', ?)", sid, json.dumps(summary or {}))
    for stage in ran:
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, 'done')", sid, stage)
    fid = fmod.record(db, sid, "web", "medium", "ZAP found", HOST, "zap") if found else None
    stamp_first_seen(db, sid)
    return fid


@pytest.mark.parametrize("lost", [{"not_crawled": [HOST]}, {"not_reached": {"web": [HOST], "ip": []}}])
def test_the_look_back_passes_every_scan_that_left_the_host_out(db, lost):      # #444
    def go(sid, month, found=False, left=False):
        fid = _left_out_scan(db, sid, month, found=found)
        if left:
            stage = "zap" if "not_crawled" in lost else "bbot_light"
            db.run("UPDATE stages SET summary = ? WHERE scan_id = ? AND stage_key = ?", json.dumps(lost), sid, stage)
        return fid
    db.run("UPDATE findings SET status = 'false_positive' WHERE id = ?", go("a", "01", found=True))
    go("b", "02", left=True)
    go("c", "03", left=True)
    assert _outcomes(db, ScanView.load(db, "c"), {HOST: {"ticket_state": "closed"}}, [HOST]) == {HOST: None}
    go("d", "04", found=True)
    row = db.one("SELECT first_seen, status FROM findings WHERE scan_id = 'd'")
    assert row["first_seen"].startswith("2026-01") and row["status"] == "false_positive"


def test_a_host_left_out_of_the_older_scan_does_not_make_its_findings_new(db):      # #414
    _left_out_scan(db, "a", "01", found=True)
    _left_out_scan(db, "b", "02", {"not_reached": {"web": [HOST], "ip": []}})
    _left_out_scan(db, "c", "03", found=True)
    ch = compute_changes(db, "c", "b")["findings"]
    assert ch["new"] == [] and [f["title"] for f in ch["seen_before"]] == ["ZAP found"]


def test_the_look_back_still_stops_at_a_scan_that_checked_the_host(db):
    _left_out_scan(db, "a", "01", found=True)
    _left_out_scan(db, "b", "02")                                       # visited and gone
    _left_out_scan(db, "c", "03", {"not_reached": {"web": [HOST], "ip": []}})
    _left_out_scan(db, "d", "04", found=True)
    assert db.one("SELECT first_seen FROM findings WHERE scan_id = 'd'")["first_seen"].startswith("2026-04")


def test_a_host_that_moved_away_and_back_keeps_its_verdict_and_date(db):      # #398
    def go(sid, month, theirs, found=False):
        scan(db, sid, month, "done", found=found)
        with db.tx():
            _upsert_asset(db, sid, HOST, third_party=theirs)
        stamp_first_seen(db, sid)
    go("a", "01", False, found=True)
    db.run("UPDATE findings SET status = 'false_positive' WHERE scan_id = 'a'")
    go("b", "02", True)
    go("c", "03", True)
    assert _outcomes(db, ScanView.load(db, "c"), {HOST: {"ticket_state": "closed"}}, [HOST]) == {HOST: None}
    go("d", "04", False, found=True)
    row = db.one("SELECT first_seen, status FROM findings WHERE scan_id = 'd'")
    assert row["first_seen"].startswith("2026-01") and row["status"] == "false_positive"


def test_findings_back_from_a_moved_host_are_not_new(db):      # #398
    for sid, month, theirs in (("a", "01", False), ("b", "02", True), ("c", "03", False)):
        scan(db, sid, month, "done", found=not theirs)
        with db.tx():
            _upsert_asset(db, sid, HOST, third_party=theirs)
        stamp_first_seen(db, sid)
    ch = compute_changes(db, "c", "b")["findings"]
    assert ch["new"] == [] and [f["title"] for f in ch["seen_before"]] == [TITLE]


@pytest.mark.parametrize("tool,efile,kept", [("testssl", None, True), ("zap", None, True), ("tlsx", None, True), ("intel-cve", None, False),
                                             ("baddns-live", None, False), ("bbot:nuclei", "bbot/light/output.json", True),
                                             ("bbot:baddns", "bbot/dnsonly/output.json", False), ("bbot:http", "bbot/dnsonly/output.json", False)])
def test_clearing_a_stage_keeps_what_it_found_on_a_host_that_has_since_moved(db, tool, efile, kept):      # #398
    scan(db, "a", "01", None)
    with db.tx():
        _upsert_asset(db, "a", HOST, third_party=True)
        _upsert_asset(db, "a", "b.acme.com")
    for host in (HOST, "b.acme.com"):
        fmod.record(db, "a", "web", "high", "Problem", host, tool, efile=efile)
    fmod.record(db, "a", "web", "high", "Shared", [HOST, "b.acme.com"], tool, efile=efile)      # still partly ours: replaced
    with db.tx():
        if tool.startswith("bbot:"):
            _clear_prefix(db, "a", "bbot:")
        else:
            _clear(db, "a", tool)
    assert [f["hosts"] for f in fmod.load(db, "a")] == ([[HOST]] if kept else [])


def _theirs_scan(db, sid, month, theirs, tool="webfiles", found=True, efile=None):
    scan(db, sid, month, "done")
    with db.tx():
        _upsert_asset(db, sid, HOST, third_party=theirs)
    if found:
        fmod.record(db, sid, "exposure", "high", TITLE, HOST, tool, efile=efile)
    stamp_first_seen(db, sid)


def test_a_finding_kept_on_a_host_already_third_party_in_that_scan_is_not_fixed(db):      # #398
    """A re-run or resume kept it there, so the host is third_party in both scans."""
    _theirs_scan(db, "a", "01", True)
    _theirs_scan(db, "b", "02", True, found=False)
    ch = compute_changes(db, "b", "a")["findings"]
    assert ch["resolved"] == [] and [f["title"] for f in ch["not_checked"]] == [TITLE]
    assert scan_history(db, dict(scan_row(db, "b")))[-1]["fixed"] == 0
    assert _outcomes(db, ScanView.load(db, "b"), {HOST: {"ticket_state": "closed"}}, [HOST]) == {HOST: None}


def test_it_keeps_its_date_and_verdict_when_the_host_comes_back(db):      # #398
    _theirs_scan(db, "a", "01", True)
    db.run("UPDATE findings SET status = 'false_positive' WHERE scan_id = 'a'")
    _theirs_scan(db, "b", "02", True, found=False)
    _theirs_scan(db, "c", "03", False)
    row = db.one("SELECT first_seen, status FROM findings WHERE scan_id = 'c'")
    assert row["first_seen"].startswith("2026-01") and row["status"] == "false_positive"


@pytest.mark.parametrize("tool,efile", [("urlscan", None), ("internetdb", None), ("bbot:http", "bbot/dnsonly/output.json")])
def test_what_still_looks_at_a_third_partys_host_can_see_a_fix_there(db, tool, efile):
    _theirs_scan(db, "a", "01", True, tool=tool, efile=efile)
    _theirs_scan(db, "b", "02", True, found=False)
    for stage in ("urlscan", "ports", "bbot_light"):
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES ('b', ?, 'done')", stage)
    ch = compute_changes(db, "b", "a")["findings"]
    assert len(ch["resolved"]) == 1 and ch["not_checked"] == []


@pytest.mark.parametrize("stage,tool,evidence,unanswered,kept", [
    ("agent_probe", "agent-probe", None, [HOST], True), ("agent_probe", "agent-probe", None, ["b.acme.com"], False),
    ("service_auth", "service-auth", "192.0.2.1:6379 auth_required: no", ["192.0.2.1:6379"], True),
    ("service_auth", "service-auth", "192.0.2.1:6379 auth_required: no", ["192.0.2.1:9200"], False)])
def test_a_probe_that_got_no_answer_in_a_later_scan_checked_nothing(db, stage, tool, evidence, unanswered, kept):      # #455
    scan(db, "a", "01", None)
    fmod.record(db, "a", "exposure", "high", "Open", HOST, tool, evidence)
    scan(db, "b", "02", None)
    for sid, summary in (("a", {}), ("b", {"no_answer": unanswered})):
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, 'done', ?)", sid, stage, json.dumps(summary))
    ch = compute_changes(db, "b", "a")["findings"]
    assert len(ch["not_checked"]) == kept and len(ch["resolved"]) == (not kept)


# ---- #517: each one says why -------------------------------------------------------------------

def _why(db, sid="b", against="a"):
    return [(f["reason"], f["why"]) for f in compute_changes(db, sid, against)["findings"]["not_checked"]]


def _two(db, tool, stage, summary, status="done", evidence=None, efile=None, title="Problem", theirs=False):
    """A finding, then a scan where its stage had `status` and `summary` and didn't report it."""
    for sid, month in (("a", "01"), ("b", "02")):
        scan(db, sid, month, None)
        later = sid == "b"
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, ?, ?, ?)", sid, stage, status if later else "done", json.dumps(summary if later else {}))
        with db.tx():
            _upsert_asset(db, sid, HOST, third_party=theirs and later)
    fmod.record(db, "a", "web", "high", title, HOST, tool, evidence, efile=efile)


@NOT_RUN
def test_the_reason_is_a_stage_that_did_not_finish(db, status):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", status)
    assert _why(db) == [("not_finished", NOT_CHECKED["not_finished"])]


@pytest.mark.parametrize("reason,args", [
    ("no_answer", dict(tool="agent-probe", stage="agent_probe", summary={"no_answer": [HOST]})),
    ("no_answer", dict(tool="webfiles", stage="webfiles", summary={"no_answer_titles": [f"{HOST} {TITLE}"]}, title=TITLE)),
    ("no_answer", dict(tool="agent-probe", stage="agent_probe", summary={"no_answer": [HOST]}, theirs=True)),
    ("broke_off", dict(tool="bbot:nuclei", stage="bbot_light", summary={"partial_passes": ["light"]}, efile="bbot/light/output.json")),
    ("third_party", dict(tool="webfiles", stage="webfiles", summary={}, theirs=True)),
    ("left_out", dict(tool="zap", stage="zap", summary={"not_crawled": [HOST]})),
    ("left_out", dict(tool="internetdb", stage="ports", summary={"not_targeted": ["ip:192.0.2.1"]}, evidence="192.0.2.1:22")),
    ("not_finished", dict(tool="webfiles", stage="webfiles", summary={}, status="failed", theirs=True)),
])
def test_the_reason_says_what_kept_the_scan_from_looking(db, reason, args):
    _two(db, **args)
    assert _why(db) == [(reason, NOT_CHECKED[reason])]


def test_the_reason_never_quotes_the_scanned_host(db):
    """Its words are fixed: a title or host is tool output, and stays in its own field."""
    evil = "<img src=x onerror=alert(1)>"
    scan(db, "a", "01", "done")
    fmod.record(db, "a", "exposure", "high", evil, HOST, "webfiles")
    scan(db, "b", "02", "failed")
    [f] = compute_changes(db, "b", "a")["findings"]["not_checked"]
    assert f["title"] == evil and f["why"] in NOT_CHECKED.values()


def test_the_summary_counts_the_same_reasons_as_the_list(db):
    _two(db, "agent-probe", "agent_probe", {"no_answer": [HOST]})
    fmod.record(db, "a", "exposure", "high", TITLE, HOST, "webfiles")
    ch = compute_changes(db, "b", "a")
    assert sorted(f["reason"] for f in ch["findings"]["not_checked"]) == ["no_answer", "not_finished"]
    assert sum(line.startswith("1 earlier finding wasn't checked") for line in ch["headline"]) == 2


def test_a_duplicate_the_scan_did_look_for_does_not_hide_the_reason(db):
    """Two findings on one key, one IP each: only the less severe one's lookup was left out."""
    def on(ip, sev):
        return {"source_tool": "censys", "evidence_file": "services/censys.json", "evidence_ref": f"{ip}:6379", "hosts": [HOST],
                "host": HOST, "severity": sev, "title": "Redis", "area": "services", "fixed_by": "none", "fingerprint": None}
    before = [(on("192.0.2.1", "high"), "k"), (on("192.0.2.2", "low"), "k")]
    _, [(f, why)] = gone_since(before, set(), [], {"ports": "done"}, {("ports", "censys:192.0.2.2")})
    assert (f["severity"], why) == ("high", "left_out")


def test_a_censys_port_needs_the_ports_stage_too(db):
    """Only the ports stage asks Censys, so the later check's own success doesn't cover a port Censys listed (#406)."""
    f = {"source_tool": "service-auth", "evidence_file": None, "evidence_ref": f"{CENSYS_MARK}192.0.2.1) 192.0.2.1:6379 auth_required: no", "hosts": [HOST],
         "host": HOST, "severity": "high", "title": "Redis", "area": "services", "fixed_by": "none", "fingerprint": None}
    assert why_not_checked(f, {"service_auth": "done", "ports": "failed"}) == "not_finished"
    assert why_not_checked(f, {"service_auth": "done", "ports": "done"}) is None


def test_the_reason_can_come_from_an_older_scans_copy(db):
    """The scan before saw the port on one IP; an older scan saw it on another, which this scan left out (#453)."""
    def on(ip):
        return {"source_tool": "censys", "evidence_file": "services/censys.json", "evidence_ref": f"{ip}:6379", "hosts": [HOST],
                "host": HOST, "severity": "high", "title": "Redis", "area": "services", "fixed_by": "none", "fingerprint": None}
    before = on("192.0.2.1")
    older = [{**on("192.0.2.2"), "moved": {("ports", "censys:192.0.2.2")}}]
    _, [(f, why)] = gone_since([(before, finding_keys(before)[0])], set(), [], {"ports": "done"}, set(), older=older)
    assert (f["evidence_ref"], why) == ("192.0.2.1:6379", "left_out")


def test_a_top_priority_one_is_marked(db):
    """The queue puts it in front of people although no scan has seen it since (#517)."""
    scan(db, "a", "01", "done")
    fmod.record(db, "a", "exposure", "high", "Exposed environment file", HOST, "webfiles")
    fmod.record(db, "a", "exposure", "low", "Directory listing", HOST, "webfiles")
    scan(db, "b", "02", "failed")
    rows = {f["title"]: f["top_priority"] for f in compute_changes(db, "b", "a")["findings"]["not_checked"]}
    by_rule = {f["title"]: fmod.top_priority(dict(f)) for f in db.all("SELECT * FROM findings WHERE scan_id = 'a'")}
    assert rows == by_rule and set(rows.values()) == {True, False}


# ---- #542: unchecked by two scans in a row -----------------------------------------------------

def _unchecked(db, sid, against):
    return [(f["title"], f["last_seen"][:7]) for f in compute_changes(db, sid, against)["findings"]["not_checked"]]


def _scope(db, sid, value, decision="included", kind="subdomain", decided_at=None):
    db.run("INSERT INTO scope_items (scan_id, value, kind, decision, decided_at) VALUES (?, ?, ?, ?, ?)", sid, value, kind, decision, decided_at)


@NOT_RUN
def test_it_stays_listed_for_as_long_as_no_scan_looks(db, status):
    scan(db, "a", "01", "done", found=True)
    for sid, month, before in (("b", "02", "a"), ("c", "03", "b"), ("d", "04", "c")):
        scan(db, sid, month, status)
        ch = compute_changes(db, sid, before)
        [f] = ch["findings"]["not_checked"]
        assert (f["title"], f["reason"], f["why"], f["last_seen"][:7]) == (TITLE, "not_finished", NOT_CHECKED["not_finished"], "2026-01"), sid
        assert f["top_priority"] == fmod.top_priority(dict(db.one("SELECT * FROM findings WHERE scan_id = 'a'")))
        assert ch["findings"]["resolved"] == [] and any("1 earlier finding wasn't checked" in line for line in ch["headline"])
    assert [h["fixed"] for h in scan_history(db, dict(scan_row(db, "d")))] == [0, 0, 0, 0]


@pytest.mark.parametrize("found", [False, True])
def test_it_leaves_the_list_once_a_scan_looks(db, found):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", "skipped")
    scan(db, "c", "03", "done", found=found)
    assert _unchecked(db, "c", "b") == []
    scan(db, "d", "04", "skipped")
    scan(db, "e", "05", "skipped")
    assert _unchecked(db, "e", "d") == ([(TITLE, "2026-03")] if found else [])


@pytest.mark.parametrize("who", ["manual", "ticket"])
def test_one_marked_resolved_that_no_scan_has_checked_is_listed(db, who):
    """The mark is a claim the next scan checks. The scan it was made in lists it as resolved; the next one listed it nowhere."""
    scan(db, "z", "01", "done")
    fid = scan(db, "a", "02", "done", found=True)
    db.run("UPDATE findings SET status = 'resolved', resolved_by = ? WHERE id = ?", who, fid)
    scan(db, "b", "03", "skipped")
    scan(db, "c", "04", "skipped")
    first = compute_changes(db, "a", "z")["findings"]
    assert len(first["resolved"]) == 1 and first["not_checked"] == []
    for sid, before in (("b", "a"), ("c", "b")):
        assert _unchecked(db, sid, before) == [(TITLE, "2026-02")] and compute_changes(db, sid, before)["findings"]["resolved"] == []
    scan(db, "d", "05", "done")
    assert _unchecked(db, "d", "c") == []


def test_a_dismissed_one_is_not_listed(db):
    fid = scan(db, "a", "01", "done", found=True)
    db.run("UPDATE findings SET status = 'false_positive' WHERE id = ?", fid)
    scan(db, "b", "02", "skipped")
    scan(db, "c", "03", "skipped")
    assert _unchecked(db, "b", "a") == _unchecked(db, "c", "b") == []


@pytest.mark.parametrize("later,listed", [([(HOST, "included", "subdomain")], True), ([], True), ([(HOST, "excluded", "subdomain")], False),
                                          ([(HOST, "included", "subdomain"), ("acme.com", "included", "exclusion")], False)])
def test_one_on_a_host_that_left_the_scope_is_not_listed(db, later, listed):
    """Someone has to exclude it: a host that is only missing from the target list may be there because discovery failed."""
    for sid, month, status in (("a", "01", "done"), ("b", "02", "skipped"), ("c", "03", "skipped")):
        scan(db, sid, month, status, found=sid == "a")
    _scope(db, "a", HOST)
    _scope(db, "b", HOST)
    for value, decision, kind in later:
        _scope(db, "c", value, decision, kind)
    assert bool(_unchecked(db, "c", "b")) == listed


@pytest.mark.parametrize("decided_at", ["2026-04-01T00:00:00+00:00", None])
def test_one_under_a_related_domain_is_not_listed_once_someone_drops_it(db, decided_at):
    """BBOT can find a host there that was never on the target list itself. Discovery excludes one that looks like a third party's by
    itself, with no decision date: nobody chose that, so it stays."""
    for sid, month, status in (("a", "01", "done"), ("b", "02", "skipped"), ("c", "03", "skipped"), ("d", "04", "skipped")):
        scan(db, sid, month, status)
        _scope(db, sid, "acme.io", *(("excluded", "related", decided_at) if sid == "d" else ("included", "related")))
    fmod.record(db, "a", "exposure", "high", TITLE, "new.acme.io", "webfiles")
    assert len(_unchecked(db, "c", "b")) == 1 and bool(_unchecked(db, "d", "c")) == (decided_at is None)


def test_an_excluded_parent_domain_does_not_empty_the_list(db):
    """Scanning shop.acme.com, with acme.com suggested as related and turned down."""
    for sid, month, status in (("a", "01", "done"), ("b", "02", "skipped"), ("c", "03", "skipped")):
        scan(db, sid, month, status)
        _scope(db, sid, "acme.com", "excluded", kind="related")
        _scope(db, sid, "www.shop.acme.com")
    db.run("UPDATE scans SET root_domain = 'shop.acme.com'")
    for host in ("shop.acme.com", "www.shop.acme.com"):
        fmod.record(db, "a", "exposure", "high", TITLE, host, "webfiles")
    assert len(_unchecked(db, "c", "b")) == 2


def test_comparing_with_a_chosen_scan_starts_from_that_scan(db):
    """What a scan after the chosen one found is that scan's own news; what was already waiting by then is not."""
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", "skipped", other=True)
    scan(db, "c", "03", "skipped")
    db.run("UPDATE stages SET status = 'skipped' WHERE scan_id = 'c' AND stage_key = 'email'")
    assert _unchecked(db, "c", "a") == [(TITLE, "2026-01")]
    assert sorted(_unchecked(db, "c", "b")) == [(TITLE, "2026-01"), ("No DMARC record", "2026-02")]
    assert _unchecked(db, "b", "c") == []      # against a later scan


def test_the_date_is_when_a_scan_in_between_last_saw_it(db):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", "done", found=True)
    scan(db, "c", "03", "skipped")
    assert _unchecked(db, "c", "a") == [(TITLE, "2026-02")]


def test_a_host_gone_to_someone_else_keeps_that_reason(db):
    for sid, month, theirs in (("a", "01", False), ("b", "02", True), ("c", "03", True)):
        _theirs_scan(db, sid, month, theirs, tool="intel-cve", found=sid == "a")
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'intel', 'done')", sid)
    assert _why(db) == _why(db, "c", "b") == [("third_party", NOT_CHECKED["third_party"])]


def test_an_open_ticket_is_still_offered_for_closing(db):
    """An older finding nobody has checked must not change which resolved ones say their ticket can be closed."""
    fid = scan(db, "a", "01", "done", found=True, other=True)
    db.run("UPDATE findings SET status = 'resolved', resolved_by = 'manual' WHERE id = ?", fid)
    _upsert_asset(db, "a", HOST)
    db.run("INSERT INTO triage (scan_id, host, ticket, decided_at) VALUES ('a', ?, 'OPS-1', '')", HOST)
    scan(db, "b", "02", "skipped", other=False)
    _upsert_asset(db, "b", HOST)
    db.run("INSERT INTO triage (scan_id, host, ticket, decided_at) VALUES ('b', ?, 'OPS-1', '')", HOST)
    ch = compute_changes(db, "b", "a")["findings"]
    assert [f["ticket_open"] for f in ch["resolved"]] == [True] and len(ch["not_checked"]) == 1


def test_the_report_and_the_webhook_count_the_same_ones(db):
    scan(db, "a", "01", "done", found=True)
    scan(db, "b", "02", "skipped")
    scan(db, "c", "03", "skipped", other=True)
    db.run("UPDATE findings SET severity = 'high' WHERE scan_id = 'c'")
    want = compute_changes(db, "c", "b")["headline"]
    assert any("1 earlier finding wasn't checked" in line for line in want)
    assert collect(db, "c")["changes"]["headline"] == want and _summary(db, "c")["lines"] == want


def test_a_scan_that_covered_it_though_not_its_stages_other_findings_there_settles_it(db):
    """The DNS pass still covers a host on someone else's servers, where the rest of the stage's checks don't look."""
    for sid, month, theirs, status in (("a", "01", False, "done"), ("b", "02", True, "done"), ("c", "03", True, "failed")):
        scan(db, sid, month, None)
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'bbot_light', ?)", sid, status)
        with db.tx():
            _upsert_asset(db, sid, HOST, third_party=theirs)
    fmod.record(db, "a", "exposure", "high", "Dangling CNAME", HOST, "bbot:baddns", efile="bbot/dnsonly/output.json")
    fmod.record(db, "a", "exposure", "high", "Open panel", HOST, "bbot:nuclei", efile="bbot/light/output.json")
    assert [t for t, _ in _unchecked(db, "c", "b")] == ["Open panel"]


def _gone(db, tool, sev="low", title="Problem", evidence=None, discovery="done", scoped=True, host=HOST, efile=None):
    """How many are listed by each of the three scans after the one that found it, when they have no record of its host."""
    stage = stage_of_finding({"source_tool": tool, "evidence_file": efile}).key
    for sid, month in (("a", "01"), ("b", "02"), ("c", "03"), ("d", "04")):
        scan(db, sid, month, None)
        first = sid == "a"
        for key, status in {"bbot_light": "done" if first else discovery, stage: "done" if first else "failed"}.items():
            db.run("INSERT OR REPLACE INTO stages (scan_id, stage_key, status) VALUES (?, ?, ?)", sid, key, status)
        if scoped and host != "acme.com":
            _scope(db, sid, host)
    with db.tx():
        _upsert_asset(db, "a", host)
    fmod.record(db, "a", "exposure", sev, title, host, tool, evidence, efile=efile)
    return [len(_unchecked(db, *pair)) for pair in (("b", "a"), ("c", "b"), ("d", "c"))]


def test_a_minor_web_finding_on_a_host_that_is_gone_is_listed_once_as_before(db):      # #504
    assert _gone(db, "webfiles") == [1, 0, 0]


@pytest.mark.parametrize("args", [
    dict(tool="webfiles", discovery="failed"),                    # discovery broke off, so it says nothing about the host
    dict(tool="webfiles", scoped=False),                          # found late, never on the target list: discovery doesn't record it
    dict(tool="webfiles", sev="critical"), dict(tool="webfiles", sev="high"),
    dict(tool="webfiles", title="Exposed environment file"),      # top priority, whatever its severity
    dict(tool="trufflehog", host="acme.com"),                     # a leaked key outlives the domain
    dict(tool="buckets"), dict(tool="service-auth", evidence="192.0.2.1:6379 auth_required: no"), dict(tool="naabu", evidence="192.0.2.1: 22"),
    dict(tool="internetdb", evidence="192.0.2.1:22"), dict(tool="censys", evidence="192.0.2.1:22"), dict(tool="intel-cve", evidence="192.0.2.1"),
    dict(tool="baddns-live"), dict(tool="checkdmarc")], ids=lambda a: "-".join(map(str, a.values())))
def test_what_a_missing_host_record_does_not_settle(db, args):
    assert _gone(db, **args) == [1, 1, 1]


def test_a_host_that_missed_one_scan_stays_listed(db):
    for sid, month, there in (("a", "01", True), ("b", "02", False), ("c", "03", True), ("d", "04", False)):
        scan(db, sid, month, "done" if sid == "a" else "skipped")
        _scope(db, sid, HOST)
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'bbot_light', 'done')", sid)
        if there:
            with db.tx():
                _upsert_asset(db, sid, HOST)
    fmod.record(db, "a", "exposure", "low", "Problem", HOST, "webfiles")
    assert [len(_unchecked(db, *pair)) for pair in (("b", "a"), ("c", "b"), ("d", "c"))] == [1, 1, 1]


def test_two_scans_findings_are_each_judged_from_their_own_scan(db):
    """Found by a, and by b: c looked at b's stage only, on a host that had moved to someone else's servers by then."""
    for sid, month, theirs, ran in (("a", "01", False, "webfiles"), ("b", "02", False, "takeover"), ("c", "03", True, "takeover"), ("d", "04", True, "")):
        scan(db, sid, month, None)
        for stage in ("webfiles", "takeover"):
            db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, ?)", sid, stage, "done" if stage == ran else "skipped")
        with db.tx():
            _upsert_asset(db, sid, HOST, third_party=theirs)
    fmod.record(db, "a", "exposure", "high", TITLE, HOST, "webfiles")
    fmod.record(db, "b", "exposure", "high", "Dangling CNAME", HOST, "baddns-live")
    assert sorted(_unchecked(db, "c", "b")) == [(TITLE, "2026-01")] == _unchecked(db, "d", "c")
    db.run("UPDATE stages SET status = 'skipped' WHERE scan_id = 'c'")
    assert sorted(_unchecked(db, "d", "c")) == [("Dangling CNAME", "2026-02"), (TITLE, "2026-01")]


def test_the_report_agrees_about_a_port_another_address_still_has(db):
    """#453: the scan before saw it on one IP; an older one saw it on another, which Censys wasn't asked about this time."""
    for sid, month, ip, unasked in (("a", "01", "192.0.2.2", []), ("b", "02", "192.0.2.1", ["192.0.2.2"]), ("c", "03", None, ["192.0.2.2"])):
        scan(db, sid, month, None)
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'ports', 'done', ?)", sid, json.dumps({"censys_unasked": unasked}))
        with db.tx():
            _upsert_asset(db, sid, HOST, ips=["192.0.2.1", "192.0.2.2"])
        if ip:
            fmod.record(db, sid, "exposure", "high", "Redis open", HOST, "censys", f"{ip}:6379")
    want = compute_changes(db, "c", "b")
    assert len(want["findings"]["not_checked"]) == 1
    assert collect(db, "c")["changes"] == want
