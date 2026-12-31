"""A finding a person marked verified stays verified at the next scan, until the version seen changes (#515)."""
import json

import pytest

from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_view import build_findings_view, compute_changes, stamp_first_seen
from asm.scan_view.age import stage_of_finding

HOST, IP = "www.acme.com", "192.0.2.1"
STAGE = stage_of_finding({"source_tool": "internetdb", "evidence_file": None}).key
CVE = "Known-exploited vulnerability reported: CVE-2021-41773"
PAGE = "Known-exploited vulnerability for apache http_server {}: CVE-2021-41773"
VERIFIED = ("verified", "checked by Ana", "2026-01-02T09:00:00+00:00")
OPEN = ("observation", None, None)


@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    d.tmp = tmp_path
    yield d
    d.close()


def scan(db, n, title=CVE, *, ip=IP, cpes=(), products=(), found=True, root="acme.com", **facts):
    """Scan number n with one CVE finding, where the lookup of `ip` read these versions. Not yet stamped."""
    sid = f"s{n}"
    run = db.tmp / "runs" / sid
    (run / "intel").mkdir(parents=True)
    (run / "intel" / "cves.json").write_text(json.dumps({ip: {"hosts": [HOST], "cpes": list(cpes), "products": list(products)}, "by_host": {}}))
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, ?, 'completed', ?, ?, ?)",
           sid, root, f"2026-0{n}-01T00:00:00+00:00", f"2026-0{n}-01T01:00:00+00:00", str(run))
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'intel', 'done')", sid)
    if found:
        return record(db, sid, title, ip, **facts)


def record(db, sid, title=CVE, ip=IP, **facts):
    return fmod.record(db, sid, "vulns", "high", title, HOST, "intel-cve", f"{ip} · Apache", kev=True, confidence="unconfirmed", **facts)


def mark(db, fid, status="verified"):
    db.run("UPDATE findings SET status = ?, note = ?, status_at = ? WHERE id = ?", status, *VERIFIED[1:], fid)


def verdict(db, fid):
    return tuple(db.one("SELECT status, note, status_at FROM findings WHERE id = ?", fid))


def rescan(db, before, after, status="verified"):
    """The verdict on a finding marked `status` in a scan with `before`, once a scan with `after` has it too."""
    mark(db, scan(db, 1, **before), status)
    fid = scan(db, 2, **after)
    stamp_first_seen(db, "s2")
    return verdict(db, fid)


def cpe(version):
    return f"cpe:/a:apache:http_server:{version}"


def test_it_carries_with_its_note_and_date_and_scores_the_same(db):
    same = {"cpes": [cpe("2.4.49")]}
    assert rescan(db, same, same) == VERIFIED
    score = lambda: [(f["risk"], f["risk_band"]) for f in build_findings_view(db, "s2")["findings"]]  # noqa: E731
    carried = score()
    db.run("UPDATE findings SET status = 'observation'")
    assert carried == score()
    ch = compute_changes(db, "s2", "s1")["findings"]
    assert ch["new"] == ch["resolved"] == ch["changed"] == []


@pytest.mark.parametrize("before, after", [
    ({"cpes": [cpe("2.4.49")]}, {"cpes": [cpe("2.4.50")]}),
    ({"cpes": ["cpe:/a:openbsd:openssh:8.2:p1"]}, {"cpes": ["cpe:/a:openbsd:openssh:8.2:p2"]}),
    ({"products": ["OpenSSH 8.2p1 Ubuntu 4ubuntu0.1"]}, {"products": ["OpenSSH 8.2p1 Ubuntu 4ubuntu0.2"]}),
    ({"cpes": [cpe("2.4.49")]}, {"cpes": [cpe("2.4.50")], "ip": "192.0.2.9"}),                    # the host moved address
    ({"title": PAGE.format("2.4.49"), "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},      # read from a page: it is in the title
     {"title": PAGE.format("2.4.50"), "cpe": "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*"}),
    ({"title": PAGE.format("1.0.2z"), "cpe": "cpe:2.3:a:apache:http_server:1.0.2z:*:*:*:*:*:*:*"},      # the fingerprint drops a last "e"
     {"title": PAGE.format("1.0.2ze"), "cpe": "cpe:2.3:a:apache:http_server:1.0.2ze:*:*:*:*:*:*:*"}),
])
def test_it_opens_again_when_the_version_seen_changes(db, before, after):
    assert rescan(db, before, after) == OPEN


@pytest.mark.parametrize("before, after", [
    ({}, {}),
    ({"cpes": [cpe("2.4.49")]}, {}),                                                               # a lost reading is not a change
    ({"cpes": [cpe("2.4.49")]}, {"cpes": ["cpe:/a:apache:http_server"]}),
    ({"cpes": [cpe("2.4.49"), cpe("2.4.50")]}, {"cpes": [cpe("2.4.50")]}),
    ({}, {"cpes": [cpe("2.4.49")]}),                                                               # nor is a first one
    ({"cpes": [cpe("2.4.49")]}, {"cpes": [cpe("2.4.49"), "cpe:/a:openbsd:openssh:8.2"]}),            # nor another product
])
def test_it_stays_verified_without_two_versions_to_compare(db, before, after):
    assert rescan(db, before, after) == VERIFIED


def test_a_finding_that_is_not_a_cve_ignores_the_versions_read(db):
    for n in (1, 2):
        scan(db, n, found=False, cpes=[cpe(f"2.4.{n}")])
        fid = fmod.record(db, f"s{n}", "email", "medium", "No DMARC record", HOST, "checkdmarc")
        if n == 1:
            mark(db, fid)
    stamp_first_seen(db, "s2")
    assert verdict(db, fid) == VERIFIED


def test_a_version_missed_once_is_compared_with_the_last_one_read(db):
    assert rescan(db, {"cpes": [cpe("2.4.49")]}, {}) == VERIFIED
    fid = scan(db, 3, cpes=[cpe("2.4.50")])
    stamp_first_seen(db, "s3")
    assert verdict(db, fid) == OPEN


@pytest.mark.parametrize("sid", ["s1", "s2"])
@pytest.mark.parametrize("text", ["[", "[]", "3", "null", json.dumps({IP: "x"}), json.dumps({IP: None}), json.dumps({IP: {"cpes": 5}}),
                                  json.dumps({IP: {"cpes": [None, 4, {}], "products": 7}}), None, "no folder"])
def test_run_files_that_cannot_be_read_count_as_no_version(db, sid, text):
    mark(db, scan(db, 1, cpes=[cpe("2.4.49")]))
    fid = scan(db, 2, cpes=[cpe("2.4.50")])
    file = db.tmp / "runs" / sid / "intel" / "cves.json"
    if text in (None, "no folder"):
        file.unlink()
    else:
        file.write_text(text)
    if text == "no folder":
        file.parent.rmdir()
        file.parent.parent.rmdir()
    stamp_first_seen(db, "s2")
    assert verdict(db, fid) == VERIFIED


def test_run_folders_are_found_after_the_data_folder_moved(db):
    mark(db, scan(db, 1, cpes=[cpe("2.4.49")]))
    fid = scan(db, 2, cpes=[cpe("2.4.50")])
    db.run("UPDATE scans SET run_dir = '/old/data/runs/' || id")
    stamp_first_seen(db, "s2")
    assert verdict(db, fid) == OPEN


def test_a_change_first_read_by_a_scan_that_did_not_report_the_cve_still_opens_it(db):
    mark(db, scan(db, 1, cpes=[cpe("2.4.49")]))
    scan(db, 2, cpes=[cpe("2.4.50")], found=False)      # EPSS was down: the lookup worked, the CVE isn't a finding of its own
    db.run("UPDATE stages SET summary = ? WHERE scan_id = 's2'", json.dumps({"not_targeted": [f"ip:{IP}"]}))
    stamp_first_seen(db, "s2")
    fid = scan(db, 3, cpes=[cpe("2.4.50")])
    stamp_first_seen(db, "s3")
    assert db.one("SELECT first_seen FROM findings WHERE id = ?", fid)["first_seen"].startswith("2026-01")      # it was matched
    assert verdict(db, fid) == OPEN


def test_another_targets_scan_is_not_compared(db):
    mark(db, scan(db, 1))
    scan(db, 2, cpes=[cpe("2.4.49")], root="other.example")
    fid = scan(db, 3, cpes=[cpe("2.4.50")])
    stamp_first_seen(db, "s3")
    assert verdict(db, fid) == VERIFIED


@pytest.mark.parametrize("cves, want", [(["CVE-2020-1", "CVE-2020-2"], VERIFIED), (["CVE-2020-1"], VERIFIED),
                                        (["CVE-2020-1", "CVE-2020-2", "CVE-2020-3"], OPEN), (["CVE-2020-1", "CVE-2020-3"], OPEN)])
def test_a_roll_up_opens_again_when_it_names_another_cve(db, cves, want):
    title = "{} CVEs suggested by service banners (low exploit likelihood)"
    assert rescan(db, {"title": title.format(2), "cves": ["CVE-2020-1", "CVE-2020-2"]}, {"title": title.format(len(cves)), "cves": cves}) == want


@pytest.mark.parametrize("status, note", [("verified", "typed today"), ("false_positive", VERIFIED[1])])
def test_a_note_typed_on_this_scan_outlasts_a_carried_verified_note(db, status, note):
    mark(db, scan(db, 1), status)
    fid = scan(db, 2)
    db.run("UPDATE findings SET note = 'typed today' WHERE id = ?", fid)
    stamp_first_seen(db, "s2")
    assert verdict(db, fid) == (status, note, VERIFIED[2])


def test_resolved_then_seen_again_is_still_a_regression(db):
    assert rescan(db, {}, {}, "resolved") == OPEN
    f = db.one("SELECT id, regression FROM findings WHERE scan_id = 's2'")
    assert f["regression"] == 1
    mark(db, f["id"])                          # verified while it is back: both facts stay
    fid = scan(db, 3)
    stamp_first_seen(db, "s3")
    assert verdict(db, fid) == VERIFIED and db.one("SELECT regression FROM findings WHERE id = ?", fid)["regression"] == 1


def test_a_false_positive_carries_whatever_the_version(db):
    assert rescan(db, {"cpes": [cpe("2.4.49")]}, {"cpes": [cpe("2.4.50")]}, "false_positive") == ("false_positive", *VERIFIED[1:])


@pytest.mark.parametrize("status", ["observation", "false_positive", "resolved"])
def test_a_verdict_already_made_on_this_scan_wins(db, status):
    mark(db, scan(db, 1))
    fid = scan(db, 2)
    db.run("UPDATE findings SET status = ?, note = 'today', status_at = '2026-02-01' WHERE id = ?", status, fid)
    stamp_first_seen(db, "s2")
    assert verdict(db, fid) == (status, "today", "2026-02-01")


@pytest.mark.parametrize("first", ["verified", "observation"])
def test_a_copy_nobody_checked_keeps_the_finding_open(db, first):
    """The same CVE on two of a host's addresses shares one key: verifying one says nothing about the other."""
    ids = [scan(db, 1), record(db, "s1", ip="192.0.2.2")]
    mark(db, ids[0 if first == "verified" else 1])
    again = [scan(db, 2), record(db, "s2", ip="192.0.2.2")]
    stamp_first_seen(db, "s2")
    assert [verdict(db, i) for i in again] == [OPEN, OPEN]


def test_each_address_is_compared_with_its_own_last_reading(db):
    """Both copies verified: neither is measured against the other's versions or CVEs."""
    def both(n):
        ids = [scan(db, n, cves=["CVE-2020-1"]), record(db, f"s{n}", ip="192.0.2.2", cves=["CVE-2020-2"])]
        file = db.tmp / "runs" / f"s{n}" / "intel" / "cves.json"
        file.write_text(json.dumps({IP: {"cpes": [cpe("2.4.49")]}, "192.0.2.2": {"cpes": [cpe("2.4.50")]}}))
        return ids
    for fid in both(1):
        mark(db, fid)
    again = both(2)
    stamp_first_seen(db, "s2")
    assert [verdict(db, i) for i in again] == [VERIFIED, VERIFIED]


def test_a_copy_judged_otherwise_does_not_turn_verified(db):
    mark(db, scan(db, 1))
    mark(db, record(db, "s1", ip="192.0.2.2"), "false_positive")
    again = [scan(db, 2), record(db, "s2", ip="192.0.2.2")]
    stamp_first_seen(db, "s2")
    assert [verdict(db, i) for i in again] == [VERIFIED, OPEN]


def test_a_port_judged_otherwise_at_another_address_does_not_turn_verified(db):
    def both(n):
        scan(db, n, found=False)
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, 'done')", f"s{n}", STAGE)
        return [fmod.record(db, f"s{n}", "exposure", "high", "PostgreSQL exposed on port 5432", HOST, "internetdb", f"{ip}:5432")
                for ip in (IP, "192.0.2.2")]
    first, second = both(1)
    mark(db, first)
    mark(db, second, "false_positive")
    again = both(2)
    stamp_first_seen(db, "s2")
    assert [verdict(db, i) for i in again] == [VERIFIED, OPEN]


@pytest.mark.parametrize("kept, want", [([IP, "192.0.2.2"], OPEN), (["192.0.2.2"], VERIFIED)])
def test_a_copy_at_an_added_address_is_not_verified_but_a_move_is(db, kept, want):
    mark(db, scan(db, 1))
    again = [*([scan(db, 2)] if IP in kept else [scan(db, 2, found=False)]), record(db, "s2", ip="192.0.2.2")]
    db.run("INSERT INTO assets (scan_id, host, ips, is_live, tech, tls, ports) VALUES ('s2', ?, ?, 1, '[]', '{}', '[]')", HOST, json.dumps(kept))
    stamp_first_seen(db, "s2")
    assert verdict(db, again[1]) == want
    if IP in kept:
        assert verdict(db, again[0]) == VERIFIED


def test_a_verified_finding_that_goes_away_in_between_still_counts_as_fixed(db):
    mark(db, scan(db, 1))
    mark(db, scan(db, 2))
    scan(db, 3, found=False)
    assert [f["title"] for f in compute_changes(db, "s3", "s1")["findings"]["resolved"]] == [CVE]
