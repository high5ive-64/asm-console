"""Certificates issued since an earlier scan (#390): what is read from crt.sh, what Changes lists and what the webhook says."""
import asyncio
import json
import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from hypothesis import given, strategies as st

from asm import notifier
from asm import runner as rmod
from asm.db import DB, migrate
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import new_certs as nc
from asm.scan_view import ScanView
from asm.scan_view.model import coverage_gaps
from test_pipeline import AUTH, ready_scan, run_scan_now, tools  # noqa: F401

LE, DIGI = "C=US, O=Let's Encrypt, CN=R11", 'C=US, O="DigiCert, Inc.", CN=DigiCert G2'


def cert(serial, day, issuer=LE, names="www.acme.com", logged=None):
    return {"id": 1, "serial_number": serial, "issuer_name": issuer, "name_value": names, "common_name": names.split("\n")[0],
            "not_before": f"{day}T00:00:00", "not_after": "2027-12-31T00:00:00", "entry_timestamp": logged or f"{day}T01:00:00.123"}


class Scans:
    """Scans of acme.com, one after another, each running the real stage against made-up crt.sh answers."""

    def __init__(self, tmp_path, monkeypatch):
        migrate(tmp_path / "asm.db")
        self.tmp, self.patch, self.db = tmp_path, monkeypatch, DB(tmp_path / "asm.db")
        monkeypatch.setattr(nc, "_pause", 0)

    def scan(self, day, answers, roots=("acme.com",), exclusions=(), sid=None, fetch=None, minutes=20, ran=None):
        """answers: query -> rows or (status, body); "*" for any other. None: a scan from before this stage."""
        sid = sid or f"s-{day}"
        self.db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
                    sid, f"{day}T10:00:00+00:00", f"{day}T11:00:00+00:00")
        self.db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
        asked = []

        def answer(url, ua):
            q = url.split("q=")[1].split("&")[0]
            asked.append(q)
            a = answers.get(q, answers.get("*", (200, "[]")))
            return a if isinstance(a, tuple) else (200, json.dumps(a))
        self.patch.setattr(nc, "_fetch", fetch or answer)
        self.patch.setattr(nc, "_now", lambda: datetime.fromisoformat(f"{ran or day}T10:05:00+00:00"))
        runner = self.runner = rmod.Runner(self.tmp / "asm.db", sid, self.tmp, [])
        c = SimpleNamespace(scan_id=sid, runner=runner, roots=list(roots), exclusions=list(exclusions), settings=SimpleNamespace(user_agent="test"),
                            first=lambda stage, items, limit, what: items[:limit], db=lambda: DB(self.tmp / "asm.db"), timeout=lambda stage, default: minutes * 60)
        summary = error = None
        if answers is not None:
            try:
                summary = asyncio.run(self.stage(c))
            except StageSkip as exc:
                error = exc
            self.db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'new_certs', ?, ?)", sid, "done" if summary else "skipped",
                        json.dumps(summary or {"reason": str(error)}))
        return SimpleNamespace(id=sid, summary=summary, error=error, asked=asked)

    async def stage(self, c):
        try:
            return await nc.st_new_certs(c)
        finally:
            self.ended = time.monotonic()        # asyncio.run then waits for the fetch's thread

    def changes(self, new, old):
        return ScanView.load(self.db, new.id).changes(ScanView.load(self.db, old.id))

    def message(self, scan):
        return notifier._summary(self.db, scan.id)


@pytest.fixture
def scans(tmp_path, monkeypatch):
    s = Scans(tmp_path, monkeypatch)
    yield s
    s.db.close()


@pytest.fixture
def run(scans):
    n = iter(range(100))
    return lambda answers, **kw: scans.scan("2026-12-23", answers, sid=f"r{next(n)}", **kw)


def test_the_name_and_everything_under_it_are_asked_about_and_recent_ones_kept(run):
    r = run({"acme.com": [cert("01", "2020-01-01")], "%25.acme.com": [cert("02", "2026-12-20", names="*.acme.com\nvpn.acme.com"), cert("01", "2020-01-01")]})
    assert r.asked == ["acme.com", "%25.acme.com"]
    [c] = r.summary["recent"]
    assert (c["domain"], c["serial"], c["issuer"], c["logged"], c["names"]) == ("acme.com", "02", "Let's Encrypt", "2026-12-20T01:00:00", ["*.acme.com", "vpn.acme.com"])
    assert {k: r.summary[k] for k in ("domains", "checked", "certificates", "last_90_days", "not_checked", "not_listed")} == {
        "domains": 1, "checked": 1, "certificates": 2, "last_90_days": 1, "not_checked": 0, "not_listed": 0}


def test_a_precertificate_and_its_certificate_count_once(run):
    r = run({"acme.com": [cert("02", "2026-12-20", logged="2026-12-21T09:00:00"), cert("02", "2026-12-20")]})
    assert [c["logged"] for c in r.summary["recent"]] == ["2026-12-20T01:00:00"]


def test_other_peoples_names_and_excluded_ones_are_left_out(run):
    r = run({"acme.com": [cert("02", "2026-12-20", names="shop.acme.com\nother.example\nhr.acme.com\nacme.com.evil.example"), cert("03", "2026-12-20", names="hr.acme.com")]},
            exclusions=("hr.acme.com",))
    assert [c["names"] for c in r.summary["recent"]] == [["shop.acme.com"]]


@pytest.mark.parametrize("bad", [(404, ""), (429, ""), (None, ""), (200, "<html>"), (200, "{}")])
def test_no_clear_answer_is_never_called_nothing_new(run, bad):
    r = run({"*": bad})
    assert isinstance(r.error, StageSkip) and "crt.sh" in str(r.error)
    r = run({"acme.com": [cert("02", "2026-12-20")], "%25.acme.com": bad, "acme.net": [], "%25.acme.net": []}, roots=("acme.com", "acme.net"))
    assert (r.summary["checked"], r.summary["not_checked"]) == (1, 1) and r.summary["recent"] == []       # half an answer could make an issuer look new


def test_it_stops_asking_when_crt_sh_is_down(run):
    r = run({"*": (None, "")}, roots=[f"a{i}.com" for i in range(10)])
    assert isinstance(r.error, StageSkip) and len(r.asked) == nc.GIVE_UP_AFTER * nc.TRIES


def test_the_gap_says_which_part_is_missing():
    def row(status, **summary):
        return {"new_certs": {"status": status, "summary": json.dumps(summary)}}
    assert coverage_gaps(row("done", not_checked=0)) == [] == coverage_gaps(row("skipped", reason="turned off in options"))
    assert coverage_gaps(row("done", not_checked=2)) == ["new certificates for 2 root domains (crt.sh didn't answer in time)"]
    assert coverage_gaps(row("skipped", reason=nc.NO_ANSWER)) == ["new certificates (crt.sh didn't answer)"]


@given(st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=20), lambda x: st.lists(x, max_size=4) | st.dictionaries(
    st.sampled_from(["serial_number", "issuer_name", "name_value", "not_before", "entry_timestamp"]) | st.text(max_size=5), x, max_size=5), max_leaves=20))
def test_reading_never_raises_and_keeps_only_your_names(data):
    for c in nc.read("acme.com", [data] if not isinstance(data, list) else data, []).values():
        assert c["names"] and all(n.removeprefix("*.") == "acme.com" or n.endswith(".acme.com") for n in c["names"])


# ---- between scans ----

OLD = [cert("01", "2020-01-01")]
RENEWED, STRANGE = cert("02", "2026-12-10"), cert("03", "2026-12-03", DIGI, "login.acme.com")


def test_a_renewal_is_listed_but_sends_nothing(scans):
    a, b = scans.scan("2026-12-01", {"acme.com": OLD}), scans.scan("2026-12-20", {"acme.com": [*OLD, RENEWED]})
    ch = scans.changes(b, a)
    assert [(c["serial"], c["new_issuer"]) for c in ch["certs"]] == [("02", False)] and scans.message(b) is None
    assert "1 new certificate issued." in ch["headline"]


def test_an_issuer_not_used_before_sends_the_webhook_once(scans):
    a, b = scans.scan("2026-12-01", {"acme.com": OLD}), scans.scan("2026-12-08", {"acme.com": [*OLD, STRANGE]})
    c = scans.scan("2026-12-20", {"acme.com": [*OLD, STRANGE, cert("04", "2026-12-15", DIGI)]})        # the same issuer again
    ch = scans.changes(b, a)
    assert ch["certs"][0]["new_issuer"] and "1 new certificate issued, 1 by an issuer not seen before for that domain." in ch["headline"]
    m = scans.message(b)
    assert m["new_issuers"] == [{"issuer": "DigiCert, Inc.", "domain": "acme.com", "names": ["login.acme.com"]}]
    assert "Certificate from an issuer not seen before: login.acme.com (DigiCert, Inc.)" in notifier._text(m)
    assert scans.message(c) is None and [x["serial"] for x in scans.changes(c, b)["certs"]] == ["04"]
    assert [x["new_issuer"] for x in scans.changes(c, a)["certs"]] == [True, True]                     # against the first scan it is new


@pytest.mark.parametrize("down", [{"*": (429, "")}, {"acme.net": OLD}])
def test_a_scan_crt_sh_did_not_answer_hides_nothing_from_the_next_one(scans, down):
    """It often doesn't. The second case answers for another domain only."""
    roots = ("acme.com", "acme.net")
    scans.scan("2026-12-01", {"acme.com": OLD}, roots=roots)
    b = scans.scan("2026-12-08", {"acme.com": (None, ""), **down}, roots=roots)
    c = scans.scan("2026-12-15", {"acme.com": [*OLD, STRANGE]}, roots=roots)                           # logged on 3 December
    assert [x["serial"] for x in scans.changes(c, b)["certs"]] == ["03"] and scans.message(c)["new_issuers"]
    assert any("weren't checked" in h for h in scans.changes(b, scans.scan("2026-11-01", None))["headline"])


def test_one_the_log_was_slow_to_show_is_not_missed_or_repeated(scans):
    slow = cert("05", "2026-11-20", DIGI)
    a, b = scans.scan("2026-12-01", {"acme.com": OLD}), scans.scan("2026-12-20", {"acme.com": [*OLD, slow]})
    c = scans.scan("2026-12-22", {"acme.com": [*OLD, slow]})
    assert [x["serial"] for x in scans.changes(b, a)["certs"]] == ["05"] and scans.changes(c, b)["certs"] == []


def test_the_first_scan_with_this_stage_goes_by_the_log_dates(scans):
    a = scans.scan("2026-12-01", None)
    b = scans.scan("2026-12-20", {"acme.com": [*OLD, cert("06", "2026-11-20"), RENEWED]})
    assert [x["serial"] for x in scans.changes(b, a)["certs"]] == ["02"]


def test_running_the_new_stage_on_an_older_scan_does_not_repeat_it_later(scans):
    a = scans.scan("2026-11-20", None)
    b = scans.scan("2026-12-01", {"acme.com": [*OLD, STRANGE]}, ran="2026-12-20")                      # logged on 3 December
    c = scans.scan("2026-12-22", {"acme.com": [*OLD, STRANGE]})
    assert [x["serial"] for x in scans.changes(b, a)["certs"]] == ["03"]
    assert scans.changes(c, b)["certs"] == [] and scans.message(c) is None


def test_a_slow_new_issuer_is_not_missed_on_a_busy_domain(scans):
    busy = [cert(f"{n:x}", "2026-11-25") for n in range(100, 100 + nc.MAX_PER_DOMAIN + 5)]
    scans.scan("2026-12-01", {"acme.com": [*OLD, *busy]})
    b = scans.scan("2026-12-20", {"acme.com": [*OLD, *busy, cert("0a", "2026-11-20", DIGI)]})
    assert [x["issuer"] for x in scans.message(b)["new_issuers"]] == ["DigiCert, Inc."]


def test_one_short_answer_does_not_make_everything_new_again(scans):
    scans.scan("2026-12-05", {"acme.com": [*OLD, STRANGE]})
    b = scans.scan("2026-12-08", {"acme.com": []})
    c = scans.scan("2026-12-20", {"acme.com": [*OLD, STRANGE]})
    assert scans.changes(c, b)["certs"] == [] and scans.message(c) is None


def test_a_busy_domain_does_not_push_out_a_new_issuer_or_another_domain(scans):
    busy = [cert(f"{n:x}", "2026-12-12") for n in range(100, 100 + nc.MAX_PER_DOMAIN + 5)]
    a = scans.scan("2026-12-01", {"acme.com": OLD, "acme.net": []}, roots=("acme.com", "acme.net"))
    answers = {"acme.com": [*OLD, *busy, STRANGE], "acme.net": [cert("07", "2026-12-02", names="www.acme.net")]}
    b = scans.scan("2026-12-20", answers, roots=("acme.com", "acme.net"))
    ch = scans.changes(b, a)
    assert {"03", "07"} <= {x["serial"] for x in ch["certs"]} and b.summary["not_listed"] == 6
    assert any("6 more in the last 90 days aren't listed" in h for h in ch["headline"])
    c = scans.scan("2026-12-22", {**answers, "acme.com": [*OLD, *busy[6:], STRANGE]}, roots=("acme.com", "acme.net"))
    assert scans.changes(c, b)["certs"] == []                                                          # the ones left out before aren't new now


def test_one_certificate_for_two_of_your_domains_is_listed_once(scans):
    both = cert("08", "2026-12-12", names="www.acme.com\nwww.acme.net")
    a = scans.scan("2026-12-01", {}, roots=("acme.com", "acme.net"))
    b = scans.scan("2026-12-20", {"acme.com": [both], "acme.net": [both]}, roots=("acme.com", "acme.net"))
    [c] = scans.changes(b, a)["certs"]
    assert c["names"] == ["www.acme.com", "www.acme.net"]


def test_an_issuers_name_cannot_add_a_mention_or_a_link_to_the_message(scans):
    scans.scan("2026-12-01", {"acme.com": OLD})
    b = scans.scan("2026-12-20", {"acme.com": [*OLD, cert("09", "2026-12-12", "O=<!channel> & co")]})
    assert "&lt;!channel&gt; &amp; co" in notifier._text(scans.message(b))


def test_cancelling_does_not_wait_for_a_slow_answer(scans):
    def slow(url, ua):
        scans.runner.cancelled = True
        time.sleep(3)
        return 200, "[]"
    began = time.monotonic()
    with pytest.raises(rmod.StageCancelled):
        scans.scan("2026-12-20", {}, fetch=slow)
    assert scans.ended - began < 2


def test_the_stage_stops_at_its_time_limit(run):
    r = run({}, roots=("acme.com", "acme.net"), minutes=0)
    assert isinstance(r.error, StageSkip) and r.asked == []


def test_a_whole_scan_keeps_what_it_found(authed, tools, monkeypatch):
    """Through run_scan, where the list has to survive the log line, and out to the page that polls, which doesn't need it."""
    from asm.app import state
    monkeypatch.setattr(nc, "_fetch", lambda url, ua: (200, json.dumps([cert("02", datetime.now(UTC).date().isoformat())])))
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["new_certs"]}, headers=h)
    run_scan_now(client, sid)
    st = next(s for s in client.get(f"/api/scans/{sid}/stages").json()["stages"] if s["key"] == "new_certs")
    assert (st["status"], st["summary"].get("last_90_days")) == ("done", 1) and "recent" not in st["summary"]
    db = state.db()
    kept = json.loads(db.one("SELECT summary FROM stages WHERE scan_id = ? AND stage_key = 'new_certs'", sid)["summary"])
    db.close()
    assert [c["serial"] for c in kept["recent"]] == ["02"]
