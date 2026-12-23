"""Certificates issued since an earlier scan (#390): what is read from crt.sh, what Changes lists and what the webhook says."""
import asyncio
import json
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

NOW = datetime(2026, 12, 23, tzinfo=UTC)
LE, DIGI = "C=US, O=Let's Encrypt, CN=R11", 'C=US, O="DigiCert, Inc.", CN=DigiCert G2'


def cert(serial, day, issuer=LE, names="www.acme.com", logged=None):
    return {"id": 1, "serial_number": serial, "issuer_name": issuer, "name_value": names, "common_name": names.split("\n")[0],
            "not_before": f"{day}T00:00:00", "not_after": "2027-12-31T00:00:00", "entry_timestamp": logged or f"{day}T01:00:00.123"}


@pytest.fixture
def run(tmp_path, monkeypatch):
    migrate(tmp_path / "asm.db")
    db = DB(tmp_path / "asm.db")
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-12-01', '/tmp')")
    db.close()
    monkeypatch.setattr(nc, "_pause", 0)
    monkeypatch.setattr(nc, "_now", lambda: NOW)

    def go(answers, roots=("acme.com",), exclusions=()):
        asked = []

        def fetch(url, ua):
            q = url.split("q=")[1].split("&")[0]
            asked.append(q)
            a = answers.get(q, answers.get("*", (200, "[]")))
            return a if isinstance(a, tuple) else (200, json.dumps(a))
        monkeypatch.setattr(nc, "_fetch", fetch)
        c = SimpleNamespace(scan_id="s1", runner=rmod.Runner(tmp_path / "asm.db", "s1", tmp_path, []), roots=list(roots), exclusions=list(exclusions),
                            settings=SimpleNamespace(user_agent="test"), first=lambda stage, items, limit, what: items[:limit])
        try:
            return SimpleNamespace(summary=asyncio.run(nc.st_new_certs(c)), error=None, asked=asked)
        except StageSkip as exc:
            return SimpleNamespace(summary=None, error=exc, asked=asked)
    return go


def test_the_name_and_everything_under_it_are_asked_about_and_recent_ones_kept(run):
    r = run({"acme.com": [cert("01", "2020-01-01")], "%25.acme.com": [cert("02", "2026-12-20", names="*.acme.com\nvpn.acme.com"), cert("01", "2020-01-01")]})
    assert r.asked == ["acme.com", "%25.acme.com"]
    assert r.summary == {"domains": 1, "checked": 1, "certificates": 2, "last_90_days": 1, "not_checked": 0, "recent": [
        {"domain": "acme.com", "serial": "02", "issuer": "Let's Encrypt", "issuer_since": "2020-01-01", "logged": "2026-12-20T01:00:00", "names": ["*.acme.com", "vpn.acme.com"]}]}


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
    roots = [f"a{i}.com" for i in range(10)]
    r = run({"*": (None, "")}, roots=roots)
    assert isinstance(r.error, StageSkip) and len(r.asked) == nc.GIVE_UP_AFTER * nc.TRIES


def test_the_gap_says_which_part_is_missing():
    def row(status, **summary):
        return {"new_certs": {"status": status, "summary": json.dumps(summary)}}
    assert coverage_gaps(row("done", not_checked=0)) == [] == coverage_gaps(row("skipped", reason="turned off in options"))
    assert coverage_gaps(row("done", not_checked=2)) == ["new certificates for 2 root domains (crt.sh didn't answer)"]
    assert coverage_gaps(row("skipped", reason=nc.NO_ANSWER)) == ["new certificates (crt.sh didn't answer)"]


@given(st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=20), lambda x: st.lists(x, max_size=4) | st.dictionaries(
    st.sampled_from(["serial_number", "issuer_name", "name_value", "not_before", "entry_timestamp"]) | st.text(max_size=5), x, max_size=5), max_leaves=20))
def test_reading_never_raises_and_keeps_only_your_names(data):
    for c in nc.read("acme.com", [data] if not isinstance(data, list) else data, []).values():
        assert c["names"] and all(n.removeprefix("*.") == "acme.com" or n.endswith(".acme.com") for n in c["names"])


# ---- between two scans ----

def entry(serial, logged, issuer="Let's Encrypt", since="2020-01-01", name="www.acme.com"):
    return {"domain": "acme.com", "serial": serial, "issuer": issuer, "issuer_since": since, "logged": f"{logged}T00:00:00", "names": [name]}


@pytest.fixture
def compare(tmp_path):
    migrate(tmp_path / "asm.db")
    db = DB(tmp_path / "asm.db")

    def go(old, new):
        """old, new: the stage's `recent` list, or None when it didn't finish. The scans ran on 1 and 20 December."""
        for sid, day, recent in (("a", "01", old), ("b", "20", new)):
            db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
                   sid, f"2026-12-{day}T00:00:00+00:00", f"2026-12-{day}T01:00:00+00:00")
            db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
            db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES (?, 'new_certs', ?, ?)", sid, "skipped" if recent is None else "done",
                   json.dumps({} if recent is None else {"recent": recent}))
        return ScanView.load(db, "b").changes(ScanView.load(db, "a")), notifier._summary(db, "b")
    yield go
    db.close()


def test_a_renewal_is_listed_but_sends_nothing(compare):
    ch, message = compare([entry("01", "2026-11-20")], [entry("02", "2026-12-10"), entry("01", "2026-11-20")])
    assert [(c["serial"], c["new_issuer"]) for c in ch["certs"]] == [("02", False)] and message is None
    assert "1 new certificate issued." in ch["headline"]


def test_an_issuer_not_used_before_sends_the_webhook(compare):
    ch, message = compare([], [entry("02", "2026-12-10", "DigiCert, Inc.", since="2026-12-10", name="login.acme.com")])
    assert ch["certs"][0]["new_issuer"] and "1 new certificate issued, 1 by an issuer not seen before for that domain." in ch["headline"]
    assert message["new_issuers"] == [{"issuer": "DigiCert, Inc.", "domain": "acme.com", "names": ["login.acme.com"]}]
    assert "Certificate from an issuer not seen before: login.acme.com (DigiCert, Inc.)" in notifier._text(message)


def test_a_scan_from_before_this_stage_can_be_compared_with(compare):
    ch, _ = compare(None, [entry("02", "2026-12-10"), entry("01", "2026-11-20")])
    assert [c["serial"] for c in ch["certs"]] == ["02"]


def test_one_the_log_was_slow_to_show_is_not_missed_and_not_repeated(compare):
    late = entry("02", "2026-11-30")                        # logged just before the older scan, which didn't see it yet
    assert [c["serial"] for c in compare([], [late])[0]["certs"]] == ["02"]


def test_one_the_older_scan_already_had_is_not_repeated(compare):
    assert compare([entry("02", "2026-12-01")], [entry("02", "2026-12-01")])[0]["certs"] == []


def test_nothing_is_claimed_when_the_stage_did_not_run(compare):
    ch, message = compare([entry("01", "2026-11-20")], None)
    assert ch["certs"] == [] and message is None and not any("certificate" in h for h in ch["headline"])
