"""Domain registrations looked up at the registry over RDAP. The registry is a fake: nothing is sent."""
import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from hypothesis import given, strategies as st

from asm import report_refs, runner as rmod
from asm.db import DB, migrate
from asm.runner import StageFailed
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import registration as reg
from asm.scan_view.grouping import tags_for
from asm.stages import STAGES

NOW = datetime(2026, 12, 23, tzinfo=UTC)
IANA = {"version": "1.0", "services": [[["com", "net"], ["http://old.example/", "https://rdap.example/com/v1/"]], [["uk"], ["https://rdap.nominet.example/uk/"]],
                                       [["plain"], ["http://rdap.example/"]]]}
LOCKED = ["client transfer prohibited"]


def record(name="acme.com", days=200, status=LOCKED, **extra):
    events = [{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}]
    if days is not None:
        events.append({"eventAction": "expiration", "eventDate": (NOW + timedelta(days=days)).isoformat().replace("+00:00", "Z")})
    return {"objectClassName": "domain", "ldhName": name.upper(), "status": status, "events": events,
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Good\x1b[31m Registrar"]]]}], **extra}


@pytest.fixture
def run(tmp_path, monkeypatch):
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-12-01', ?)", str(tmp_path))
    db.close()
    monkeypatch.setattr(reg, "_pause", 0)
    monkeypatch.setattr(reg, "_now", lambda: NOW)

    def go(answers, roots=("acme.com",), iana=IANA, exclusions=()):
        asked, left = [], []

        def fetch(url, ua):
            asked.append(url)
            if url == reg.IANA:
                return iana if isinstance(iana, tuple) else (200, json.dumps(iana))
            a = answers.get(url.rsplit("/", 1)[1], (None, ""))
            return a if isinstance(a, tuple) else (200, json.dumps(a))
        monkeypatch.setattr(reg, "_fetch", fetch)

        def file(rel):
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            return p
        c = SimpleNamespace(scan_id="s1", run_dir=tmp_path, runner=rmod.Runner(db_path, "s1", tmp_path, []), db=lambda: DB(db_path), file=file,
                            roots=list(roots), exclusions=list(exclusions), settings=SimpleNamespace(user_agent="test"),
                            left_out=lambda stage, what: left.append(what), first=lambda stage, items, limit, what: items[:limit])
        error = summary = None
        try:
            summary = asyncio.run(reg.st_registration(c))
        except (StageFailed, StageSkip) as exc:
            error = exc
        db = DB(db_path)
        rows = [dict(r) for r in db.all("SELECT * FROM findings WHERE source_tool = 'rdap' ORDER BY title")]
        db.close()
        return SimpleNamespace(summary=summary, error=error, rows=rows, asked=asked, left=left, saved=tmp_path / "registration" / "domains.json")
    return go


def test_a_healthy_domain_reports_nothing_and_asks_only_iana_and_the_registry(run):
    r = run({"acme.com": record()})
    assert r.rows == [] and r.summary == {"domains": 1, "checked": 1, "expired": 0, "expiring_30d": 0, "no_transfer_lock": 0}
    assert r.asked == [reg.IANA, "https://rdap.example/com/v1/domain/acme.com"]                   # https, never the http address listed first
    saved = json.loads(r.saved.read_text())["domains"]["acme.com"]
    assert saved["expires"].startswith("2027-07-11") and saved["registrar"] == "Good[31m Registrar"    # control characters removed


@pytest.mark.parametrize("days, status, title, severity", [
    (12, LOCKED, "Domain registration expires within 30 days", "medium"), (30, LOCKED, "Domain registration expires within 30 days", "medium"),
    (-1, LOCKED, "Domain registration has expired", "high"), (300, ["redemption period", *LOCKED], "Domain registration has expired", "high"),
    (300, ["pending delete", *LOCKED], "Domain registration has expired", "high"),
])
def test_an_expiring_or_lapsed_registration_is_one_finding(run, days, status, title, severity):
    [f] = run({"acme.com": record(days=days, status=status)}).rows
    assert (f["title"], f["severity"], f["host"], f["area"], f["confidence"]) == (title, severity, "acme.com", "dns", "confirmed")
    assert "Good[31m Registrar" in f["evidence_ref"]
    assert not {"cert_expiring", "cert_expired", "cert_expiry"} & set(tags_for(f))                    # not a certificate


def test_thirty_one_days_and_auto_renewal_are_not_reported(run):
    assert run({"acme.com": record(days=31)}).rows == []
    assert run({"acme.com": record(days=340, status=["auto renew period", *LOCKED])}).rows == []


def test_a_generic_domain_with_no_transfer_lock_is_low_and_a_country_one_is_left_alone(run):
    r = run({"acme.com": record(status=["active"]), "acme.co.uk": record("acme.co.uk", status=["active"])}, roots=("acme.com", "acme.co.uk"))
    assert [(f["title"], f["severity"], f["host"]) for f in r.rows] == [("Domain has no transfer lock", "low", "acme.com")]
    for lock in ("server transfer prohibited", "transfer prohibited", "Client Transfer Prohibited"):
        assert run({"acme.com": record(status=[lock])}).rows == []
    assert run({"acme.com": record(status=[])}).rows == []                                         # says nothing about its status


def test_a_registry_that_publishes_nothing_is_said_not_called_fine(run):
    r = run({"acme.com": record()}, roots=("acme.com", "acme.io", "acme.plain"))
    assert r.summary["checked"] == 1 and any("acme.io" in w and "acme.plain" in w for w in r.left)
    r = run({}, roots=("acme.io",))
    assert isinstance(r.error, StageSkip) and "acme.io" in str(r.error)


def test_no_expiry_date_or_no_record_is_said_not_called_fine(run):
    r = run({"acme.com": record(days=None), "shop.acme.net": (404, ""), "good.com": record("good.com")}, roots=("acme.com", "shop.acme.net", "good.com"))
    assert r.rows == [] and r.summary["checked"] == 1 and any("acme.com" in w for w in r.left) and any("shop.acme.net" in w for w in r.left)


@pytest.mark.parametrize("answer", [(None, ""), (429, ""), (500, ""), (302, ""), (200, "{"), (200, "[" * 100000), (200, "[]"), (404, ""), "other", "undated"])
def test_an_unclear_answer_keeps_the_earlier_finding(run, answer):
    assert run({"acme.com": record(days=3)}).rows
    answer = record("evil.com") if answer == "other" else record(days=None) if answer == "undated" else answer
    assert [f["title"] for f in run({"acme.com": answer}).rows] == ["Domain registration expires within 30 days"]


def test_renewing_closes_the_finding_and_a_rerun_does_not_duplicate_it(run):
    assert len(run({"acme.com": record(days=3)}).rows) == len(run({"acme.com": record(days=2)}).rows) == 1
    assert run({"acme.com": record(days=368)}).rows == []


@pytest.mark.parametrize("iana", [(None, ""), (200, "{"), (200, "[]"), (200, '{"services": 3}'), (503, "")])
def test_no_registry_list_fails_the_stage(run, iana):
    r = run({"acme.com": record()}, iana=iana)
    assert isinstance(r.error, StageFailed) and r.asked == [reg.IANA]


def test_no_answer_from_any_registry_fails_the_stage(run):
    assert isinstance(run({}).error, StageFailed)


def test_an_excluded_or_oddly_spelled_root_is_not_looked_up(run):
    r = run({}, roots=("acme.com", "acme.com/../x"), exclusions=("acme.com",))
    assert isinstance(r.error, StageSkip) and r.asked == []


_json = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=12), lambda x: st.lists(x, max_size=4) | st.dictionaries(
    st.sampled_from(["events", "eventAction", "eventDate", "status", "entities", "roles", "vcardArray", "ldhName", "services"]) | st.text(max_size=5), x, max_size=5), max_leaves=20)


@given(_json)
def test_hostile_answers_never_raise(data):
    reg.read("acme.com", json.dumps(data))
    reg.registries(json.dumps(data))


@given(_json, _json, _json)
def test_hostile_fields_never_raise(events, status, entities):
    reg.read("acme.com", json.dumps({"ldhName": "acme.com", "events": events, "status": status, "entities": entities}))


def test_the_stage_is_registered_as_no_traffic_and_has_guidance():
    s = next(x for x in STAGES if x.key == "registration")
    assert s.traffic == "none" and s.default is True and "rdap" in s.tools
    for title in ("Domain registration has expired", "Domain registration expires within 30 days", "Domain has no transfer lock"):
        g = report_refs.guidance_for(title, "dns", "rdap")
        assert "certificate" not in g["what"].lower() and g["fix"] and g["attack"] == ["T1584.001"]
