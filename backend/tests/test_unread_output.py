"""#340: a tool's output that can't be read is not a clean result, so earlier findings stay."""
import asyncio
import json
from types import SimpleNamespace

import pytest

from asm.db import DB, migrate
from asm.runner import StageFailed
from asm.scan_run.stages import lookalikes, squat, takeover, tls, tls_deep
from asm.scan_run.stages._common import _load_json_any

GOOD = {
    "dnstwist": json.dumps([{"fuzzer": "omission", "domain": "acm.com", "dns_mx": ["mx.acm.com"]}]),
    "opensquat": json.dumps(["acme-login.com"]),
    "testssl": json.dumps([{"id": "TLS1", "severity": "HIGH", "finding": "offered"}]),
    "tlsx": json.dumps({"host": "www.acme.com", "expired": True}),
    "dnsreaper": json.dumps([{"domain": "old.acme.com", "signature": "github", "confidence": "CONFIRMED"}]),
}
STAGES = {"dnstwist": lookalikes.st_lookalikes, "opensquat": squat.st_squat, "testssl": tls_deep.st_tls_deep, "tlsx": tls.st_tls, "dnsreaper": takeover.st_takeover}
UNREADABLE = ["Traceback (most recent call last):", '[{"id": "x", "sev', '{"a":' + "[" * 20_000, '{"a":' + "1" * 5000 + "}"]


@pytest.fixture
def go(tmp_path):
    migrate(tmp_path / "asm.db")
    db = DB(tmp_path / "asm.db")
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def run_stage(tool, replies, roots=("acme.com",), hosts=("www.acme.com",), **options):
        """Run the tool's stage; `replies` holds what the tool writes on each run. None: it times out, writing nothing."""
        replies, events = list(replies), []

        async def run(stage, argv, timeout, stdout_file=None, **kw):
            reply = replies.pop(0)
            if reply is None:
                raise StageFailed("timeout")
            flag = next((f for f in ("--jsonfile", "--out", "-o") if f in argv), None)
            path = stdout_file or file(argv[argv.index(flag) + 1])
            (path.with_suffix(".json") if flag == "--out" else path).write_text(reply)
            return 0
        c = SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit],
                            db=lambda: DB(tmp_path / "asm.db"), file=file, run_dir=tmp_path, roots=list(roots), exclusions=[], secrets={},
                            use_bbot=True, light_hosts=list(hosts), moved_hosts=[], partial_passes={}, all_hosts=set(hosts), timeout=lambda *a: 60, settings=SimpleNamespace(tlsx_concurrency=5),
                            options={"testssl_hosts": list(hosts), "takeover_deep": False, **options},
                            runner=SimpleNamespace(run=run, event=lambda *a: events.append(a)))
        error = None
        try:
            asyncio.run(STAGES[tool](c))
        except StageFailed as e:
            error = str(e)
        rows = db.all("SELECT host, title FROM findings WHERE source_tool = ? ORDER BY host, title", tool)
        return SimpleNamespace(error=error, rows=[tuple(r) for r in rows], events=events)
    run_stage.titles = lambda tool: [r["title"] for r in db.all("SELECT title FROM findings WHERE source_tool = ?", tool)]
    yield run_stage
    db.close()


@pytest.mark.parametrize("tool", GOOD)
@pytest.mark.parametrize("bad", UNREADABLE, ids=["text", "cut", "nested", "long number"])
def test_unreadable_output_fails_the_stage_and_keeps_earlier_findings(go, tool, bad):
    first = go(tool, [GOOD[tool]])
    assert len(first.rows) == 1 and first.error is None
    again = go(tool, [bad])
    assert again.rows == first.rows and again.error and "read" in again.error


@pytest.mark.parametrize("tool", GOOD)
def test_an_empty_result_still_clears_them(go, tool):
    assert len(go(tool, [GOOD[tool]]).rows) == 1
    clean = json.dumps([{"id": "TLS1", "severity": "OK", "finding": "not offered"}]) if tool == "testssl" else "[]"
    if tool == "tlsx":      # tlsx writes a row for each host that answered, so nothing at all is no answer, not a clean one (#485)
        clean = json.dumps({"host": "www.acme.com"})
    again = go(tool, [clean])
    assert again.rows == [] and again.error is None


def test_a_timeout_keeps_earlier_findings(go):
    for tool in ("dnstwist", "testssl"):
        assert len(go(tool, [GOOD[tool]]).rows) == len(go(tool, [None]).rows) == 1


def test_one_unreadable_domain_or_host_does_not_lose_the_others(go):
    both = {"roots": ("acme.com", "acme.org")}
    assert len(go("dnstwist", [GOOD["dnstwist"]] * 2, **both).rows) == 2
    r = go("dnstwist", ["oops", "[]"], **both)
    assert [h for h, _ in r.rows] == ["acme.com"] and r.error is None and any("acme.com" in e[1] and e[2] == "warn" for e in r.events)
    both = {"hosts": ("a.acme.com", "b.acme.com")}
    assert len(go("testssl", [GOOD["testssl"]] * 2, **both).rows) == 2
    r = go("testssl", ["oops", GOOD["testssl"].replace("HIGH", "OK")], **both)
    assert [h for h, _ in r.rows] == ["a.acme.com"] and r.error is None and any("a.acme.com" in e[1] and e[2] == "warn" for e in r.events)


def test_a_host_no_longer_chosen_for_testssl_is_cleared(go):
    go("testssl", [GOOD["testssl"]], hosts=("a.acme.com",))
    assert [h for h, _ in go("testssl", [GOOD["testssl"]], hosts=("b.acme.com",)).rows] == ["b.acme.com"]


def test_what_counts_as_unreadable(tmp_path):
    p = tmp_path / "x.json"
    assert _load_json_any(p) == []
    for text, want in (("", []), ("[]", []), ('{"a":1}\nnoise\n{"b":2}', [{"a": 1}, {"b": 2}])):
        p.write_text(text)
        assert _load_json_any(p) == want
    p.write_text("noise")
    with pytest.raises(StageFailed, match="x.json"):
        _load_json_any(p)


@pytest.mark.parametrize("reply", ["oops", None])
def test_the_second_takeover_check_still_counts_when_dnsreaper_fails(go, monkeypatch, reply):
    async def baddns(c, hosts):
        return [{"host": "www.acme.com", "severity": "high", "title": "Dangling CNAME", "confidence": "confirmed"}] if again else []
    monkeypatch.setattr(takeover, "run_baddns", baddns)
    again = False
    first = go("dnsreaper", [GOOD["dnsreaper"]], takeover_deep=True)
    again = True
    r = go("dnsreaper", [reply], takeover_deep=True)
    assert r.error and r.rows == first.rows and go.titles("baddns-live") == ["Dangling CNAME"]
    r = go("dnsreaper", [reply], takeover_deep=False)                  # turned off for a re-run that then fails: nothing replaces it
    assert r.error and go.titles("baddns-live") == ["Dangling CNAME"]
