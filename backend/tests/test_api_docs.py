"""#378: the API description, GraphQL and SAML metadata stage. Canned pages only: no request ever leaves the test."""
import asyncio
import json
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asm import findings as fmod
from asm import runner as rmod
from asm.db import DB, migrate
from asm.report_refs import attack_for, guidance_for
from asm.runner import StageCancelled
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import api_docs as ad
from asm.settings_model import Settings
from asm.stages import STAGES

HOST, BASE = "api.acme.com", "https://api.acme.com"
MISSING = {"status": 404, "body": "missing"}
MD = 'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'


def page(body, status=200, **extra):
    return {"status": status, "body": body if isinstance(body, str) else json.dumps(body), **extra}


def saml(attrs="", role="SPSSODescriptor", root="EntityDescriptor"):
    return page(f'<?xml version="1.0"?><md:{root} {MD} entityID="https://sso.acme.com/hidden-id"><md:{role} {attrs}></md:{role}></md:{root}>')


SPEC = {"openapi": "3.0.1", "info": {"title": "Hidden payroll API"}, "security": [{"key": []}],
        "paths": {"/staff": {"get": {}, "post": {"security": []}, "parameters": []}, "/health": {"get": {"security": [{}]}}}}


@pytest.fixture
def stage(tmp_path, monkeypatch):
    monkeypatch.setattr(ad, "_pause", 0)
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.close()

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def go(pages, hosts=(HOST,), cnames=(), default=MISSING, runner=None):
        """Run the stage; `pages` maps a path or URL to its reply, None for no answer."""
        calls, follows = [], []
        db = DB(db_path)
        db.run("DELETE FROM assets"); db.run("DELETE FROM dns_records")
        for h in hosts:
            db.run("INSERT INTO assets (scan_id, host, is_live, web_url) VALUES ('s1', ?, 1, ?)", h, f"https://{h}/")
        for h, target in cnames:
            db.run("INSERT INTO dns_records (scan_id, host, rtype, value) VALUES ('s1', ?, 'CNAME', ?)", h, target)
        db.close()

        async def http_page(url, timeout=15, max_bytes=0, follow=None):
            calls.append(url); follows.append(follow)
            got = pages.get(url, pages.get("/" + url.split("/", 3)[3], default))
            if isinstance(got, Exception):
                raise got
            return got and {"url": url, "headers": {}, "cookies": {}, **got}

        c = SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit], db=lambda: DB(db_path), file=file,
                            providers=SimpleNamespace(http_page=http_page), late_hosts={}, light_hosts=[], runner=runner or rmod.Runner(db_path, "s1", tmp_path, []),
                            roots=["acme.com"], exclusions=["private.acme.com"], dns_hosts=["shop.acme.com"], settings=Settings())
        out = asyncio.run(ad.st_api_docs(c))
        db = DB(db_path)
        try:
            rows = [dict(r) for r in db.all("SELECT * FROM findings ORDER BY host, title")]
        finally:
            db.close()
        return SimpleNamespace(out=out, rows=rows, titles=[r["title"] for r in rows], calls=calls, follows=follows)
    return SimpleNamespace(go=go, dir=tmp_path)


@pytest.mark.parametrize("path", ["/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/v3/api-docs"])
def test_an_api_description_is_reported_with_counts_only(stage, path):
    r = stage.go({path: page(SPEC)})
    assert r.titles == [ad.API] and r.rows[0]["severity"] == "low" and r.rows[0]["confidence"] == "confirmed"
    ev = r.rows[0]["evidence_ref"]
    assert "3 operations" in ev and "2 of them need no sign-in" in ev and path in ev
    kept = json.dumps(r.rows) + (stage.dir / "api_docs/probe-log.jsonl").read_text()
    assert "payroll" not in kept and "/staff" not in kept            # nothing the document says is kept


def test_a_second_description_is_not_asked_for(stage):
    r = stage.go({}, default=page(SPEC))
    assert r.titles == [ad.API] and [u for u in r.calls if "swagger" in u or "api-docs" in u] == []


@pytest.mark.parametrize("spec, says", [
    ({"swagger": "2.0", "paths": {"/a": {"get": {}}}}, "names no sign-in"),
    ({"openapi": "3.1.0", "paths": {}, "webhooks": {}}, "0 operations"),
    ({"openapi": "3.0.0", "security": [{"key": []}], "paths": {"/a": {"get": {"security": None}}}}, "1 operation. The"),       # null is not an empty list
    ({"openapi": "3.0.0", "paths": {"/a": {"get": {"security": []}}}}, "1 of them need no sign-in"),
    ({"openapi": "3.0.0", "paths": {"/a": "x", "/b": {"get": None, "x-note": {}}}}, "0 operations"),
    ({"openapi": "3.0.0", "paths": {"/a": {"get": {"security": "odd"}}}, "security": 7}, "1 operation"),
])
def test_odd_descriptions_are_read_safely(stage, spec, says):
    assert says in stage.go({"/openapi.json": page(spec)}).rows[0]["evidence_ref"]


def test_a_description_too_long_to_read_whole_is_still_reported(stage):
    r = stage.go({"/openapi.json": page('{"openapi":"3.0.1","paths":{"/a":{"get"')})
    assert r.titles == [ad.API] and "too long" in r.rows[0]["evidence_ref"]


@pytest.mark.parametrize("reply", [
    page("<html>openapi paths</html>"), page({"openapi": "3.0"}, status=404), page({"openapi": 3, "paths": {}}), page(["openapi"]),
    page({"openapi": "yes", "paths": {}}), page({"note": "openapi", "paths": {}}), page("[" * 100_000), page(""), page({"openapi": "3.0.0", "info": {}}),
])
def test_a_page_that_is_not_a_description_is_ignored(stage, reply):
    assert stage.go({"/openapi.json": reply}).rows == []


@pytest.mark.parametrize("body", ["<title>GraphiQL</title>", "<title>GraphQL Playground</title>", '<div id="embeddableSandbox"></div>', '<div id="graphiql">'])
def test_a_graphql_console_is_reported(stage, body):
    r = stage.go({"/graphql": page(body)})
    assert r.titles == [ad.CONSOLE] and r.rows[0]["severity"] == "low" and r.rows[0]["confidence"] == "probable"


@pytest.mark.parametrize("message", ["Must provide query string.", "Missing query", "Provide a value for apollo-require-preflight"])
def test_a_graphql_endpoint_is_noted_from_its_own_error(stage, message):
    r = stage.go({"/graphql": page({"errors": [{"message": message}]}, status=400)})
    assert r.titles == [ad.GRAPHQL] and r.rows[0]["severity"] == "info" and r.rows[0]["confidence"] == "probable"


@pytest.mark.parametrize("reply", [
    page({"errors": [{"message": "no such page"}]}, status=404), page({"errors": "query"}, status=400), page({"errors": [None, 3]}, status=400),
    page({"errors": [{"message": ["query"]}]}, status=400), page("<h1>GraphQL blog</h1>"), page("<title>Apollo Server</title> Try Apollo Sandbox"), page({"message": "query"}, status=400)])
def test_other_answers_at_the_graphql_path_are_ignored(stage, reply):
    assert stage.go({"/graphql": reply}).rows == []


@pytest.mark.parametrize("reply, titles", [
    (saml('WantAssertionsSigned="true"'), ["SAML"]), (saml("WantAssertionsSigned = '1'"), ["SAML"]), (saml(role="IDPSSODescriptor"), ["SAML"]),
    (saml(), ["SAML", "UNSIGNED"]), (saml('WantAssertionsSigned="false"'), ["SAML", "UNSIGNED"]),
    (saml(root="EntitiesDescriptor"), ["SAML"]),                         # a federation's list describes other people's services
    (page("<p>&lt;md:EntityDescriptor urn:oasis:names:tc:SAML:2.0:metadata</p>"), []), (page("<EntityDescriptor/>"), []),
])
def test_saml_metadata(stage, reply, titles):
    r = stage.go({"/saml/metadata": reply})
    assert r.titles == sorted(getattr(ad, t) for t in titles)
    assert "hidden-id" not in json.dumps(r.rows)
    assert {x["title"]: x["severity"] for x in r.rows} == {getattr(ad, t): "low" if t == "UNSIGNED" else "info" for t in titles}


def test_requests_are_capped_logged_and_stay_on_the_host(stage):
    r = stage.go({})
    assert len(r.calls) == len(ad.PATHS) == 7 and all(u.startswith(BASE + "/") and "?" not in u for u in r.calls)
    assert all(f(HOST) and not f("evil.example") and not f("www.acme.com") for f in r.follows)
    assert len((stage.dir / "api_docs/probe-log.jsonl").read_text().splitlines()) == 7


def test_only_your_own_live_hosts_are_asked(stage):
    r = stage.go({}, hosts=(HOST, "private.acme.com", "shop.acme.com", "help.acme.com", "evil.example"), cnames=[("help.acme.com", "acme.zendesk.com")])
    assert {u.split("/")[2] for u in r.calls} == {HOST}
    with pytest.raises(StageSkip):
        stage.go({}, hosts=("shop.acme.com",))


def test_the_host_cap(stage, monkeypatch):
    monkeypatch.setattr(ad, "MAX_HOSTS", 1)
    r = stage.go({}, hosts=("a.acme.com", "b.acme.com"))
    assert r.out["hosts"] == 1 and r.out["hosts_not_checked"] == 1


def test_an_error_on_one_path_does_not_end_the_check(stage):
    r = stage.go({"/openapi.json": page("", status=502), "/saml/metadata": saml(role="IDPSSODescriptor")})
    assert r.titles == [ad.SAML] and len(r.calls) == 7


def test_a_host_that_says_slow_down_is_asked_nothing_more(stage):
    r = stage.go({"/graphql": page("", status=429)})
    assert r.calls[-1].endswith("/graphql") and len(r.calls) == 5


@pytest.mark.parametrize("reply", [None, page("", status=429)])
def test_a_host_that_does_not_answer_is_left_alone_and_closes_nothing(stage, reply):
    stage.go({"/openapi.json": page(SPEC)})
    r = stage.go({}, default=reply)
    assert len(r.calls) == 1 and r.titles == [ad.API] and r.out["hosts_not_checked"] == 1


@pytest.mark.parametrize("gap", [None, page("", status=429), page("x", cut=True), page("x", bad_cert=True), page("", status=503), page("", status=403), page("", status=302),
                                 page("x" * ad.MAX_BYTES), page("x", headers={"content-encoding": "gzip"}), page("", url="http://api.acme.com/graphql")])
def test_a_rerun_closes_only_what_it_could_check(stage, gap):
    stage.go({"/openapi.json": page(SPEC)})
    assert stage.go({"/graphql": gap}).titles == [ad.API]
    assert stage.go({"/openapi.json": page("", status=401), "/graphql": page("", status=405)}).titles == []      # now behind sign-in, and the rest answered


def test_a_repeat_is_kept_once_and_a_bad_certificate_is_said(stage):
    stage.go({"/openapi.json": page(SPEC)})
    r = stage.go({"/openapi.json": page(SPEC, bad_cert=True)})
    assert r.titles == [ad.API] and "certificate" in r.rows[0]["evidence_ref"]


def test_one_odd_host_does_not_lose_the_others(stage):
    r = stage.go({"https://a.acme.com/openapi.json": RuntimeError("odd"), f"{BASE}/openapi.json": page(SPEC)}, hosts=("a.acme.com", HOST))
    assert [x["host"] for x in r.rows] == [HOST] and r.out["hosts_not_checked"] == 1


def test_cancel_stops_before_the_next_request(stage):
    calls = []

    async def wait():
        calls.append(1)
    with pytest.raises(StageCancelled):
        stage.go({}, runner=SimpleNamespace(wait_while_paused=wait, cancelled=True, event=lambda *a: None))
    assert len(calls) == 1


@given(st.text(max_size=300) | st.sampled_from(["<" * 50_000, "<md:" * 20_000 + MD, "<SPSSODescriptor " * 5_000 + MD, '{"openapi":"3.' * 5_000]), st.integers(100, 599))
def test_hostile_pages_never_break_the_reader(body, status):
    for path in ad.PATHS:
        for title, (severity, evidence) in ad.read(path, {"status": status, "body": body}).items():
            assert title in (ad.API, ad.CONSOLE, ad.GRAPHQL, ad.SAML, ad.UNSIGNED) and severity in ("low", "info") and len(evidence) < 400


def test_titles_earn_no_floor_and_have_advice():
    for title in (ad.API, ad.CONSOLE, ad.GRAPHQL, ad.SAML, ad.UNSIGNED):
        f = {"title": title, "severity": "low", "source_tool": ad.TOOL, "area": "web", "confidence": "confirmed", "kev": 0}
        assert fmod.p0_floor(f) is None
        assert guidance_for(title, "web")["what"].split()[0:3] in (["The", "site", "hands"], ["A", "GraphQL", "API"], ["The", "host", "publishes"], ["The", "application's", "SAML"])
    assert attack_for(ad.UNSIGNED, "web") == ["T1606.002"] and attack_for(ad.API, "web") == ["T1592"]


def test_registered_light_and_opt_in():
    s = next(s for s in STAGES if s.key == "api_docs")
    assert s.traffic == "light" and s.default is False and not s.active_switch and ad.TOOL in s.tools
