"""Sign-in and VPN pages, read from the front page the tech stage already fetched (#381)."""
import asyncio
import json
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asm import findings as fmod
from asm.db import DB, migrate
from asm.report_refs import attack_for, guidance_for
from asm.scan_run.stages import tech
from asm.signin import REMOTE, SIGN_IN, TOOL, VPNS, sign_in_page

HOST, URL = "app.acme.com", "https://app.acme.com/"
FORM = '<form><input name="p" type="password"></form>'


def page(body="", status=200, url=URL, **headers):
    return {"status": status, "body": body, "url": url, "headers": {k.replace("_", "-"): v for k, v in headers.items()}, "cookies": {}}


@pytest.mark.parametrize("product, marker", VPNS)
def test_each_remote_access_product_is_named(product, marker):
    server = marker.removeprefix("server: ") if marker.startswith("server: ") else ""
    title, evidence = sign_in_page(HOST, page("" if server else f"<html>{marker.upper()}{FORM}", server=server))
    assert title == REMOTE + product and "No sign-in was tried" in evidence


@pytest.mark.parametrize("p, says", [
    (page(FORM), "password field"), (page("<INPUT TYPE = password>"), "password field"),
    (page("", 401, www_authenticate='Basic realm="hidden-realm"'), "browser sign-in prompt"), (page("", 401, www_authenticate="Negotiate, NTLM"), "browser sign-in prompt"),
    (page("", 302, location="https://login.microsoftonline.com/hidden-id/oauth2?client_id=x"), "Microsoft Entra ID"),
    (page("", 302, location="https://acme.okta.com/app"), "Okta"), (page(FORM, url="https://acme.eu.auth0.com/login"), "Auth0"),
])
def test_other_sign_in_pages(p, says):
    title, evidence = sign_in_page(HOST, p)
    assert title == SIGN_IN and says in evidence and "hidden" not in evidence


@pytest.mark.parametrize("p", [
    page("<h1>Welcome</h1>"), page("our password policy"), page(FORM, 404), page('<input type="text" placeholder="password">'), page("", 401),
    page("", 302, location="/home"), page("", 302, location="https://okta.com.evil.example/"), page("", 302, location="http://[bad"), page("", 401, www_authenticate="Bearer"),
    page(FORM, url="https://sso.acme.com/login"),                  # another host's page: it gets its own visit
    page("<p>How we moved to Citrix Gateway and GlobalProtect</p>"), page("", 200, location="https://acme.okta.com/"),
])
def test_other_pages_are_not_sign_in_pages(p):
    assert sign_in_page(HOST, p) is None


def test_a_second_step_is_reported_when_seen_and_never_ruled_out():
    seen = sign_in_page(HOST, page(FORM + '<input autocomplete="one-time-code">'))[1]
    assert "one-time code or passkey" in seen
    not_seen = sign_in_page(HOST, page(FORM))[1]
    assert "can't be seen from outside" in not_seen
    for e in (seen, not_seen):
        assert not any(w in e.lower() for w in ("no mfa", "no second", "without mfa", "missing"))


@given(st.text(max_size=300) | st.sampled_from(["<input " * 50_000, "<input type" * 40_000, "<title>" * 50_000]), st.integers(100, 599), st.text(max_size=60), st.text(max_size=60))
def test_hostile_pages_never_break_it(body, status, header, location):
    got = sign_in_page(HOST, page(body, status, www_authenticate=header, location=location, server=header))
    assert got is None or (got[0].startswith((REMOTE, SIGN_IN)) and len(got[1]) < 400)


@pytest.fixture
def run(tmp_path, monkeypatch):
    fp = tmp_path / "wap"
    fp.mkdir()
    (fp / "a.json").write_text(json.dumps({"Nginx": {"headers": {"server": "nginx"}}}))
    monkeypatch.setattr(tech, "WAPPALYZER_DIRS", [fp])
    path = tmp_path / "asm.db"
    migrate(path)
    db = DB(path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.run("INSERT INTO assets (scan_id, host, is_live, web_url) VALUES ('s1', ?, 1, ?)", HOST, URL)
    db.close()

    async def nothing():
        pass

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def go(answer):
        calls = []

        async def http_page(url, timeout=15, follow=None, **kw):
            calls.append(url)
            return answer
        c = SimpleNamespace(scan_id="s1", db=lambda: DB(path), file=file, light_hosts=[HOST], dns_hosts=[], roots=["acme.com"], exclusions=[], late_hosts={},
                            first=lambda s, items, n, what: items[:n], providers=SimpleNamespace(http_page=http_page),
                            runner=SimpleNamespace(event=lambda *a: None, wait_while_paused=nothing, cancelled=False))
        out = asyncio.run(tech.st_tech(c))
        db = DB(path)
        try:
            rows = [dict(r) for r in db.all("SELECT * FROM findings")]
        finally:
            db.close()
        assert calls == [URL]                       # the one request the stage always made
        return out, rows
    return go


def test_the_tech_stage_records_it_once_as_information(run):
    run(page(FORM))
    out, rows = run(page(FORM))
    assert [(r["title"], r["severity"], r["source_tool"], r["host"]) for r in rows] == [(SIGN_IN, "info", TOOL, HOST)] and out["sign_in_pages"] == 1
    assert fmod.p0_floor(rows[0]) is None


@pytest.mark.parametrize("answer", [None, page("", 503), page("", 429), {**page(""), "cut": True}, {**page(""), "bad_cert": True}, page("x" * 512 * 1024)])
def test_an_unclear_answer_does_not_close_it(run, answer):
    run(page(FORM))
    assert len(run(answer)[1]) == 1


def test_a_clear_answer_closes_it(run):
    run(page(FORM))
    assert run(page("<h1>Moved inside</h1>"))[1] == []


def test_a_change_of_kind_replaces_it_even_behind_a_bad_certificate(run):
    run(page(FORM))
    rows = run({**page("<title>GlobalProtect Portal</title>"), "bad_cert": True})[1]
    assert [r["title"] for r in rows] == [REMOTE + "Palo Alto GlobalProtect"] and "certificate" in rows[0]["evidence_ref"]


def test_advice_and_technique():
    assert attack_for(REMOTE + "OpenVPN", "surface") == ["T1133"] and attack_for(SIGN_IN, "surface") == ["T1078"]
    for t in (REMOTE + "OpenVPN", SIGN_IN):
        assert "multi-factor" in guidance_for(t, "surface")["fix"]
