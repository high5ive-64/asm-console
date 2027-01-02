"""Sign-in and VPN pages, read from the front page the tech stage already fetched (#381)."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asm.db import DB, migrate
from asm.scan_run.stages import tech
from asm.signin import PROVIDERS, VPNS, saved_pages, sign_in_page

HOST, URL = "app.acme.com", "https://app.acme.com/"
FORM = '<form><input name="p" type="password"></form>'


def page(body="", status=200, url=URL, **headers):
    return {"status": status, "body": body, "url": url, "headers": {k.replace("_", "-"): v for k, v in headers.items()}, "cookies": {}}


@pytest.mark.parametrize("product, where, marker", VPNS)
def test_each_remote_access_product_is_named(product, where, marker):
    p = page(server=marker.title()) if where == "server" else page(f"<html>{marker.upper()}{FORM}")
    assert sign_in_page(HOST, p) == {"kind": "remote", "name": product, "second_step": False}


@pytest.mark.parametrize("p, kind, name", [
    (page(FORM), "form", None), (page("<INPUT TYPE = password>"), "form", None),
    (page("", 401, www_authenticate='Basic realm="x"'), "prompt", None), (page("", 401, www_authenticate="Negotiate, NTLM"), "prompt", None),
    (page("", 302, location="https://login.microsoftonline.com/id/oauth2?client_id=x"), "provider", "Microsoft Entra ID"),
    (page("", 302, location="https://acme.okta.com/app"), "provider", "Okta"),
])
def test_other_sign_in_pages(p, kind, name):
    assert sign_in_page(HOST, p) == {"kind": kind, "name": name, "second_step": False}


@pytest.mark.parametrize("p", [
    page("<h1>Welcome</h1>"), page("our password policy"), page(FORM, 404), page('<input type="text" placeholder="password">'), page("", 401),
    page('<input data-type="password">'), page("", 302, location="/home"), page("", 302, location="https://okta.com.evil.example/"),
    page("", 302, location="http://[bad"), page("", 401, www_authenticate="Bearer"),
    page(FORM, url="https://sso.acme.com/login"),                  # another host's page
    page("<p>How we moved to Citrix Gateway and GlobalProtect. Server: SonicWALL SSL-VPN Web Server</p>"),
    page('<a href="https://vpn.acme.com/dana-na/auth/welcome.cgi">VPN</a>'),     # a link to one is not one
    page("", 200, location="https://acme.okta.com/"),
    page("", 301, location="https://auth0.com/blog"), page("", 301, location="https://www.okta.com/"),        # a provider's own site, not a sign-in
    page("<title>How to configure NetScaler AAA</title>"),
])
def test_other_pages_are_not_sign_in_pages(p):
    assert sign_in_page(HOST, p) is None


def test_a_providers_own_site_does_not_send_visitors_to_itself():
    for _, domain in PROVIDERS:
        assert sign_in_page("www." + domain, page("<h1>Home</h1>", url=f"https://www.{domain}/")) is None
        assert sign_in_page("www." + domain, page("", 302, url=f"https://www.{domain}/", location="/home")) is None


def test_a_second_step_is_reported_when_seen():
    assert sign_in_page(HOST, page(FORM + '<input autocomplete="one-time-code">'))["second_step"] is True


@given(st.text(max_size=300) | st.sampled_from(["<input " * 40_000, "<input type" * 25_000, "<title>" * 40_000]), st.integers(100, 599), st.text(max_size=60), st.text(max_size=60))
def test_hostile_pages_never_break_it(body, status, header, location):
    got = sign_in_page(HOST, page(body, status, www_authenticate=header, location=location, server=header))
    assert got is None or got["name"] in {None, *(v[0] for v in VPNS), *(p[0] for p in PROVIDERS)}


def test_the_tech_stage_saves_the_list_with_no_extra_request_and_no_finding(tmp_path, monkeypatch):
    (tmp_path / "a.json").write_text(json.dumps({"Nginx": {"headers": {"server": "nginx"}}}))
    monkeypatch.setattr(tech, "WAPPALYZER_DIRS", [tmp_path])
    path = tmp_path / "asm.db"
    migrate(path)
    db = DB(path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    answers = {HOST: page(FORM), "vpn.acme.com": page("<title>GlobalProtect Portal</title>", url="https://vpn.acme.com/"), "www.acme.com": page("hi", url="https://www.acme.com/"),
               "down.acme.com": None}
    for h in answers:
        db.run("INSERT INTO assets (scan_id, host, is_live, web_url) VALUES ('s1', ?, 1, ?)", h, f"https://{h}/")
    db.close()
    calls = []

    async def http_page(url, **kw):
        calls.append(url)
        return answers[url.split("/")[2]]

    async def nothing():
        pass

    def file(rel):
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        return tmp_path / rel
    c = SimpleNamespace(scan_id="s1", db=lambda: DB(path), file=file, light_hosts=list(answers), dns_hosts=[], roots=["acme.com"], exclusions=[], late_hosts={},
                        first=lambda s, items, n, what: items[:n], providers=SimpleNamespace(http_page=http_page),
                        runner=SimpleNamespace(event=lambda *a: None, wait_while_paused=nothing, cancelled=False))
    summary = asyncio.run(tech.st_tech(c))
    assert summary["sign_in_pages"] == 2 and summary["unanswered"] == 1      # down.acme.com
    answers["vpn.acme.com"] = {**answers["vpn.acme.com"], "status": 503}
    assert asyncio.run(tech.st_tech(c))["unanswered"] == 2                   # a busy page says nothing about its sign-in
    answers["vpn.acme.com"]["status"] = 200
    calls.clear()
    asyncio.run(tech.st_tech(c))
    assert saved_pages(tmp_path) == [{"host": "vpn.acme.com", "kind": "remote", "name": "Palo Alto GlobalProtect", "second_step": False},
                                     {"host": HOST, "kind": "form", "name": None, "second_step": False}]           # remote access first
    db = DB(path)
    assert sorted(calls) == sorted(f"https://{h}/" for h in answers) and db.one("SELECT COUNT(*) AS n FROM findings")["n"] == 0     # so no score or deadline moves
    db.close()


OK = '{"b.acme.com": {"kind": "form", "name": null, "second_step": true}, "a.acme.com": %s}'


@pytest.mark.parametrize("entry", ['1', '{}', '{"kind": "form", "name": {"a": 1}, "second_step": true}', '{"kind": "__proto__", "name": null, "second_step": true}',
                                   '{"kind": [], "name": null, "second_step": true}', '{"kind": "form", "name": null, "second_step": "false"}', '{"kind": "form", "name": null, "second_step": NaN}'])
def test_a_damaged_entry_is_left_out(tmp_path, entry):
    (tmp_path / "tech").mkdir()
    (tmp_path / "tech" / "sign_in.json").write_text(OK % entry)
    assert [p["host"] for p in saved_pages(tmp_path)] == ["b.acme.com"]


@pytest.mark.parametrize("text", ["", "not json", "[]", "null", '{"a": 1}', "[" * 200_000])
def test_a_damaged_list_is_an_empty_one(tmp_path, text):
    assert saved_pages(tmp_path) == []
    (tmp_path / "tech").mkdir()
    (tmp_path / "tech" / "sign_in.json").write_text(text)
    assert saved_pages(tmp_path) == []


def test_the_route(authed):
    from asm.app import state
    client, h = authed[0], authed[1]
    sid = client.post("/api/scans", json={"root_domain": "acme.com"}, headers=h).json()["id"]
    assert client.get("/api/scans/nope/sign-in-pages").status_code == 404
    assert client.get(f"/api/scans/{sid}/sign-in-pages").json() == {"pages": []}
    db = state.db()
    run_dir = Path(db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"])
    db.close()
    (run_dir / "tech").mkdir(parents=True)
    (run_dir / "tech" / "sign_in.json").write_text(json.dumps({HOST: {"kind": "form", "name": None, "second_step": True}}))
    assert client.get(f"/api/scans/{sid}/sign-in-pages").json() == {"pages": [{"host": HOST, "kind": "form", "name": None, "second_step": True}]}
