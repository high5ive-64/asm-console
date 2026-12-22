"""#295: the exposed-file probe closes fixed leaks, stays inside the scope and floors only secret or repository files."""
import asyncio
from types import SimpleNamespace

import pytest

from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_run.stages import webfiles as wf

ENV = {"status": 200, "body": "DB_PASSWORD=planted\n", "url": ""}
GIT = {"status": 200, "body": "[core]\n", "url": ""}
MISSING = {"status": 404, "body": "missing", "url": ""}


@pytest.fixture
def stage(tmp_path):
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    for h in ("app.acme.com", "www.acme.com"):
        db.run("INSERT INTO assets (scan_id, host, is_live, web_url) VALUES ('s1', ?, 1, ?)", h, f"https://{h}/")
    db.close()
    follows = {}

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def go(pages, default=MISSING):
        """Run the stage; `pages` maps a URL to its reply, None for no answer. Returns (summary, [(host, title)])."""
        async def http_page(url, timeout=15, max_bytes=0, follow=None):
            follows[url] = follow
            return pages.get(url, default)
        c = SimpleNamespace(scan_id="s1", db=lambda: DB(db_path), file=file, providers=SimpleNamespace(http_page=http_page),
                            roots=["acme.com"], exclusions=["private.acme.com"], dns_hosts=["shop.acme.com"])
        out = asyncio.run(wf.st_webfiles(c))
        db = DB(db_path)
        try:
            return out, sorted((r["host"], r["title"]) for r in db.all("SELECT host, title FROM findings"))
        finally:
            db.close()
    return SimpleNamespace(go=go, follows=follows)


APP_ENV = ("app.acme.com", "Exposed environment file (.env) (/.env)")
WWW_GIT = ("www.acme.com", "Exposed Git repository config (/.git/config)")
LEAKING = {"https://app.acme.com/.env": ENV, "https://www.acme.com/.git/config": GIT}


def test_a_fixed_leak_is_cleared_when_nothing_else_leaks(stage):
    assert stage.go(LEAKING)[1] == [APP_ENV, WWW_GIT]
    assert stage.go({})[1] == []


def test_a_leak_still_there_is_kept_once(stage):
    stage.go(LEAKING)
    assert stage.go(LEAKING)[1] == [APP_ENV, WWW_GIT]


@pytest.mark.parametrize("reply", [None, {**MISSING, "status": 503}, {**MISSING, "status": 429}, {**MISSING, "status": 408}])
def test_a_leak_that_could_not_be_checked_again_stays_open(stage, reply):
    stage.go(LEAKING)
    out, found = stage.go({"https://app.acme.com/.env": reply})
    assert found == [APP_ENV]                          # www answered: fixed. app did not: still open
    assert out["files_not_checked"] == 1


def test_file_probes_follow_redirects_inside_the_scope_only(stage):
    stage.go({})
    for _path, *_ in wf.EXPOSED_FILES:
        follow = stage.follows[f"https://app.acme.com{_path}"]
        assert follow("app.acme.com") and follow("www.acme.com") and follow("acme.com")
        assert not follow("evil.example") and not follow("notacme.com") and not follow("acme.com.evil.example")
        assert not follow("private.acme.com")          # excluded
        assert not follow("shop.acme.com")             # DNS-only: no web requests
        assert not follow("")
        # other spellings of a refused host, which DNS would resolve to it all the same
        assert not follow("shop.acme.com.") and not follow("priv\xadate.acme.com") and not follow("priv%61te.acme.com")
        assert follow("www.acme.com.")


@pytest.mark.parametrize("path", ["/.env", "/.git/config", "/.git/HEAD", "/.svn/entries"])
def test_every_secret_or_repository_path_still_floors_at_critical(path):
    sev, title = next((s, t) for p, s, t, _ in wf.EXPOSED_FILES if p == path)
    for shown in (title, f"{title} ({path})"):         # saved scans and the demo data hold both forms
        assert fmod.p0_floor({"source_tool": "webfiles", "severity": sev, "title": shown})[0] == 70


def test_a_harmless_web_file_gets_no_floor():
    assert fmod.p0_floor({"source_tool": "webfiles", "severity": "low", "title": "API description served publicly (/openapi.json)"}) is None
    assert fmod.p0_floor({"source_tool": "webfiles", "severity": "low"}) is None
