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

    def ctx(http_page):
        return SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit],
                               db=lambda: DB(db_path), file=file, providers=SimpleNamespace(http_page=http_page),
                               roots=["acme.com"], exclusions=["private.acme.com"], dns_hosts=["shop.acme.com"], late_hosts={}, light_hosts=[])

    def go(pages, default=MISSING):
        """Run the stage; `pages` maps a URL to its reply, None for no answer. Returns (summary, [(host, title)])."""
        async def http_page(url, timeout=15, max_bytes=0, follow=None):
            follows[url] = follow
            return pages.get(url, default)
        out = asyncio.run(wf.st_webfiles(ctx(http_page)))
        db = DB(db_path)
        try:
            return out, sorted((r["host"], r["title"]) for r in db.all("SELECT host, title FROM findings"))
        finally:
            db.close()
    return SimpleNamespace(go=go, follows=follows, ctx=ctx, db_path=db_path)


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


@pytest.mark.parametrize("why", ["bad_cert", "cut"])
def test_a_doubtful_answer_never_closes_a_leak(stage, why):
    """It may come from someone else's server, e.g. through a stale DNS record (#332), or have broken off part-way (#351)."""
    stage.go(LEAKING)
    out, found = stage.go({"https://app.acme.com/.env": {**MISSING, why: True}})
    assert found == [APP_ENV] and out["files_not_checked"] == 0
    assert stage.go({"https://app.acme.com/.env": {**ENV, why: True}})[1] == [APP_ENV]      # seen again: kept once
    db = DB(stage.db_path)
    try:
        assert ("certificate" in db.one("SELECT evidence_ref FROM findings")["evidence_ref"]) == (why == "bad_cert")
    finally:
        db.close()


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


def test_robots_and_security_txt_follow_the_same_redirects_as_the_file_probes(stage):          # #314
    stage.go({})
    for path in ("/robots.txt", "/.well-known/security.txt", "/security.txt"):
        follow = stage.follows[f"https://app.acme.com{path}"]
        assert follow("app.acme.com") and follow("www.acme.com")
        for refused in ("private.acme.com", "shop.acme.com", "evil.example"):
            assert not follow(refused)


def test_a_front_page_is_not_followed_out_of_scope_but_the_redirect_is_still_recorded(stage, monkeypatch, tmp_path):    # #314
    from asm.scan_run.stages import tech
    monkeypatch.setattr(tech, "_find_tech_dir", lambda: tmp_path)
    follows = {}

    async def http_page(url, timeout=15, max_bytes=0, follow=None):
        follows[url] = follow
        return {"status": 302, "headers": {"location": "https://login.evil.example/sso"}, "cookies": [], "body": "", "url": url}

    async def ready():
        pass
    c = stage.ctx(http_page)
    c.light_hosts, c.runner = ["app.acme.com"], SimpleNamespace(event=lambda *a: None, wait_while_paused=ready, cancelled=False)
    asyncio.run(tech.st_tech(c))
    follow = follows["https://app.acme.com/"]
    assert follow("www.acme.com") and not any(follow(h) for h in ("private.acme.com", "shop.acme.com", "login.evil.example"))
    db = c.db()
    assert [tuple(r) for r in db.all("SELECT host, kind, target FROM web_refs")] == [("app.acme.com", "redirect", "login.evil.example")]
    db.close()


def test_a_dns_only_host_with_a_saved_web_address_gets_no_request(stage):
    db = stage.ctx(None).db()
    db.run("INSERT INTO assets (scan_id, host, is_live, web_url) VALUES ('s1', 'shop.acme.com', 1, 'https://shop.acme.com/')")
    db.close()
    assert stage.go({})[0]["hosts"] == 2 and not any("shop." in u for u in stage.follows)


@pytest.mark.parametrize("location, target", [("https://evil.example, https://evil.example", "evil.example"), ("/login", None),
                                              ("http://<b>x y.z/", None), ("http://[bad", None)])
def test_only_a_plain_host_name_is_recorded_from_a_refused_redirect(location, target):
    from asm.webrefs import extract_refs
    refs = extract_refs("app.acme.com", "https://app.acme.com/", {"status": 302, "url": "https://app.acme.com/", "headers": {"location": location}, "body": ""})
    assert refs == ({("redirect", target)} if target else set())


# ---- #371: files that hold a credential, and Apache's status page ------------------------------------------------------

PLANTED = "Zq9" + "xK2mW7pL4vN8rT1y" * 2 + "Hb5Dc"           # 40 characters, built here so no scanner takes it for a real key
AWS = f"[default]\naws_access_key_id = AKIAPLANTED\naws_secret_access_key = {PLANTED}\n"
NPMRC = f"registry=https://npm.acme.com/\n//npm.acme.com/:_authToken={PLANTED}\n"
WP = f"<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_PASSWORD', '{PLANTED}' );\n"
STATUS = ("<!DOCTYPE HTML>\n<html><head>\n<title>Apache Status</title>\n</head><body>\n<h1>Apache Server Status for app.acme.com (via 10.0.0.4)</h1>\n"
          f"\n<dl><dt>Server Version: Apache/2.4.62</dt>\n<td>203.0.113.9</td><td>GET /reset?token={PLANTED}</td>")
MORE = {"/.aws/credentials": AWS, "/.npmrc": NPMRC, "/wp-config.php.bak": WP, "/server-status": STATUS}


@pytest.mark.parametrize("path", MORE)
def test_a_served_credential_or_status_page_is_reported_without_its_content(stage, path):
    out, found = stage.go({f"https://app.acme.com{path}": {"status": 200, "body": MORE[path], "url": ""}})
    assert [h for h, t in found if t.endswith(f"({path})")] == ["app.acme.com"] and len(found) == 1
    db = DB(stage.db_path)
    row = dict(db.one("SELECT * FROM findings"))
    db.close()
    assert not any(s in repr(row) + repr(out) for s in (PLANTED, "AKIAPLANTED", "10.0.0.4", "203.0.113.9"))
    floor = fmod.p0_floor(row)
    assert floor is None if path == "/server-status" else floor[0] == 70
    assert stage.go({})[1] == []                       # gone when asked again: closed


@pytest.mark.parametrize("path, body", [
    ("/.aws/credentials", "[default]\nregion = eu-west-1\n"),
    ("/.aws/credentials", "[default]\naws_secret_access_key = " + "wJalrXUtnFEMI/K7M" + "DENG/bPxRfiCY" + "EXAMPLEKEY\n"),    # AWS's own sample
    ("/.npmrc", "registry=https://npm.acme.com/\nsave-exact=true\n"),
    ("/.npmrc", "//npm.acme.com/:_authToken=${NPM_TOKEN}\n"),
    ("/.npmrc", '//npm.acme.com/:_authToken = "${NPM_TOKEN}"\n'),
    ("/.npmrc", f"# //npm.acme.com/:_authToken={PLANTED}\n"),
    ("/wp-config.php.bak", "<?php\ndefine( 'DB_PASSWORD', 'password_here' );\n"),
    ("/wp-config.php.bak", "<?php\ndefine( 'DB_PASSWORD', '' );\n"),
    ("/wp-config.php.bak", "<?php\ndefine( 'DB_PASSWORD', getenv('WP_DB_PASSWORD') );\n"),
    ("/wp-config.php.bak", f"<html><body><pre>&lt;?php\ndefine( 'DB_PASSWORD', '{PLANTED}' );</pre>"),
    ("/server-status", "<html><head><title>Service status</title></head><body>All systems normal</body></html>"),
    ("/server-status", "<html><body>How to read an Apache Server Status page</body></html>"),
])
def test_samples_placeholders_and_ordinary_pages_are_not_reported(stage, path, body):
    assert stage.go({f"https://app.acme.com{path}": {"status": 200, "body": body, "url": ""}})[1] == []


def test_a_site_that_answers_every_path_with_its_front_page_reports_nothing(stage):
    assert stage.go({}, {"status": 200, "body": "<!doctype html><html><body>Home</body></html>", "url": ""})[1] == []


def test_every_exposed_file_has_its_own_advice():
    from asm import report_refs
    for path, _sev, name, _detect in wf.EXPOSED_FILES:
        g = report_refs.guidance_for(f"{name} ({path})", "exposure", "webfiles")
        assert "file" in g["what"] or "page" in g["what"]
        assert g["what"] != report_refs.guidance_for("zzz", "exposure", "webfiles")["what"]
    assert report_refs.attack_for("Credential in a public file: AWS secret key (/.aws/credentials)") == ["T1552.001"]


@pytest.mark.parametrize("sev, title, criticality, score", [
    ("high", "Credential in a public file: npm registry login (/.npmrc)", "standard", 70),       # 30 + 5 live = 35, floored
    ("high", "Credential in a public file: npm registry login (/.npmrc)", "low", 70),            # 35 x 0.6 = 21, floored
    ("medium", "Apache status page open to anyone (/server-status)", "standard", 23),            # 18 + 5, no floor
    ("medium", "Apache status page open to anyone (/server-status)", "crown_jewel", 30),         # 23 x 1.3
])
def test_worked_scores(sev, title, criticality, score):
    from asm import risk
    f = {"source_tool": "webfiles", "severity": sev, "title": title}
    assert risk.score_finding(severity=sev, exploit=None, exposure_pts=5, exposure_reasons=[], criticality=criticality,
                              age_days=0, floor=fmod.p0_floor(f))["score"] == score


@pytest.mark.parametrize("body", ["\n" * 65536, "<?php" + "\n" * 65536, " " * 65536, "//a:\n" * 13000, "<?php\n" + "define(\n" * 8000,
                                  "//" + ":_" * 32000, "<?php\ndefine('DB_PASSWORD','" + "\\a" * 32000, " _auth=" + "$" * 65000])
def test_a_hostile_page_cannot_hold_up_the_app(body):
    from time import perf_counter
    start = perf_counter()
    assert not any(detect(body) for path, _s, _t, detect in wf.EXPOSED_FILES)
    assert perf_counter() - start < 1


@pytest.mark.parametrize("path, body, real", [
    ("/.npmrc", "//r.acme.com/:_authToken=\nalways-auth=true\n", False),          # empty: the next line is not its value
    ("/.npmrc", "//r.acme.com/:_authToken=$NPM_TOKEN\n", False),
    ("/.npmrc", "//r.acme.com/:_authToken=<YOUR_TOKEN>\n", False),
    ("/.npmrc", "//r.acme.com/:_authToken=xxxxxxxxxxxx\n", False),
    ("/.npmrc", "\ufeff_auth=" + PLANTED + "\r\n", True),
    ("/wp-config.php.bak", "<?php\ndefine('DB_PASSWORD', 'your_password_here');", False),
    ("/wp-config.php.bak", "<?php\ndefine('DB_PASSWORD', 'changeme');", False),
    ("/.npmrc", '//r.acme.com/:_authToken="$TOKEN"\n', False),
    ("/.npmrc", '//r.acme.com/:_authToken="${PAT}"\n', False),
    ("/.npmrc", '//r.acme.com/:_authToken="xxxxxxxx"\n', False),
    ("/.npmrc", f'//r.acme.com/:_authToken="{PLANTED}"\n', True),
    ("/wp-config.php.bak", "<?php\ndefine('DB_PASSWORD', '%k2(vT9!');", True),      # generated passwords start with anything
    ("/wp-config.php.bak", "<?php\ndefine('DB_PASSWORD', '$k2(vT9!');", True),
    ("/wp-config.php.bak", "<?php\ndefine('DB_PASSWORD', 'ChangeMe123!');", True),  # weak, but in use
    ("/wp-config.php.bak", "\ufeff<?php\r\ndefine('DB_PASSWORD', 'ab\"cd\\'ef');\r\n", True),
    ("/.aws/credentials", "[default]\r\naws_secret_access_key=" + PLANTED + "\r\n", True),
])
def test_only_a_real_looking_value_counts(path, body, real):
    assert next(d for p, _s, _t, d in wf.EXPOSED_FILES if p == path)(body) is real


# ---- #313: a leak closes only on the address that served it ---------------------------------------
OVER_HTTP = {"http://app.acme.com/.env": ENV}


def _set_web_url(stage, url):
    db = DB(stage.db_path)
    try:
        db.run("UPDATE assets SET web_url = ? WHERE host = 'app.acme.com'", url)
    finally:
        db.close()


def _found_over_http(stage):
    _set_web_url(stage, "http://app.acme.com/")
    assert stage.go(OVER_HTTP)[1] == [APP_ENV]
    _set_web_url(stage, "https://app.acme.com/")            # intake upgrades it
    stage.follows.clear()


def _evidence(stage):
    db = DB(stage.db_path)
    try:
        return db.one("SELECT evidence_ref FROM findings")["evidence_ref"]
    finally:
        db.close()


def test_a_leak_found_over_http_stays_open_while_http_serves_it(stage):
    _found_over_http(stage)
    assert stage.go(OVER_HTTP)[1] == [APP_ENV]              # https answers 404
    assert "http://app.acme.com/.env" in _evidence(stage)
    assert stage.go({})[1] == []                            # http answers without it


@pytest.mark.parametrize("reply", [None, {**MISSING, "status": 503}, {**MISSING, "bad_cert": True}, {**MISSING, "cut": True}])
def test_a_leak_stays_open_until_the_address_that_served_it_answers(stage, reply):
    _found_over_http(stage)
    assert stage.go({"http://app.acme.com/.env": reply})[1] == [APP_ENV]
    assert "http://app.acme.com/.env" in _evidence(stage)


def test_a_leak_that_moved_to_https_is_recorded_there(stage):
    _found_over_http(stage)
    assert stage.go({"https://app.acme.com/.env": ENV})[1] == [APP_ENV]
    assert "https://app.acme.com/.env" in _evidence(stage)


def test_only_the_file_that_served_a_leak_is_asked_for_over_its_old_address(stage):
    _found_over_http(stage)
    stage.go(OVER_HTTP)
    assert [u for u in stage.follows if u.startswith("http://")] == ["http://app.acme.com/.env"]
