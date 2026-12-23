"""#349: keys in a site's own JavaScript. Canned pages only; every sample key is made up here, piece by piece."""
import asyncio
import json
import time
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asm import runner as rmod
from asm.attackpaths import simulate
from asm.db import DB, migrate
from asm.report_refs import attack_for, guidance_for
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import js_keys as jk
from asm.scan_run.stages._common import settle_late_hosts
from asm.scan_view.grouping import tags_for
from asm.settings_model import Settings
from asm.stages import STAGES
from test_p0_floors import _score

HOST = "https://www.acme.com"
AZ = "aZ3bY7cX1dW9eV5fU2gT8hS4iR6jQ0kP" * 12         # varied characters, cut to length below
HEX = "3f9a1c7e5b2d8046" * 8
UUID = "3f9a1c7e-5b2d-4046-9f3a-1c7e5b2d8046"
SAMPLES = {
    "AWS access key ID": "AK" + "IA" + "Q3ZB7YCX1DW9EV5F",
    "Anthropic API key": "sk-" + "ant-api03-" + AZ[:93] + "AA",
    "OpenAI API key": "sk-" + "proj-" + AZ[:40] + "T3Blbk" + "FJ" + AZ[:40],
    "xAI API key": "xa" + "i-" + AZ[:80],
    "Groq API key": "gs" + "k_" + AZ[:52],
    "OpenRouter API key": "sk-" + "or-v1-" + HEX[:64],
    "Hugging Face token": "h" + "f_" + AZ[:34],
    "Replicate API token": "r" + "8_" + AZ[:37],
    "GitHub token": "gh" + "p_" + AZ[:36],
    "GitLab token": "glp" + "at-" + AZ[:20],
    "npm token": "np" + "m_" + AZ[:36],
    "Stripe live secret key": "sk" + "_live_" + AZ[:24],
    "Slack token": "xo" + "xb-" + "123456789012-123456789012-" + AZ[:24],
    "Slack webhook address": "https://hooks.sl" + "ack.com/services/T0A1B2C3D/B0A1B2C3D/" + AZ[:24],
    "SendGrid API key": "S" + "G." + AZ[:22] + "." + AZ[:43],
    "Shopify access token": "shp" + "at_" + HEX[:32],
    "DigitalOcean token": "do" + "p_v1_" + HEX[:64],
    "Databricks token": "da" + "pi" + HEX[:32],
    "Azure storage account key": "Account" + "Key=" + AZ[:86] + "==",
    "Azure storage SAS token": "https://acme.blob.core.windows.net/c?sv=2025-01-05&se=2999-01-01T00:00:00Z&sr=c&sp=rl&s" + "ig=" + AZ[:43] + "%3D",
    "private key": "-----BEGIN RSA PRIV" + "ATE KEY-----\\n" + "MIIE" + AZ[:200],
}
# what must never be stored of each: a run from the middle of its random part
CORE = {k: AZ[8:20] if AZ[8:20] in v else HEX[8:20] if HEX[8:20] in v else v[8:20] for k, v in SAMPLES.items()}


def page(body="", status=200, headers=None, **kw):
    return {"status": status, "body": body, "headers": headers or {}, "cookies": [], **kw}


@pytest.fixture
def stage(tmp_path, monkeypatch):
    monkeypatch.setattr(jk, "_pause", 0)
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.close()

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def go(pages, hosts=("www.acme.com",), cnames=(), late=None, runner=None):
        """Run the stage; `pages` maps a URL to its reply. A missing one is a 404, None is no answer."""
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
            got = pages.get(url, page("missing", 404))
            return got and {"url": url, **got}

        async def resolve(host):
            return late[host]
        c = SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit],
                            db=lambda: DB(db_path), file=file, providers=SimpleNamespace(http_page=http_page, resolve=resolve),
                            light_hosts=[h for h in hosts if late is None], late_hosts={}, late_lock=asyncio.Lock(), scope_rechecked=True, moved_hosts=[],
                            runner=runner or rmod.Runner(db_path, "s1", tmp_path, []), roots=["acme.com"], exclusions=["private.acme.com"],
                            dns_hosts=["shop.acme.com"], settings=Settings())

        async def run():
            await settle_late_hosts(c)          # as run_scan does before the stage
            return await jk.st_js_keys(c)
        out = asyncio.run(run())
        db = DB(db_path)
        try:
            rows = [dict(r) for r in db.all("SELECT * FROM findings ORDER BY host, title")]
        finally:
            db.close()
        return SimpleNamespace(out=out, rows=rows, titles=[r["title"] for r in rows], calls=calls, follows=follows)
    return SimpleNamespace(go=go, dir=tmp_path, db_path=db_path)


def app(js, name="/app.js"):
    return {f"{HOST}/": page(f'<script src="{name}"></script>'), f"{HOST}{name}": page(js)}


@pytest.mark.parametrize("kind", SAMPLES)
def test_each_key_is_found_and_its_value_is_never_stored(stage, kind):
    r = stage.go(app(f'const cfg={{k:"{SAMPLES[kind]}"}};'))
    assert len(r.rows) == 1 and r.titles[0].startswith(f"Secret in the site's public code: {kind} (SHA-256 ")
    row = r.rows[0]
    assert (row["severity"], row["confidence"], row["area"], row["source_tool"]) == ("high", "unconfirmed", "exposure", "js-keys")
    assert "/app.js" in row["evidence_ref"] and "not tested" in row["evidence_ref"]
    for f in stage.dir.rglob("*"):
        if f.is_file():
            assert CORE[kind].encode() not in f.read_bytes(), f
    assert set(SAMPLES) == {k.kind for k in jk.KEYS} | {jk.SAS}


def test_a_key_in_the_page_itself_counts(stage):
    key = SAMPLES["GitHub token"]
    r = stage.go({f"{HOST}/": page(f'<script>window.env={{"t":"{key}"}}</script>')})
    assert len(r.rows) == 1 and r.calls == [f"{HOST}/"]


@pytest.mark.parametrize("text", [
    "AK" + "IA" + "IOSFODNN7EXAMPLE", "gh" + "p_" + "x" * 36, "AI" + "zaSy" + AZ[:33], "pk" + "_live_" + AZ[:24], "sk" + "_test_" + AZ[:24],
    "X-Amz-Credential=" + SAMPLES["AWS access key ID"] + "%2F20260101", "X-Amz-Credential%3D" + SAMPLES["AWS access key ID"],
    "-----BEGIN RSA PRIV" + "ATE KEY-----", "-----BEGIN PRIV" + "ATE KEY----- paste your private key here and then press the button to continue", SAMPLES["Azure storage SAS token"].replace("2999", "2020"), "s" + "ig=" + AZ[:43], "task-force", ""])
def test_placeholders_public_and_expired_values_are_not_reported(stage, text):
    assert stage.go(app(f'"{text}"')).rows == []


def test_cloud_identifiers(stage):
    r = stage.go(app(f'Cognito({{IdentityPoolId:"eu-west-1:{UUID}",UserPoolId:"eu-west-1_aB3dE5fG7"}});"https://login.microsoftonline.com/{UUID}/v2.0"'))
    assert [(x["title"], x["severity"]) for x in r.rows] == [                    # identifiers, not secrets: the owner needs them
        (f"{jk.IDENTITY_POOL}: eu-west-1:{UUID}", "medium"), (f"{jk.USER_POOL}: eu-west-1_aB3dE5fG7", "info"), (f"{jk.TENANT}: {UUID}", "info")]
    assert stage.go(app('var x="eu-west-1_aB3dE5fG7"')).rows == []               # nothing else about Cognito in the file


def test_only_scripts_on_the_same_address_are_read(stage):
    src = ["/a.js", "b.js?v=1", f"{HOST}/c.js", "//cdn.example/x.js", "https://api.acme.com/y.js", "https://private.acme.com/z.js", "http://www.acme.com/plain.js",
           "https://www.acme.com:8443/p.js", "https://www.acme.com:x@evil.example/q.js", "https://evil.example\\@www.acme.com/r.js", "data:text/javascript,1", "http://[bad/", "/a.js"]
    html = "".join(f'<script src="{s}"></script>' for s in src) + '<link rel="modulepreload" href="/m.js"><link rel="stylesheet" href="/s.css">'
    r = stage.go({f"{HOST}/": page(html)})
    assert r.calls == [f"{HOST}/", f"{HOST}/a.js", f"{HOST}/b.js?v=1", f"{HOST}/c.js", f"{HOST}/m.js"]
    assert all(f("www.acme.com") and not f("api.acme.com") and not f("evil.example") for f in r.follows)


def test_a_base_address_is_honoured(stage):
    r = stage.go({f"{HOST}/": page('<base href="/"><script src=main.js></script>', url=f"{HOST}/app/login")})
    assert r.calls[1:] == [f"{HOST}/main.js"]
    assert stage.go({f"{HOST}/": page('<base href="https://cdn.example/"><script src="main.js"></script>')}).calls == [f"{HOST}/"]


def test_requests_are_capped_and_logged_without_query_strings(stage):
    r = stage.go({f"{HOST}/": page("".join(f'<script src="/{i}.js?t=querysecret"></script>' for i in range(30)))})
    assert len(r.calls) == jk.MAX_SCRIPTS + 1 == 11 and r.out["hosts_partly_read"] == 1
    log = (stage.dir / "js_keys/probe-log.jsonl").read_text()
    assert "querysecret" not in log and [json.loads(x)["target"] for x in log.splitlines()] == [u.split("?")[0] for u in r.calls]


def test_the_same_key_in_several_files_is_one_finding(stage):
    key = SAMPLES["npm token"]
    r = stage.go({f"{HOST}/": page('<script src="/a.js?t=querysecret"></script><script src="/b.js"></script>'),
                  f"{HOST}/a.js?t=querysecret": page(key), f"{HOST}/b.js": page(key + " " + key)})
    assert len(r.rows) == 1 and "/a.js" in r.rows[0]["evidence_ref"] and "/b.js" in r.rows[0]["evidence_ref"]
    assert "querysecret" not in r.rows[0]["evidence_ref"]


def test_a_script_address_that_holds_a_key_is_not_stored(stage):
    key = SAMPLES["GitHub token"]
    for name in (f"/{key}/app.js", f"/{key.replace('_', '%5F')}/app.js"):
        assert len(stage.go(app(key, name=name)).rows) == 1
    for f in stage.dir.rglob("*"):
        if f.is_file():
            assert CORE["GitHub token"].encode() not in f.read_bytes(), f


def test_a_rerun_closes_only_what_was_read_again(stage):
    found = app(SAMPLES["GitHub token"])
    assert len(stage.go(found).rows) == len(stage.go(found).rows) == 1          # kept once
    for reply in (None, page(status=503), page(status=429), page(status=408), page("ok", bad_cert=True), page("ok", cut=True), page("ok", headers={"content-encoding": "br"}),
                  page("a" * jk.MAX_BYTES)):
        r = stage.go({**found, f"{HOST}/app.js": reply})
        assert len(r.rows) == 1 and r.out["hosts_partly_read"] == 1, reply and reply["status"]
    assert len(stage.go({f"{HOST}/": None}).rows) == 1 and len(stage.go({f"{HOST}/": page(status=503)}).rows) == 1
    assert stage.go(app("clean")).rows == []


def test_each_key_is_its_own_finding(stage):
    """So a false positive on one says nothing about the next, and a file that fails keeps the key it held."""
    a, b = SAMPLES["Stripe live secret key"], SAMPLES["Stripe live secret key"][::-1].join(["sk" + "_live_", ""])[:32]
    both = {f"{HOST}/": page('<script src="/a.js"></script><script src="/b.js"></script>'), f"{HOST}/a.js": page(a), f"{HOST}/b.js": page(b)}
    first = stage.go(both)
    assert len(set(first.titles)) == len({r["fingerprint"] for r in first.rows}) == 2
    assert stage.go({**both, f"{HOST}/b.js": None}).titles == first.titles
    assert len(stage.go({**both, f"{HOST}/b.js": page("clean")}).rows) == 1


def test_one_host_cannot_fill_the_scan(stage):
    keys = " ".join("np" + "m_" + f"{i:04d}" + AZ[:32] for i in range(200))
    r = stage.go({f"{HOST}/": page(keys)})
    assert len(r.rows) == jk.MAX_FOUND and r.out["hosts_partly_read"] == 1
    ids = " ".join(f"login.microsoftonline.com/{i:08d}{UUID[8:]}" for i in range(200))
    r = stage.go({f"{HOST}/": page(f'{ids}<script src="/app.js"></script>'), f"{HOST}/app.js": page(SAMPLES["Stripe live secret key"])})
    assert r.out["keys"] == 1 and r.out["identifiers"] == jk.MAX_FOUND            # identifiers don't crowd out a key


def test_a_long_script_list_is_not_kept():
    assert len(jk.scripts_of({"url": f"{HOST}/", "body": "".join(f"<script src={i}.js>" for i in range(5000))})) <= jk.MAX_SCRIPTS + 2


def test_one_odd_host_does_not_lose_the_others(stage):
    key = SAMPLES["npm token"]
    pages = {f"{HOST}/": page(key), "https://odd.acme.com/": page(key)}
    assert len(stage.go(pages, hosts=("odd.acme.com", "www.acme.com")).rows) == 2
    r = stage.go({**pages, "https://odd.acme.com/": page("x", url="https://odd.acme.com:+443/")}, hosts=("odd.acme.com", "www.acme.com"))
    assert [x["host"] for x in r.rows] == ["odd.acme.com", "www.acme.com"] and r.out["hosts_partly_read"] == 1
    db = DB(stage.db_path)
    assert [(e["stage_key"], e["level"]) for e in db.all("SELECT stage_key, level FROM events WHERE message LIKE '%odd.acme.com%'")] == [("js_keys", "warn")]
    db.close()


def test_a_move_to_plain_http_closes_nothing(stage):
    assert len(stage.go(app(SAMPLES["npm token"])).rows) == 1
    assert len(stage.go({f"{HOST}/": page("clean", url="http://www.acme.com/")}).rows) == 1


def test_unusual_script_names_are_asked_for_as_a_browser_would(stage):
    assert stage.go({f"{HOST}/": page('<script src="/my app\u00e9.js?a=b c"></script>')}).calls[1:] == [f"{HOST}/my%20app%C3%A9.js?a=b%20c"]


def test_a_private_key_is_told_apart_by_its_whole_body():
    def pem(tail, nl):
        return "-----BEGIN OPENSSH PRIV" + "ATE KEY-----" + nl + nl.join([AZ[:64], tail]) + nl + "-----END"
    one, same, other = (jk.find_keys(pem(t, nl))[0][0] for t, nl in ((AZ[3:60], "\n"), (AZ[3:60], "\\n"), (AZ[5:62], "\n")))
    assert one == same != other


def test_a_host_that_says_slow_down_is_asked_nothing_more(stage):
    r = stage.go({f"{HOST}/": page('<script src="/a.js"></script><script src="/b.js"></script>'), f"{HOST}/a.js": page(status=429)})
    assert r.calls == [f"{HOST}/", f"{HOST}/a.js"]


def test_a_bad_certificate_is_said(stage):
    r = stage.go({f"{HOST}/": page(SAMPLES["npm token"], bad_cert=True)})
    assert "certificate" in r.rows[0]["evidence_ref"]


def test_only_live_hosts_of_yours_are_asked(stage):
    late = {"help.acme.com": {"cname": ["acme.zendesk.com"], "ips": ["203.0.113.5"]}, "own.acme.com": {"cname": [], "ips": ["203.0.113.6"]}, "gone.acme.com": None}
    r = stage.go({}, hosts=("private.acme.com", "shop.acme.com", "evil.example", *late), late=late)
    assert r.calls == ["https://own.acme.com/"]
    assert stage.go({}, hosts=("www.acme.com", "w.acme.com"), cnames=[("w.acme.com", "x.zendesk.com")]).calls == [f"{HOST}/"]
    with pytest.raises(StageSkip):
        stage.go({}, hosts=("shop.acme.com",))


def test_cancel_stops_before_the_next_request(stage):
    class R:
        cancelled = True
        async def wait_while_paused(self): pass
        def event(self, *a): pass
    with pytest.raises(rmod.StageCancelled):
        stage.go({}, runner=R())


@given(st.text(max_size=400))
def test_hostile_text_never_breaks_the_parsers(text):
    assert isinstance(jk.find_keys(text), list) and isinstance(jk.scripts_of({"url": f"{HOST}/", "body": f"<script src='{text}'>" + text}), list)
    for u in jk.scripts_of({"url": f"{HOST}/", "body": f'<base href="{text}"><script src="{text}">'}):
        assert u.startswith(f"{HOST}/")


@given(st.sampled_from(sorted(SAMPLES)), st.text(alphabet=" \n\"';,(){}<>", min_size=1, max_size=20))
def test_a_key_is_found_whatever_surrounds_it(kind, around):
    got = jk.find_keys(around + SAMPLES[kind] + around)
    assert len(got) == 1 and got[0][0].startswith(f"Secret in the site's public code: {kind} (") and CORE[kind] not in repr(got)


@pytest.mark.parametrize("piece", ["sk-proj-", "sk-ant-api03-", "xo" + "xb-" + "1" * 10 + "-", "SG.", "sig=", "s" + "ig=" + AZ[:40] + "&", "eu-west-1:", "glpat-", "-----BEGIN RSA PRIV" + "ATE KEY-----",
                                   "<script ", "<base ", "<base href=a/>", "<script src=a.js>", "<link ", "T3BlbkFJ", "AccountKey=", "a" * 50, "hooks.slack.com/services/T"])
def test_a_page_built_to_be_slow_is_not(piece):
    text = piece * (1_000_000 // len(piece)) + "T3BlbkFJ cognito login.microsoftonline.com/"
    t = time.monotonic()
    jk.find_keys(text); jk.scripts_of({"url": f"{HOST}/", "body": text})
    assert time.monotonic() - t < 5


def f(title, sev="high", conf="unconfirmed", **kw):
    return {"severity": sev, "source_tool": "js-keys", "confidence": conf, "cves": [], "title": title, "area": "exposure", "kev": 0, "epss": None, **kw}


KEY = "Secret in the site's public code: Stripe live secret key (SHA-256 3f9a1c7e)"


def test_floors_and_rating_tag():
    assert _score(f(KEY))["score"] == 45 and _score(f(KEY), "low")["score"] == 45            # without it: 30 + 5 = 35
    assert _score(f(jk.IDENTITY_POOL, "medium"))["score"] == 45                              # without it: 18 + 5 = 23
    for quiet in (f(jk.USER_POOL, "info"), f(jk.TENANT, "info"), f(KEY, status="false_positive"), f(KEY, status="resolved")):
        assert _score(quiet)["score"] < 45
    assert "js_key" in tags_for(f(KEY)) and "js_key" in tags_for(f(jk.IDENTITY_POOL, "medium")) and "js_key" not in tags_for(f(jk.TENANT, "info"))


def test_guidance_and_technique():
    assert "rotate" in guidance_for(KEY, "exposure", "js-keys")["fix"].lower()
    assert "T1552.001" in json.dumps(attack_for(KEY, "exposure"))
    assert "guest" in guidance_for(jk.IDENTITY_POOL, "exposure", "js-keys")["fix"].lower()


def test_a_key_feeds_the_leaked_secret_attack_path_and_an_identifier_does_not(stage):
    def paths():
        db = DB(stage.db_path)
        try:
            return [p for p in simulate(db, "s1")["paths"] if p["id"].startswith("secret-")]
        finally:
            db.close()
    stage.go(app(f'"https://login.microsoftonline.com/{UUID}" cognito "eu-west-1:{UUID}"'))
    assert paths() == []
    stage.go(app(SAMPLES["Stripe live secret key"]))
    assert len(paths()) == 1


def test_the_stage_is_light_and_off_by_default():
    s = next(s for s in STAGES if s.key == "js_keys")
    assert (s.traffic, s.default) == ("light", False)
