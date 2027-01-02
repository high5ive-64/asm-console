"""#464: a key removed or replaced in Settings reaches a running scan's stages, not only BBOT's file."""
import asyncio
import json
import urllib.error
from email.message import Message
from types import SimpleNamespace

import pytest

import asm.discovery
import asm.scan_run.run as runmod
from asm.db import DB, migrate
from asm.runner import ACTIVE, Runner
from asm.scan_run.stages import _censys as censys
from asm.scan_run.stages import feeds, hibp, urlscan
from asm.secrets_store import SecretStore


def test_a_key_change_in_settings_reaches_a_running_scan_and_both_values_stay_masked(authed, monkeypatch):
    client, h, tmp = authed
    running = Runner(tmp / "data" / "x.db", "s", tmp, ["OLD-KEY-111111"])
    running.secrets = {"urlscan": "OLD-KEY-111111"}
    monkeypatch.setitem(ACTIVE, "s", running)

    assert client.put("/api/secrets/urlscan", json={"value": "NEW-KEY-222222"}, headers=h).status_code == 200
    assert running.secrets == {"urlscan": "NEW-KEY-222222"}
    assert {"OLD-KEY-111111", "NEW-KEY-222222"} <= set(running.secret_values)

    assert client.delete("/api/secrets/urlscan", headers=h).status_code == 200
    assert running.secrets == {} and "NEW-KEY-222222" in running.secret_values


def test_stages_read_the_dict_a_key_change_updates(tmp_path, monkeypatch):
    migrate(tmp_path / "asm.db")
    run_dir = tmp_path / "run"
    (run_dir / "scope").mkdir(parents=True)
    (run_dir / "scope" / "snapshot.json").write_text(json.dumps({"roots": ["acme.com"], "light_hosts": [], "dns_hosts": [], "exclusions": []}))
    db = DB(tmp_path / "asm.db")
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir, options) VALUES ('s', 'acme.com', 'draft', '2026-01-01', ?, '{}')", str(run_dir))
    SecretStore(db, b"k" * 32).set("urlscan", "OLD-KEY-111111")
    db.close()
    seen = []

    async def stage(c):
        seen.append((c.secrets is c.runner.secrets, dict(c.secrets)))
        return {}
    monkeypatch.setitem(runmod.STAGE_FUNCS, "consolidate", stage)
    state = SimpleNamespace(cfg=SimpleNamespace(db_path=tmp_path / "asm.db", data_dir=tmp_path), db=lambda: DB(tmp_path / "asm.db"), master_key=b"k" * 32)
    asyncio.run(runmod.run_scan(state, "s", only=["consolidate"], use_bbot=False))
    assert seen == [(True, {"urlscan": "OLD-KEY-111111"})]


def _ctx(tmp_path, secrets, reply):
    migrate(tmp_path / "asm.db")
    db = DB(tmp_path / "asm.db")
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s', 'a.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.close()
    sent, left = [], []

    async def http_json(url, headers=None, **kw):
        sent.append((url, dict(headers or {})))
        return reply(url, secrets)

    def file(rel):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    c = SimpleNamespace(scan_id="s", secrets=secrets, roots=["a.com", "b.com"], all_hosts=set(), options={}, run_dir=tmp_path,
                        db=lambda: DB(tmp_path / "asm.db"), file=file, providers=SimpleNamespace(http_json=http_json),
                        runner=Runner(tmp_path / "asm.db", "s", tmp_path, []), left_out=lambda *a: left.append(a),
                        first=lambda stage, items, limit, what: items[:limit])
    c.left = left
    return c, sent


def _no_sleep(monkeypatch):
    async def sleep(_):
        pass
    monkeypatch.setattr(asyncio, "sleep", sleep)


def test_urlscan_sends_the_replaced_key_and_then_none(tmp_path, monkeypatch):
    _no_sleep(monkeypatch)
    keys = iter(["new", None])

    def reply(url, secrets):
        k = next(keys, None)
        secrets.pop("urlscan", None)
        if k:
            secrets["urlscan"] = k
        return {}
    c, sent = _ctx(tmp_path, {"urlscan": "old"}, reply)
    c.roots = ["a.com", "b.com", "c.com"]       # one search each
    monkeypatch.setattr(urlscan, "_under", lambda *a: False)
    asyncio.run(urlscan.st_urlscan(c))
    assert [h.get("API-Key") for _, h in sent[:3]] == ["old", "new", None]


def test_feeds_stop_using_a_removed_key(tmp_path, monkeypatch):
    _no_sleep(monkeypatch)

    def reply(url, secrets):
        secrets.clear()
        return {}
    c, sent = _ctx(tmp_path, {"leakix": "old"}, reply)
    counts = asyncio.run(feeds.st_feeds(c))
    assert len(sent) == 1 and counts["no_key"] == ["LeakIX", "Netlas"]
    assert [what for _, what in c.left] == ["root domains in the LeakIX lookup (the key was removed)"]


@pytest.mark.parametrize("keys", [{"netlas": "old"}, {"leakix": "l", "netlas": "old"}])
def test_netlas_removed_is_noted_as_left_out(tmp_path, monkeypatch, keys):
    _no_sleep(monkeypatch)

    def reply(url, secrets):
        secrets.pop("netlas", None)         # during the first request of the stage
        return {"items": [{}] * 20}
    c, sent = _ctx(tmp_path, dict(keys), reply)
    counts = asyncio.run(feeds.st_feeds(c))
    assert sum("netlas" in u for u, _ in sent) == (0 if "leakix" in keys else 1) and "Netlas" in counts["no_key"]
    assert any("Netlas" in what for _, what in c.left)


def test_hibp_stops_using_a_removed_key(tmp_path, monkeypatch):
    _no_sleep(monkeypatch)

    def reply(url, secrets):
        if "haveibeenpwned" in url:
            secrets.clear()
        return {}
    c, sent = _ctx(tmp_path, {"hibp": "old"}, reply)
    asyncio.run(hibp.st_hibp(c))
    assert sum("haveibeenpwned" in u for u, _ in sent) == 1 and any("HIBP" in what for _, what in c.left)


def test_hibp_without_a_key_leaves_nothing_out(tmp_path, monkeypatch):
    _no_sleep(monkeypatch)
    c, _ = _ctx(tmp_path, {}, lambda url, secrets: {})
    asyncio.run(hibp.st_hibp(c))
    assert c.left == []


@pytest.mark.parametrize("second", ["new", None])
def test_whois_reads_the_key_again_before_the_reverse_lookup(second):
    runner = SimpleNamespace(secrets={"whoisxml": "old"}, event=lambda *a: None)
    sent = []

    async def http_json(url, data=None, **kw):
        sent.append(url if data is None else json.loads(data)["apiKey"])
        runner.secrets.clear()
        if second:
            runner.secrets["whoisxml"] = second
        return {"WhoisRecord": {"registrant": {"organization": "Acme Inc"}}}
    asyncio.run(asm.discovery._whois(runner, SimpleNamespace(http_json=http_json), None, "a.com", "old"))
    assert sent[1:] == ([second] if second else [])


def test_a_cloud_key_change_can_only_narrow_a_running_scan(authed, monkeypatch):
    """A new cloud account's addresses would reach the active port check nobody confirmed them for."""
    client, h, tmp = authed
    running = Runner(tmp / "data" / "x.db", "s", tmp, [])
    running.secrets = {"cloud_do": "OLD-KEY-111111"}
    monkeypatch.setitem(ACTIVE, "s", running)

    for name in ("cloud_do", "cloud_cloudflare"):
        assert client.put(f"/api/secrets/{name}", json={"value": f"NEW-{name}"}, headers=h).status_code == 200
    assert running.secrets == {"cloud_do": "OLD-KEY-111111"}
    assert {"NEW-cloud_do", "NEW-cloud_cloudflare"} <= set(running.secret_values)

    assert client.delete("/api/secrets/cloud_do", headers=h).status_code == 200
    assert running.secrets == {}


def test_censys_uses_the_replaced_token_and_stops_when_it_is_removed(tmp_path, monkeypatch):
    c, _ = _ctx(tmp_path, {"censys": "old"}, None)
    c.settings = SimpleNamespace(user_agent="t")

    async def go():
        pass
    c.runner.wait_while_paused = go
    used = []

    def fetch(ip, token, ua):
        used.append(token)
        if len(used) == 1:
            c.secrets["censys"] = "new"
        else:
            c.secrets.clear()
        return 404, ""
    monkeypatch.setattr(censys, "_fetch", fetch)
    _, counts = asyncio.run(censys.lookup(c, ["192.0.2.1", "192.0.2.2", "192.0.2.3"]))
    assert used == ["old", "new"] and counts["censys_unasked"] == ["192.0.2.3"]


def test_failed_lookups_are_counted(tmp_path, monkeypatch):
    """A lookup that got no answer must not read as a clean one (#597)."""
    _no_sleep(monkeypatch)

    def reply(url, secrets):
        raise TimeoutError
    c, _ = _ctx(tmp_path, {"hibp": "k", "xposedornot": "k", "leakix": "k", "netlas": "k"}, reply)
    assert asyncio.run(hibp.st_hibp(c))["unanswered"] == 5                   # two for each domain, one for the domain key
    assert asyncio.run(urlscan.st_urlscan(c))["unanswered"] == 2
    counts = asyncio.run(feeds.st_feeds(c))
    assert (counts["unanswered"], counts["netlas_unanswered"]) == (2, 2)


def test_a_404_from_the_breach_list_is_an_answer(tmp_path, monkeypatch):
    _no_sleep(monkeypatch)

    def reply(url, secrets):
        raise urllib.error.HTTPError(url, 404, "no", Message(), None)
    c, _ = _ctx(tmp_path, {}, reply)
    assert asyncio.run(hibp.st_hibp(c))["unanswered"] == 0
