"""#294: a secret someone else found (SpiderFoot, LeakIX, BBOT) is never kept. Each test plants a made-up value where the
tool would report it, then searches everything stored for it: the database file, the run folder and the logs."""
import asyncio
import gzip
import json
from types import SimpleNamespace

import pytest

from asm import runner as rmod
from asm.db import DB, migrate
from asm.scan_run import bbot
from asm.scan_run.stages import feeds, spiderfoot
from asm.settings_model import Settings

PLANTED = "Planted-Value-7731"             # made up; every tool payload below carries it
JWT = "eyJ" + "hbGciOiJub25lIn0" + "." + "eyJ" + "QbGFudGVkVmFsdWU3NzMx" + "." + "c2lnbmF0dXJl"
BADSECRETS = (f"Known Secret Found. Secret Type: [HMAC/RSA Key] Secret: [{PLANTED}] with ] and \"quotes\"] Product Type: [JSON Web Token (JWT)] "
              f"Product: [{PLANTED}.signed] Detecting Module: [Generic_JWT] Details: [key={PLANTED}]")
CLEAN_TITLE = "Known Secret Found. Secret Type: [HMAC/RSA Key] Secret: [removed] Product Type: [JSON Web Token (JWT)] Product: [removed]"
FINDING = {"type": "FINDING", "module": "badsecrets", "host": "app.acme.com",
           "data_json": {"description": BADSECRETS, "severity": "HIGH", "url": "https://app.acme.com/"},
           "discovery_context": f'badsecrets\'s "Generic_JWT" module found known JWT secret (FINDING): "{PLANTED}"'}
# BBOT repeats the parent's context in every event that follows from it
CHILD = {"type": "DNS_NAME", "host": "app.acme.com", "data": "app.acme.com", "discovery_path": [FINDING["discovery_context"], "resolved"]}


@pytest.fixture
def env(tmp_path):
    data = tmp_path / "data"
    run_dir = data / "runs" / "s1"
    run_dir.mkdir(parents=True)
    db_path = data / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'completed', '2026-01-01', ?)", str(run_dir))
    db.close()
    replies = {}

    async def http_json(url, **kw):
        return next(v for k, v in replies.items() if k in url)

    def file(rel):
        p = run_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    c = SimpleNamespace(scan_id="s1", state=SimpleNamespace(cfg=SimpleNamespace(browser_proxy_port=0)), first=lambda stage, items, limit, what: items[:limit],
                        run_dir=run_dir, db=lambda: DB(db_path), runner=rmod.Runner(db_path, "s1", run_dir, []),
                        roots=["acme.com"], all_hosts={"acme.com", "app.acme.com"}, options={}, secrets={"leakix": "k"}, settings=Settings(),
                        providers=SimpleNamespace(http_json=http_json), timeout=lambda k, d: d * 60, file=file, use_bbot=True,
                        reuse_output=False, exclusions=[], partial_passes={}, light_hosts=[])
    return SimpleNamespace(c=c, data=data, run_dir=run_dir, db_path=db_path, replies=replies)


def rows(env, sql="SELECT * FROM findings ORDER BY id"):
    db = DB(env.db_path)
    try:
        return [dict(r) for r in db.all(sql)]
    finally:
        db.close()


def holding(root, *values):
    """Files under root that contain any of the values, .gz unpacked."""
    out = []
    for p in root.rglob("*"):
        if p.is_file():
            blob = gzip.decompress(p.read_bytes()) if p.suffix == ".gz" else p.read_bytes()
            if any(v.encode() in blob for v in values):
                out.append(str(p.relative_to(root)))
    return out


SF_EVENTS = [
    {"event_type": "PASSWORD_COMPROMISED", "module": "sfp_leaks", "data": f"jo@acme.com:{PLANTED} [Breach]", "source_data": "jo@acme.com", "scan_target": "acme.com"},
    {"event_type": "LEAKSITE_CONTENT", "module": "sfp_pastebin", "data": f"db_password={PLANTED}", "source_data": "https://paste.example/1", "scan_target": "acme.com"},
    {"event_type": "EMAILADDR", "module": "sfp_email", "data": "jo@acme.com", "source_data": f"db_password={PLANTED}", "scan_target": "acme.com"},
    {"event_type": "RAW_RIR_DATA", "module": "sfp_leaks", "data": json.dumps({"password": PLANTED}), "source_data": "acme.com", "scan_target": "acme.com"},
    {"event_type": "LEAKSITE_URL", "module": "sfp_pastebin", "data": "https://paste.example/1", "source_data": "acme.com", "scan_target": "acme.com"},
    {"event_type": "INTERNET_NAME", "module": "sfp_dns", "data": "new.acme.com", "source_data": "acme.com", "scan_target": "acme.com"},
]


def test_spiderfoot_keeps_where_a_leak_was_seen_but_not_what_leaked(env):
    env.replies.update({"ping": {}, "startscan": ["SUCCESS", "1"], "scanstatus": [0, 0, 0, 0, 0, "FINISHED"], "scanexport": SF_EVENTS})
    counts = asyncio.run(spiderfoot.st_spiderfoot(env.c))
    assert holding(env.data, PLANTED) == []
    assert counts["findings"] == 3 and counts["new_hosts"] == 1
    by = {r["title"]: r for r in rows(env)}
    pw = by["SpiderFoot: Compromised password reported"]
    assert pw["severity"] == "high" and "sfp_leaks" in pw["evidence_ref"] and "jo@acme.com" in pw["evidence_ref"]
    assert by["SpiderFoot: Your data referenced on a leak/paste site"]["evidence_ref"] == "https://paste.example/1"
    kept = json.loads((env.run_dir / "spiderfoot/events.json").read_text())
    assert [e["event_type"] for e in kept] == [e["event_type"] for e in SF_EVENTS]      # every event is still listed
    assert kept[5]["data"] == "new.acme.com"


LEAKIX = {"Services": [{"host": "app.acme.com", "ip": "192.0.2.1", "port": "80", "event_source": "HttpPlugin", "summary": f"Set-Cookie: {PLANTED}"}],
          "Leaks": [{"host": "app.acme.com", "ip": "192.0.2.1", "port": "9200", "event_source": "ElasticSearchOpenPlugin", "summary": f"password: {PLANTED}",
                     "service": {"credentials": {"password": PLANTED}, "software": {"name": "Elasticsearch", "version": "7.1"}},
                     "leak": {"type": "open_database", "severity": "high", "dataset": {"rows": 12, "ransom_notes": [PLANTED]}}}]}


def test_leakix_keeps_the_service_and_severity_but_not_the_contents(env):
    env.replies["leakix.net"] = LEAKIX
    counts = asyncio.run(feeds.st_feeds(env.c))
    assert counts["leakix_leaks"] == 1 and counts["leakix_services"] == 1
    assert holding(env.data, PLANTED) == []
    f = rows(env)[0]
    assert f["severity"] == "high" and f["host"] == "app.acme.com" and "192.0.2.1:9200" in f["evidence_ref"]
    leak = json.loads((env.run_dir / "intel/feeds_raw.json").read_text())["leakix:acme.com"]["Leaks"][0]
    assert leak["leak"] == {"type": "open_database", "severity": "high", "dataset": {"rows": 12}}
    assert leak["service"]["software"]["version"] == "7.1"


def write_bbot(folder):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "output.json").write_text("".join(json.dumps(e) + "\n" for e in (FINDING, CHILD)) + json.dumps(FINDING)[:-40])   # the last line was cut off
    line = "[FINDING] " + json.dumps(FINDING["data_json"]) + "\n"
    (folder / "scan.log").write_text("[INFO] started\n" + line + "[INFO] done\n")
    (folder / "asset-inventory.csv").write_text(f"app.acme.com,{BADSECRETS}\n")
    with gzip.open(folder / "debug.log.1.gz", "wt") as fh:
        fh.write(line)


@pytest.mark.parametrize("ends", [0, rmod.StageFailed("timeout"), rmod.StageCancelled()], ids=["finished", "timed out", "cancelled"])
def test_a_bbot_pass_leaves_no_secret_in_its_folder_however_it_ends(env, ends):
    async def run(stage, argv, timeout_s, **kw):
        if "--dry-run" in argv:
            (env.run_dir / "logs").mkdir(exist_ok=True)
            (env.run_dir / "logs/bbot_light.log").write_text("Loaded 1 scan modules (badsecrets)\n")
            return 0
        write_bbot(env.run_dir / "bbot/active")
        if isinstance(ends, Exception):
            raise ends
        return ends
    env.c.runner.run = run
    try:
        asyncio.run(bbot._bbot_pass(env.c, "active", ["app.acme.com"], ["badsecrets"], active=True))
    except rmod.StageCancelled:
        pass
    assert holding(env.data, PLANTED) == []
    first = json.loads((env.run_dir / "bbot/active/output.json").read_text().splitlines()[0])
    assert first["data_json"]["description"] == CLEAN_TITLE and first["data_json"]["url"] == "https://app.acme.com/"
    assert (env.run_dir / "bbot/active/scan.log").read_text().endswith("[INFO] done\n")


def test_every_finding_log_line_and_event_is_filtered(env):
    from asm.findings import record
    db = env.c.db()
    record(db, "s1", "web", "high", BADSECRETS, "app.acme.com", "bbot:badsecrets", f"https://app.acme.com/?t={JWT}")
    db.close()
    env.c.runner.event("bbot_light", "[FINDING] " + BADSECRETS, "log")

    class Proc:
        def __init__(self, lines):
            self.stdout = self.gen(lines)

        async def gen(self, lines):
            for ln in lines:
                yield ln
    log = env.run_dir / "x.log"
    asyncio.run(env.c.runner._pump(Proc([f"[FINDING] {BADSECRETS}\n".encode(), f"token {JWT}\n".encode()]), "bbot_light", log, None))
    assert holding(env.data, PLANTED, JWT) == []
    assert rows(env)[0]["title"] == CLEAN_TITLE


@pytest.mark.parametrize("text", [
    "Extracted Data: [2.4.49]", "Product: Apache", "Subdomain takeover. Confidence: [CONFIRMED]", "eyjafjalla.acme.com.example.org",
    "https://app.acme.com/surveyJsIntegration.bootstrap.js", "apikeyJsonResponse.properties.value", "Redis answers without a password", "Verified AWS secret in a public GitHub repository", "Secret Type: [ASP.NET machineKey]", ""])
def test_ordinary_text_is_left_alone(text):
    from asm.leaked_secrets import hide
    assert hide(text) == text


@pytest.mark.parametrize("text", [
    BADSECRETS, BADSECRETS[:130], f"Raw result: [{PLANTED}] RawV2 result: [{PLANTED}]", f"[exposed-config] Extracted Data: [{PLANTED}]",
    f"Hash key: [{PLANTED}] Encryption key: [{PLANTED}] KDF: [x]", json.dumps(FINDING), JWT])
def test_known_secret_formats_are_hidden_and_hiding_twice_changes_nothing(text):
    from asm.leaked_secrets import hide
    once = hide(text)
    assert PLANTED not in once and JWT not in once
    assert hide(once) == once


def test_saved_scans_are_cleaned_on_upgrade(env):
    from asm.findings import fingerprint
    db = DB(env.db_path)
    db.run("DELETE FROM schema_version WHERE version >= 30")       # a database from before the clean-up
    db.run("ALTER TABLE findings DROP COLUMN status_reason")          # added by 037
    db.run("ALTER TABLE triage DROP COLUMN ticket_at")                # added by 038
    db.run("PRAGMA secure_delete = OFF")

    def old(tool, title, evidence, status="observation"):
        fid = db.run("INSERT INTO findings (scan_id, area, severity, title, host, source_tool, evidence_ref, status, fingerprint) "
                     "VALUES ('s1', 'intel', 'high', ?, 'app.acme.com', ?, ?, ?, ?)", title, tool, evidence, status,
                     fingerprint(tool, "intel", title, ["app.acme.com"])).lastrowid
        db.run("INSERT INTO finding_hosts (finding_id, host, first_seen) VALUES (?, 'app.acme.com', '2025-01-01')", fid)
        return fid
    fids = [old("spiderfoot", "SpiderFoot: Compromised password reported", f"jo@acme.com:{PLANTED}"),
            old("leakix", "LeakIX reports an exposed db (open_database)", f"192.0.2.1:9200 password: {PLANTED}"),
            old("bbot:badsecrets", BADSECRETS[:500], "https://app.acme.com/", "false_positive"),
            old("webfiles", "Exposed .env", "https://app.acme.com/.env")]
    bad_host = f"ftp://jo:{PLANTED}@ftp.acme.com"                   # the old code took any text ending in the domain for a host
    fids.append(old("spiderfoot", "SpiderFoot: Host on a blocklist", "listed"))
    db.run("UPDATE findings SET host = ? WHERE id = ?", bad_host, fids[4])
    db.run("INSERT INTO finding_hosts (finding_id, host) VALUES (?, ?)", fids[4], bad_host)
    db.run("INSERT INTO host_clock (scan_id, host, priority, since) VALUES ('s1', ?, 'P2', '2026-01-01')", bad_host)
    db.run("INSERT INTO triage (scan_id, host, note) VALUES ('s1', ?, 'mine')", bad_host)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s2', 'acme.com', 'completed', '2026-01-02', 's2')")
    db.run("INSERT INTO host_clock (scan_id, host, priority, since) VALUES ('s2', ?, 'P2', '2026-01-01')", bad_host)     # copied forward by a re-scan
    db.run("INSERT INTO ai_outputs (scan_id, feature, content, created_at) VALUES ('s2', 'appendix', ?, '2026-01-02')", f"{bad_host} is listed.")
    db.run("INSERT INTO overview_cache (scan_id, summary) VALUES ('s1', ?)", json.dumps({"host": bad_host}))
    db.run("INSERT INTO events (scan_id, stage_key, ts, level, message) VALUES ('s1', 'bbot_light', '2026-01-01', 'log', ?)", BADSECRETS)
    for fid in fids:
        db.run("INSERT INTO ai_findings (scan_id, finding_id, content, created_at) VALUES ('s1', ?, ?, '2026-01-01')", fid,
               f"The password {PLANTED} leaked." if fid != fids[3] else "Remove the file.")
    db.close()
    write_bbot(env.run_dir / "bbot/active")
    write_bbot(env.run_dir / "bbot/active.1")
    (env.run_dir / "logs").mkdir()
    (env.run_dir / "logs/bbot_light.log").write_text(BADSECRETS + "\n")
    env.c.file("spiderfoot/events.json").write_text(json.dumps(SF_EVENTS))
    env.c.file("intel/feeds_raw.json").write_text(json.dumps({"leakix:acme.com": LEAKIX, "netlas:acme.com:0": {"items": []}}))
    env.c.file("reports/board.pdf").write_bytes(b"%PDF")
    write_bbot(env.run_dir / "code_secrets/scan")                  # left behind by a killed run
    outside = env.data.parent / "outside.log"
    outside.write_text(BADSECRETS)
    (env.run_dir / "logs/link.log").symlink_to(outside)

    migrate(env.db_path)

    (env.run_dir / "logs/link.log").unlink()
    assert holding(env.data, PLANTED) == []
    assert outside.read_text() == BADSECRETS                       # never follows a link out of the run folder
    got = rows(env)
    assert [r["id"] for r in got] == fids
    assert "192.0.2.1:9200" in got[1]["evidence_ref"]
    assert got[2]["title"] == CLEAN_TITLE and got[2]["status"] == "false_positive"
    # the next scan's finding has the same identity, so its first-seen date and verdict carry over
    assert got[2]["fingerprint"] == fingerprint("bbot:badsecrets", "intel", CLEAN_TITLE, ["app.acme.com"])
    assert got[3]["evidence_ref"] == "https://app.acme.com/.env"
    assert got[4]["host"] == "app.acme.com" and got[4]["fingerprint"] == fingerprint("spiderfoot", "intel", got[4]["title"], ["app.acme.com"])
    assert rows(env, "SELECT note FROM triage") == [{"note": "mine"}]
    assert [r["content"] for r in rows(env, "SELECT content FROM ai_findings")] == ["Remove the file."]
    assert any("report" in r["message"] for r in rows(env, "SELECT message FROM events WHERE level = 'warn'"))


def test_a_raw_file_cut_off_at_its_size_limit_is_emptied_on_upgrade(env):
    db = DB(env.db_path)
    db.run("DELETE FROM schema_version WHERE version >= 30")
    db.run("ALTER TABLE findings DROP COLUMN status_reason")          # added by 037
    db.run("ALTER TABLE triage DROP COLUMN ticket_at")                # added by 038
    db.close()
    env.c.file("spiderfoot/events.json").write_text(json.dumps(SF_EVENTS)[:-3])
    env.c.file("intel/feeds_raw.json").write_text(json.dumps({"leakix:acme.com": LEAKIX})[:-3])
    migrate(env.db_path)
    assert holding(env.data, PLANTED) == []


def test_a_missing_run_folder_does_not_stop_the_upgrade(env):
    env.run_dir.rmdir()
    db = DB(env.db_path)
    db.run("DELETE FROM schema_version WHERE version >= 30")
    db.run("ALTER TABLE findings DROP COLUMN status_reason")          # added by 037
    db.run("ALTER TABLE triage DROP COLUMN ticket_at")                # added by 038
    db.close()
    assert migrate(env.db_path) >= 30


# ---- cases from the security review ---------------------------------------------------------------

def test_leaked_text_that_ends_like_one_of_your_hosts_is_not_stored_as_the_host(env):
    leaked = [f"ftp://jo:{PLANTED}@ftp.acme.com", f"{PLANTED} mail.acme.com"]
    env.replies.update({"ping": {}, "startscan": ["SUCCESS", "1"], "scanstatus": [0, 0, 0, 0, 0, "FINISHED"], "scanexport": [
        {"event_type": "LEAKSITE_CONTENT", "module": "sfp_x", "data": s, "source_data": s} for s in leaked]
        + [{"event_type": "MALICIOUS_INTERNET_NAME", "module": "sfp_x", "data": "bad", "source_data": "app.acme.com", "scan_target": "acme.com"},
           {"event_type": "INTERNET_NAME", "module": "sfp_x", "data": "app.acme.com", "source_data": "acme.com", "scan_target": "acme.com"}]})
    asyncio.run(spiderfoot.st_spiderfoot(env.c))
    assert holding(env.data, PLANTED) == []
    assert [r["host"] for r in rows(env)] == [None, None, "app.acme.com"]


def test_a_pass_that_was_killed_is_cleaned_before_it_is_reused(env):
    write_bbot(env.run_dir / "bbot/active")
    env.c.reuse_output = True
    asyncio.run(bbot._bbot_pass(env.c, "active", ["app.acme.com"], ["badsecrets"], active=True))
    assert holding(env.data, PLANTED) == []


def test_a_restart_cleans_the_scans_it_interrupted(env):
    from asm.scan_run.run import mark_interrupted
    write_bbot(env.run_dir / "bbot/active")
    write_bbot(env.run_dir / "code_secrets/scan")
    session = env.run_dir / "zap/home/session/untitled1.data"          # ZAP's own database of what it fetched (#316)
    session.parent.mkdir(parents=True)
    session.write_text(PLANTED)
    db = DB(env.db_path)
    db.run("UPDATE scans SET status = 'running'")
    assert mark_interrupted(db) == 1
    db.close()
    assert holding(env.data, PLANTED) == [] and not (env.run_dir / "zap/home").exists()


def test_a_file_that_cannot_be_cleaned_does_not_keep_the_copied_repositories(env, monkeypatch):
    from asm.scan_run import run
    write_bbot(env.run_dir / "bbot/active")
    write_bbot(env.run_dir / "code_secrets/scan")
    monkeypatch.setattr(run, "scrub_tree", lambda p: (_ for _ in ()).throw(PermissionError()))
    db = DB(env.db_path)
    db.run("UPDATE scans SET status = 'running'")
    run.mark_interrupted(db)
    db.close()
    assert not (env.run_dir / "code_secrets/scan").exists()


def test_a_stopped_tool_has_exited_before_its_files_are_cleaned(env, monkeypatch):
    monkeypatch.setattr(rmod, "validate", lambda argv, ctx: None)
    late = env.run_dir / "late.txt"
    script = f"trap 'sleep 0.5; echo late > \"{late}\"; exit' TERM; echo up; while :; do sleep 0.1; done"

    async def go():
        with pytest.raises(rmod.StageFailed):
            await env.c.runner.run("x", ["bash", "-c", script], 0)
        return late.exists()                # as run() returns: the tool's last write is already done
    assert asyncio.run(go())


@pytest.mark.parametrize("line", ["/eyJ" * 250_000, ("/eyJ" + "a" * 20 + ".") * 40_000, "Secret: [" * 100_000, "Hash key: [" * 100_000,
                                  "secret (AAAA" * 80_000, "Product: " * 100_000], ids=["eyJ", "eyJ.", "secret", "key", "context", "product"])
def test_hostile_lines_are_filtered_in_linear_time(line):
    import time
    from asm.leaked_secrets import hide
    start = time.monotonic()
    hide(line)
    assert time.monotonic() - start < 2


@pytest.mark.parametrize("text", [
    f"Hash key: [a]{PLANTED}] Encryption key: [b]{PLANTED}] KDF: [x] HMAC: [True].",
    f"trufflehog searched X using \"git\" method and found verified secret (FINDING): {PLANTED}",
    json.dumps({"data": f"line\n{JWT}"}), f"https://app.acme.com/{JWT}/x", f"Secret: [{PLANTED}"])
def test_secret_formats_from_the_review(text):
    from asm.leaked_secrets import hide
    assert PLANTED not in hide(text) and JWT not in hide(text)
    assert "KDF: [x]" in hide(text) or "KDF" not in text


def test_an_unexpected_leakix_shape_keeps_the_rest_of_the_reply(env):
    odd = {"host": "app.acme.com", "service": "x", "leak": {"severity": "high", "dataset": "x"}}
    kept = feeds.stored_feeds({"leakix:acme.com": {"Leaks": ["x", odd]}})
    assert kept["leakix:acme.com"]["Leaks"] == [{"host": "app.acme.com", "leak": {"severity": "high", "dataset": {}}}]


def test_deeply_nested_json_does_not_stop_the_upgrade(env):
    db = DB(env.db_path)
    db.run("DELETE FROM schema_version WHERE version >= 30")
    db.run("ALTER TABLE findings DROP COLUMN status_reason")          # added by 037
    db.run("ALTER TABLE triage DROP COLUMN ticket_at")                # added by 038
    db.run("INSERT INTO ai_outputs (scan_id, feature, content, created_at) VALUES ('s1', 'appendix', ?, '2026-01-01')", f"Found {BADSECRETS}")
    db.close()
    deep = '{"a":' * 200_000
    env.c.file("spiderfoot/events.json").write_text(deep)
    env.c.file("bbot/active/output.json").write_text(deep + BADSECRETS)
    assert migrate(env.db_path) >= 30
    assert holding(env.data, PLANTED) == []


def test_discovery_cleans_its_bbot_folder(env, monkeypatch):
    from asm import discovery
    (env.run_dir / "scope").mkdir()
    monkeypatch.setattr(discovery, "_write_bbot_config", lambda *a: [])

    async def run(self, stage, argv, timeout_s, **kw):
        write_bbot(env.run_dir / "bbot" / argv[argv.index("-n") + 1])
        raise rmod.StageCancelled()
    monkeypatch.setattr(rmod.Runner, "run", run)
    state = SimpleNamespace(db=env.c.db, master_key=b"0" * 32, cfg=SimpleNamespace(db_path=env.db_path))
    asyncio.run(discovery.run_discovery(state, "s1", set()))
    assert list((env.run_dir / "bbot").iterdir()) and holding(env.data, PLANTED) == []


def test_one_file_that_cannot_be_cleaned_does_not_spare_the_rest(env, monkeypatch):
    from asm import leaked_secrets
    db = DB(env.db_path)
    db.run("DELETE FROM schema_version WHERE version >= 30")
    db.run("ALTER TABLE findings DROP COLUMN status_reason")          # added by 037
    db.run("ALTER TABLE triage DROP COLUMN ticket_at")                # added by 038
    db.close()
    write_bbot(env.run_dir / "bbot/active")
    env.c.file("logs/x.log").write_text(BADSECRETS)
    env.c.file("spiderfoot/events.json").write_text(json.dumps(SF_EVENTS))
    real = leaked_secrets.scrub_file

    def scrub(path):
        if path.name == "asset-inventory.csv":
            raise PermissionError
        real(path)
    monkeypatch.setattr(leaked_secrets, "scrub_file", scrub)
    migrate(env.db_path)
    assert holding(env.data, PLANTED) == ["runs/s1/bbot/active/asset-inventory.csv"]
    assert any("PermissionError" in r["message"] for r in rows(env, "SELECT message FROM events"))


def test_a_cancelled_pass_stays_cancelled_when_its_files_cannot_be_cleaned(env, monkeypatch):
    def scrub(root):
        raise PermissionError
    monkeypatch.setattr(rmod, "scrub_tree", scrub)
    env.c.runner.scrub("bbot_light", env.run_dir / "bbot/active")      # called in a finally: raising would replace the cancel
    assert [r["level"] for r in rows(env, "SELECT level FROM events")] == ["error"]
