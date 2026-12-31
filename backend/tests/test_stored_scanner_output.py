"""#302, #303: ZAP and Netlas quote what they saw, which can be a secret. Each test plants a made-up value where the tool
would report it (the shapes are from a run of the pinned ZAP 2.17.0), then searches everything stored for it."""
import asyncio
import html
import json

import pytest

from asm import runner as rmod
from asm.db import DB, migrate
from asm.evidence import build_evidence
from asm.scan_run.run import mark_interrupted
from asm.scan_run.stages import feeds, zap
from tests.test_leaked_secrets import PLANTED, env, holding  # noqa: F401 -- env is a fixture

URL = f"https://jo:{PLANTED}@app.acme.com/p;jsessionid={PLANTED}?password={PLANTED}&token={PLANTED}#x"


def alert(pid, name, **inst):
    return {"pluginid": pid, "name": name, "riskdesc": "Low (Medium)", "count": "1", "solution": "Fix it.",
            "otherinfo": inst.get("otherinfo", ""), "instances": [{"uri": URL, "nodeName": "https://app.acme.com/p (password,token)", "method": "GET", **inst}]}


REPORT = {"@version": "2.17.0", "sequences": [{"steps": [{"original": {"uri": URL}}]}], "site": [{"@name": "https://app.acme.com", "@host": "app.acme.com", "alerts": [
    alert("10027", "Suspicious Comments", evidence="admin", otherinfo=f'detected in likely comment: "<!-- admin {PLANTED} -->"'),
    alert("10052", "X-ChromeLogger-Data", evidence=PLANTED),
    alert("10017", "Cross-Domain JavaScript", param=f"https://cdn.example.org/a.js?key={PLANTED}", evidence=f'<script src="https://cdn.example.org/a.js?key={PLANTED}">'),
    alert("40018", "SQL Injection", param="id", attack=f"{PLANTED} AND 1=1 -- "),
    alert("99999", "A rule added later", evidence=PLANTED, surprise=PLANTED),
    alert("10020", "X-Frame-Options in a meta tag", evidence=f'<meta http-equiv="X-Frame-Options" content="DENY" data-key="{PLANTED}">'),
    alert("10055", "CSP", param="Content-Security-Policy", evidence=f"script-src 'unsafe-inline'; report-uri c.example/r?key={PLANTED}", otherinfo=f"see https://c.example/r?key={PLANTED}"),
    alert("10010", "Cookie without a name", param="", evidence=f"Set-Cookie: {PLANTED}"),
    alert("10011", "Cookie", param="sid", evidence="Set-Cookie: sid"),
    alert("10029", "Cookie Poisoning", param="token", otherinfo=f"token={PLANTED}"),
    alert("10036", "Server header", evidence="nginx/1.18.0"),
    alert("10035", "HSTS", evidence="max-age=0; includeSubDomains", param=""),
]}]}


def row(label, value):
    return f'<tr>\n<td width="20%"\n\t\tclass="indent2">{label}</td>\n<td width="80%">{html.escape(value)}</td>\n</tr>\n'


def report_html():
    u = html.escape(URL)
    out = "<html><h3>Alert Detail</h3><table>"
    for a in REPORT["site"][0]["alerts"]:
        i = a["instances"][0]
        out += f'<tr><th class="risk-1">{a["name"]}</th></tr><tr><td width="20%"\n class="indent1">URL</td>\n<td width="80%"><a href="{u}">{u}</a></td></tr>'
        out += row("Method", "GET") + row("Parameter", i.get("param", "")) + row("Attack", i.get("attack", "")) + row("Evidence", i.get("evidence", ""))
        out += row("Other Info", i.get("otherinfo", ""))
    return out + "</table></html>"


def write_reports(env):  # noqa: F811
    env.c.file("zap/zap-estate.json").write_text(json.dumps(REPORT))
    env.c.file("zap/zap-estate.html").write_text(report_html())


def before_the_clean_up(env):  # noqa: F811
    db = DB(env.db_path)
    db.run("DELETE FROM schema_version WHERE version >= 31")
    db.run("ALTER TABLE findings DROP COLUMN status_reason")          # added by 037
    db.run("ALTER TABLE triage DROP COLUMN ticket_at")                # added by 038
    db.close()


@pytest.mark.parametrize("ends", [None, rmod.StageFailed("timeout"), rmod.StageCancelled()], ids=["finished", "timed out", "cancelled"])
def test_the_zap_stage_leaves_no_secret_in_its_reports_however_it_ends(env, monkeypatch, ends):  # noqa: F811
    async def run(*a, **kw):
        write_reports(env)
        if ends:
            raise ends
    env.c.runner.run = run
    env.c.results = {}
    monkeypatch.setattr(zap, "zap_targets", lambda c: ["https://app.acme.com/"])
    monkeypatch.setattr(zap, "_spa_hosts", lambda c: set())
    if ends:
        with pytest.raises(type(ends)):
            asyncio.run(zap.st_zap(env.c))
    else:
        assert asyncio.run(zap.st_zap(env.c))["alerts"] == 12
    assert holding(env.data, PLANTED) == []
    ev = build_evidence({"source_tool": "zap", "evidence_ref": "zap:10052", "host": "app.acme.com"}, env.run_dir)
    assert ev["location"] == "https://app.acme.com/p;jsessionid=[removed]?password=[removed]&token=[removed]#x"
    assert ev["observed"] == zap.WITHHELD


def test_harmless_zap_evidence_is_kept_and_cleaning_twice_changes_nothing(env):  # noqa: F811
    write_reports(env)
    zap.clean_reports(env.run_dir / "zap")
    once = [(env.run_dir / "zap" / f).read_text() for f in ("zap-estate.json", "zap-estate.html")]
    by = {a["pluginid"]: a["instances"][0] for a in json.loads(once[0])["site"][0]["alerts"]}
    assert by["10036"]["evidence"] == "nginx/1.18.0" and by["10035"]["evidence"] == "max-age=0; includeSubDomains"
    assert by["10055"]["evidence"] == "script-src 'unsafe-inline'; report-uri c.example/r?key=[removed]"
    assert by["10020"]["evidence"] == by["10029"]["evidence"] == by["10010"]["evidence"] == zap.WITHHELD
    assert by["10011"]["evidence"] == "Set-Cookie: sid"
    assert by["40018"]["param"] == "id" and by["40018"]["evidence"] == zap.WITHHELD       # the attack string can carry the page's own value
    assert by["10017"]["param"] == "https://cdn.example.org/a.js?key=[removed]"
    assert "Suspicious Comments" in once[1] and ">id</td>" in once[1]
    zap.clean_reports(env.run_dir / "zap")
    assert [(env.run_dir / "zap" / f).read_text() for f in ("zap-estate.json", "zap-estate.html")] == once


@pytest.mark.parametrize("text", [json.dumps(REPORT)[:-9], "[]", '{"site": [null]}', '{"site": {"alerts": 3}}'])
def test_a_zap_report_that_cannot_be_read_is_deleted(env, text):  # noqa: F811
    write_reports(env)
    (env.run_dir / "zap/zap-estate.json").write_text(text)
    zap.clean_reports(env.run_dir / "zap")
    assert holding(env.data, PLANTED) == []


def test_a_half_written_html_report_is_cleaned(env):  # noqa: F811
    text = report_html()
    cut = text.rindex(PLANTED) + len(PLANTED)
    env.c.file("zap/zap-estate.html").write_text(text[:cut])
    zap.clean_reports(env.run_dir / "zap")
    assert holding(env.data, PLANTED) == []


NETLAS = {"items": [{"data": {"host": "new.acme.com", "ip": "192.0.2.1", "port": 443, "protocol": "https", "cve": [{"name": "CVE-2023-1111", "description": PLANTED}],
                              "http": {"body": f"password: {PLANTED}", "headers": {"set-cookie": [PLANTED]}}}, "highlight": {"http.body": PLANTED}}], "took": 3}


def test_netlas_keeps_where_and_which_cves_but_not_the_page(env):  # noqa: F811
    env.c.secrets = {"netlas": "k"}
    env.replies["netlas.io"] = NETLAS
    assert asyncio.run(feeds.st_feeds(env.c))["netlas_records"] == 1
    assert holding(env.data, PLANTED) == []
    kept = json.loads((env.run_dir / "intel/feeds_raw.json").read_text())["netlas:acme.com:0"]
    assert kept == {"items": [{"data": {"host": "new.acme.com", "ip": "192.0.2.1", "port": 443, "protocol": "https", "cve": [{"name": "CVE-2023-1111"}]}}]}
    assert json.loads((env.run_dir / "intel/netlas_cves.json").read_text()) == {"192.0.2.1": ["CVE-2023-1111"]}


def test_saved_scans_are_cleaned_on_upgrade(env):  # noqa: F811
    write_reports(env)
    leakix = {"Services": [], "Leaks": [{"host": "app.acme.com", "leak": {"type": "open_database", "dataset": {}}}]}       # already cleaned by migration 030
    env.c.file("intel/feeds_raw.json").write_text(json.dumps({"netlas:acme.com:0": NETLAS, "leakix:acme.com": leakix}))
    outside = env.data.parent / "outside.json"
    outside.write_text(json.dumps(REPORT))
    other = env.run_dir.parent / "s2" / "zap"
    other.mkdir(parents=True)
    (other / "zap-estate.json").symlink_to(outside)
    before_the_clean_up(env)
    db = DB(env.db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s2', 'acme.com', 'completed', '2026-01-02', 's2')")
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s3', 'acme.com', 'completed', '2026-01-02', 'gone')")
    db.close()
    migrate(env.db_path)
    (other / "zap-estate.json").unlink()
    assert holding(env.data, PLANTED) == []
    assert json.loads(outside.read_text()) == REPORT                # never follows a link out of the run folder
    kept = json.loads((env.run_dir / "intel/feeds_raw.json").read_text())
    assert kept["leakix:acme.com"] == leakix and kept["netlas:acme.com:0"]["items"][0]["data"]["host"] == "new.acme.com"


def test_one_scan_that_cannot_be_cleaned_does_not_stop_the_upgrade(env, monkeypatch):  # noqa: F811
    write_reports(env)
    before_the_clean_up(env)
    monkeypatch.setattr(zap, "clean_reports", lambda p: (_ for _ in ()).throw(PermissionError()))
    assert migrate(env.db_path) >= 31
    db = DB(env.db_path)
    assert any("Delete the scan" in r["message"] for r in db.all("SELECT message FROM events WHERE level = 'warn'"))
    db.close()


def test_a_restart_cleans_the_zap_reports_of_the_scan_it_interrupted(env):  # noqa: F811
    write_reports(env)
    db = DB(env.db_path)
    db.run("UPDATE scans SET status = 'running'")
    assert mark_interrupted(db) == 1
    db.close()
    assert holding(env.data, PLANTED) == []


def test_a_clean_up_that_fails_is_reported_and_does_not_hide_how_the_stage_ended(env, monkeypatch):  # noqa: F811
    async def run(*a, **kw):
        write_reports(env)
        raise rmod.StageCancelled()
    env.c.runner.run = run
    env.c.results = {}
    monkeypatch.setattr(zap, "zap_targets", lambda c: ["https://app.acme.com/"])
    monkeypatch.setattr(zap, "_spa_hosts", lambda c: set())
    real = zap.os.replace
    monkeypatch.setattr(zap.os, "replace", lambda a, b: (_ for _ in ()).throw(OSError()) if str(b).endswith(".json") else real(a, b))
    with pytest.raises(rmod.StageCancelled):
        asyncio.run(zap.st_zap(env.c))
    assert holding(env.run_dir, PLANTED) == ["zap/zap-estate.json"]        # the other report is still cleaned
    db = DB(env.db_path)
    assert any("Delete the scan" in r["message"] for r in db.all("SELECT message FROM events WHERE level = 'warn'"))
    db.close()
