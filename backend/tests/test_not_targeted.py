"""#467, #476: a host or port a stage didn't target says nothing about its earlier finding, unless the service is shown gone."""
import asyncio
import json
import urllib.error
from types import SimpleNamespace

import pytest

from asm import findings as fmod, runner as rmod
from asm.db import DB, migrate
from asm.runner import StageFailed
from asm.scan_run.context import Ctx
from asm.scan_run.intake import NOT_ASKED, _clear, _upsert_asset
from asm.scan_run.stages import admin_pages, agent_probe as ap, api_docs, intel, js_keys, port_check as pc, service_auth as sa, tls, tls_deep, webfiles, zap
from asm.scan_run.stages.port_check import _closed, not_targeted
from asm.scan_view.age import checked, earlier_findings, scan_row, unvisited
from asm.scan_view.model import coverage_gaps
from asm.settings_model import Settings
from asm.stages import stage_of_tool
from test_agent_probe import ctx as agent_ctx  # noqa: F401
from test_service_auth import IP, ctx as service_ctx, fake_net  # noqa: F401

HOST = "mcp.acme.com"


def earlier(c, tool, ref, host, **asset):
    """A finding from a scan before this one."""
    db = c.db()
    try:
        db.run("INSERT INTO scans (rowid, id, root_domain, status, created_at, run_dir) VALUES (0, 's0', 'acme.com', 'completed', '2025-01-01', '/tmp')")
        _upsert_asset(db, "s0", host, **asset)
        fmod.record(db, "s0", "exposure", "high", "open", host, tool, ref)
        return fmod.load(db, "s0")[0]
    finally:
        db.close()


def now(c, host, **asset):
    db = c.db()
    try:
        _upsert_asset(db, c.scan_id, host, **asset)
    finally:
        db.close()


def naabu(c, ip, *ports, status="done", tried=None):
    db = c.db()
    try:
        db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'port_check', ?)", c.scan_id, status)
    finally:
        db.close()
    c.file("services/port_check.json").write_text(json.dumps({ip: {"open": list(ports)} | ({} if tried is None else {"tried": tried})}))


def reads_resolved(f, stage, summary):
    rows = {stage: {"summary": json.dumps(summary)}}
    return checked(f, {stage: "done"}, unvisited(rows))


@pytest.mark.parametrize("case,resolved", [("asked", True), ("down", False), ("capped", False), ("not in the scan", True),
                                           ("no row yet", False),     # a passing DNS failure: the name is still on the target list (#479)
                                           ("web port closed", True), ("nothing open", False)])
def test_agent_probe(agent_ctx, monkeypatch, case, resolved):  # noqa: F811
    c = agent_ctx
    f = earlier(c, "agent-probe", "x", HOST, ips=[IP], web_url=f"https://{HOST}/", is_live=1)
    if case == "not in the scan":
        c.light_hosts.discard(HOST)
    elif case != "no row yet":
        now(c, HOST, ips=[IP])
    targets = [(HOST, f"https://{HOST}/")] if case == "asked" else [("ai.acme.com", "https://ai.acme.com/")]
    if case == "capped":
        now(c, HOST, web_url=f"https://{HOST}/", is_live=1)
    if case == "web port closed":
        naabu(c, IP, 22)
    if case == "nothing open":      # a host that is down looks like this too
        naabu(c, IP)
    monkeypatch.setattr(ap, "agent_targets", lambda _: targets)
    monkeypatch.setattr(ap, "_pin", lambda h: IP)
    monkeypatch.setattr(ap, "_send", lambda *a, **k: {"status": 404, "message": None, "session": None})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    assert reads_resolved(f, "agent_probe", asyncio.run(ap.st_agent_probe(c))) is resolved


@pytest.mark.parametrize("case,resolved", [("asked", True), ("not reported", False), ("port closed", True), ("nothing open", False),
                                           ("address left", True)])
def test_service_auth(service_ctx, monkeypatch, case, resolved):  # noqa: F811
    c = service_ctx
    port = 6379 if case == "asked" else 11211
    f = earlier(c, "service-auth", f"{IP}:{port} auth_required: no", "db.acme.com", ips=[IP])
    if case == "port closed":
        now(c, "db.acme.com", ports=[11211])
        naabu(c, IP, 22, tried=[22, 11211])
    if case == "nothing open":
        now(c, "db.acme.com", ports=[11211])
        naabu(c, IP)
    if case == "address left":
        db = c.db()
        try:
            db.run("UPDATE assets SET ips = '[\"93.184.216.99\"]' WHERE scan_id = 's1'")
        finally:
            db.close()
    fake_net(monkeypatch, {6379: b"-NOAUTH\r\n", 9200: (401, b"")})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    assert reads_resolved(f, "service_auth", asyncio.run(sa.st_service_auth(c))) is resolved


def test_a_rerun_keeps_what_it_did_not_target(service_ctx, monkeypatch):  # noqa: F811
    c = service_ctx
    db = c.db()
    try:
        fmod.record(db, "s1", "exposure", "high", "open", "db.acme.com", "service-auth", f"{IP}:11211 auth_required: no")
    finally:
        db.close()
    fake_net(monkeypatch, {6379: b"-NOAUTH\r\n", 9200: (401, b"")})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    assert asyncio.run(sa.st_service_auth(c))["not_targeted"] == [f"greeting:{IP}:11211"]
    db = c.db()
    try:
        assert len(db.all("SELECT 1 FROM findings WHERE source_tool = 'service-auth'")) == 1
    finally:
        db.close()


@pytest.mark.parametrize("status", ["failed", "cancelled", "skipped", "running"])
def test_a_report_from_a_port_scan_that_did_not_finish_closes_nothing(service_ctx, status):  # noqa: F811
    now(service_ctx, "db.acme.com", ports=[11211])
    naabu(service_ctx, IP, 22, status=status)
    assert not _closed(service_ctx, IP, 11211)


def test_a_pasted_ip_without_an_asset_row_has_not_left_the_scan(service_ctx, monkeypatch):  # noqa: F811
    c, ip = service_ctx, "93.184.216.77"
    f = earlier(c, "service-auth", f"{ip}:6379 auth_required: no", ip, ips=[ip])
    monkeypatch.setattr(sa, "_own_ips", lambda _: {IP: ["db.acme.com"], ip: []})
    fake_net(monkeypatch, {6379: b"-NOAUTH\r\n", 9200: (401, b"")})

    async def confirmed(*a, **k):
        return None
    monkeypatch.setattr(c.runner, "await_confirmation", confirmed)
    monkeypatch.setattr(sa, "targets", lambda _: [(IP, 6379, ["db.acme.com"], "")])
    assert not reads_resolved(f, "service_auth", asyncio.run(sa.st_service_auth(c)))


def test_a_stored_web_url_with_a_bad_port_leaves_the_port_unknown(agent_ctx):  # noqa: F811
    c = agent_ctx
    f = earlier(c, "agent-probe", "x", HOST, ips=[IP])
    db = c.db()
    try:
        db.run("UPDATE assets SET web_url = ? WHERE scan_id = 's0'", f"https://{HOST}:99999/")
    finally:
        db.close()
    now(c, HOST, ips=[IP])
    naabu(c, IP, 22)
    assert not_targeted(c, ap.TOOL, set()) == {HOST: [f["id"]]}


def web_ctx(tmp_path):
    """A real Ctx: one live host the stages are given, HOST in the scan but not live."""
    migrate(tmp_path / "asm.db")
    db = DB(tmp_path / "asm.db")
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
        _upsert_asset(db, "s1", "www.acme.com", is_live=1, web_url="https://www.acme.com/", ips=[IP])
        _upsert_asset(db, "s1", HOST, ips=[IP])
    finally:
        db.close()

    async def run(stage, argv, *a, **k):
        if stage == "tls_deep":
            c.file(f"tls/testssl/{argv[-1]}.json").write_text(json.dumps([{"id": "overall_grade", "severity": "OK", "finding": "A"}]))
        if stage == "zap":
            (tmp_path / "zap/zap-estate.json").write_text(json.dumps({"site": [{"@name": "https://www.acme.com", "alerts": []}]}))

    async def nothing(*a, **k):
        return None
    c = Ctx(state=SimpleNamespace(db=lambda: DB(tmp_path / "asm.db"), cfg=SimpleNamespace(browser_proxy_port=0)), scan_id="s1",
            run_dir=tmp_path, runner=rmod.Runner(tmp_path / "asm.db", "s1", tmp_path, []),
            providers=SimpleNamespace(http_page=nothing, http_json=nothing), settings=Settings(), options={}, roots=["acme.com"],
            light_hosts=["www.acme.com"], dns_hosts=[], exclusions=[], secrets={})
    c.runner.run = run
    return c


STAGE_OF = {"zap": zap.st_zap, "tlsx": tls.st_tls, "testssl": tls_deep.st_tls_deep, "webfiles": webfiles.st_webfiles,
            "admin-pages": admin_pages.st_admin_pages, "api-docs": api_docs.st_api_docs, "js-keys": js_keys.st_js_keys,
            "intel-cve": intel.st_intel}


def with_cpe(c, f):
    db = c.db()
    try:
        db.run("UPDATE findings SET cpe = 'cpe:2.3:a:f5:nginx:1.0'")
    finally:
        db.close()
    return {**f, "cpe": "cpe:2.3:a:f5:nginx:1.0"}


def run_stage(c, tool):
    if tool == "intel-cve":
        c.file("tech/cpes.json").write_text("{}")
    summary = asyncio.run(STAGE_OF[tool](c))
    stage = stage_of_tool(tool).key
    return stage, summary


@pytest.mark.parametrize("tool", list(STAGE_OF))
def test_a_host_a_stage_did_not_target_is_not_resolved(tmp_path, tool):
    c = web_ctx(tmp_path)
    f = earlier(c, tool, "x", HOST, ips=[IP], web_url=f"https://{HOST}/", is_live=1)
    if tool == "intel-cve":
        f = with_cpe(c, f)
    stage, summary = run_stage(c, tool)
    assert not reads_resolved(f, stage, summary)


@pytest.mark.parametrize("listed", [True, False])
@pytest.mark.parametrize("tool", list(STAGE_OF))
def test_a_listed_name_with_no_asset_row_is_not_resolved(tmp_path, tool, listed):
    """A passing DNS failure leaves a name on the target list without a row (#496). One that left the list is gone."""
    c, name = web_ctx(tmp_path), "Flaky.acme.com"
    if listed:
        c.light_hosts.append(name)
    f = earlier(c, tool, "x", name.lower(), ips=[IP], web_url=f"https://{name.lower()}/", is_live=1)
    if tool == "intel-cve":
        f = with_cpe(c, f)
    assert reads_resolved(f, *run_stage(c, tool)) is not listed


@pytest.mark.parametrize("tool", ["zap", "tlsx", "intel-cve"])
def test_a_rerun_keeps_an_untargeted_hosts_finding_and_leaves_earlier_scans_alone(tmp_path, tool):
    c = web_ctx(tmp_path)
    old = earlier(c, tool, "x", HOST, ips=[IP])
    db = c.db()
    try:
        fmod.record(db, "s1", "web", "medium", "open", HOST, tool, "x")
        if tool == "intel-cve":
            db.run("UPDATE findings SET cpe = 'cpe:2.3:a:f5:nginx:1.0'")
    finally:
        db.close()
    run_stage(c, tool)
    db = c.db()
    try:
        refs = {r["scan_id"]: r["evidence_ref"] for r in db.all("SELECT scan_id, evidence_ref FROM findings")}
    finally:
        db.close()
    assert set(refs) == {"s0", "s1"} and refs["s1"] == "x" + NOT_ASKED and refs["s0"] == old["evidence_ref"]


@pytest.mark.parametrize("tool", ["zap", "webfiles"])
def test_a_closed_web_port_still_reads_resolved(tmp_path, tool):
    c = web_ctx(tmp_path)
    f = earlier(c, tool, "x", HOST, ips=[IP], web_url=f"https://{HOST}/")
    naabu(c, IP, 22)
    assert reads_resolved(f, *run_stage(c, tool))


def test_a_host_a_stage_did_target_still_reads_resolved(tmp_path):
    c = web_ctx(tmp_path)
    f = earlier(c, "zap", "x", "www.acme.com", ips=[IP])
    assert reads_resolved(f, *run_stage(c, "zap"))


def test_shodans_cves_are_not_held_back_by_a_host_that_is_not_live(tmp_path):
    c = web_ctx(tmp_path)
    f = earlier(c, "intel-cve", "x", HOST, ips=[IP])       # no cpe: found by address, not from a page
    assert reads_resolved(f, *run_stage(c, "intel-cve"))


def test_an_app_service_note_from_dns_alone_still_reads_resolved(tmp_path):
    c = web_ctx(tmp_path)
    f = earlier(c, "admin-pages", "x", HOST, ips=[IP])
    db = c.db()
    try:
        db.run("UPDATE findings SET title = ?", admin_pages.APP_SERVICE)
    finally:
        db.close()
    f["title"] = admin_pages.APP_SERVICE
    assert reads_resolved(f, *run_stage(c, "admin-pages"))


def test_more_kept_ids_than_sqlite_nests_expressions_deep(tmp_path):
    c = web_ctx(tmp_path)
    db = c.db()
    try:
        with db.tx():
            ids = [fmod.record(db, "s1", "web", "medium", "open", HOST, "zap", "x") for _ in range(1500)]
            fmod.record(db, "s1", "web", "medium", "gone", HOST, "zap", "x")
            _clear(db, "s1", "zap", keep=ids)
        assert [r["id"] for r in db.all("SELECT id FROM findings ORDER BY id")] == ids
        assert {r["evidence_ref"] for r in db.all("SELECT evidence_ref FROM findings")} == {"x" + NOT_ASKED}
    finally:
        db.close()


@pytest.mark.parametrize("fetched,resolved", [(True, True), (False, False)])
def test_software_cves_are_checked_only_where_the_page_was_fetched(tmp_path, fetched, resolved):
    c = web_ctx(tmp_path)
    f = with_cpe(c, earlier(c, "intel-cve", "x", "www.acme.com", ips=[IP]))     # live in this scan either way
    c.file("tech/fingerprints.json").write_text(json.dumps({"www.acme.com": {}} if fetched else {}))
    assert reads_resolved(f, *run_stage(c, "intel-cve")) is resolved


def test_a_kept_zap_finding_the_report_has_again_is_not_listed_twice(tmp_path):
    c = web_ctx(tmp_path)
    earlier(c, "zap", "zap:1", HOST, ips=[IP])
    db = c.db()
    try:
        for ref in ("zap:1", "zap:2"):
            fmod.record(db, "s1", "web", "medium", f"Alert {ref} (1 instances)", HOST, "zap", ref)
        fmod.record(db, "s1", "web", "medium", "Another alert of the same plugin (1 instances)", HOST, "zap", "zap:1")
    finally:
        db.close()

    async def run(stage, argv, *a, **k):
        c.file("zap/zap-estate.json").write_text(json.dumps({"site": [{"@name": f"https://{HOST}", "alerts": [
            {"name": "Alert zap:1", "pluginid": "1", "count": 2, "riskdesc": "Medium"}]}]}))
    c.runner.run = run
    c.light_hosts.append(HOST)       # in scope but not live, so not given to ZAP
    run_stage(c, "zap")
    db = c.db()
    try:
        got = {(r["title"], r["evidence_ref"]) for r in db.all("SELECT title, evidence_ref FROM findings WHERE scan_id = 's1'")}
    finally:
        db.close()
    assert got == {("Alert zap:1 (2 instances)", "zap:1"), ("Alert zap:2 (1 instances)", "zap:2" + NOT_ASKED),
                   ("Another alert of the same plugin (1 instances)", "zap:1" + NOT_ASKED)}


@pytest.mark.parametrize("tried,closed", [([22, 11211], True), ([22], False), (None, False)])
def test_only_a_port_the_port_scan_was_given_can_read_as_closed(service_ctx, tried, closed):  # noqa: F811
    now(service_ctx, "db.acme.com", ports=[11211])      # added to the assets after the port check ran (#479)
    naabu(service_ctx, IP, 22, tried=tried)
    assert _closed(service_ctx, IP, 11211) is closed


@pytest.mark.parametrize("url", [f"https://{HOST}:99999/", f"https://{HOST}:abc/"])
def test_a_bad_stored_web_url_is_skipped_not_fatal(agent_ctx, url):  # noqa: F811
    c = agent_ctx
    now(c, HOST, web_url=url, is_live=1)
    assert ap.agent_targets(c) == []


@pytest.mark.parametrize("code", [0, 1, -9])
def test_a_naabu_that_exits_non_zero_fails_the_stage_and_records_nothing(service_ctx, monkeypatch, code):  # noqa: F811
    c = service_ctx
    db = c.db()
    try:
        fmod.record(db, "s1", "exposure", "info", "open", "db.acme.com", "naabu", f"{IP}: 8443")
    finally:
        db.close()

    async def run(*a, **k):
        return code
    monkeypatch.setattr(c.runner, "run", run)
    monkeypatch.setattr(pc, "_own_ips", lambda _: {IP: ["db.acme.com"]})
    c.timeout = lambda *a: 1
    if code:
        with pytest.raises(StageFailed):
            asyncio.run(pc.st_port_check(c))
    else:
        asyncio.run(pc.st_port_check(c))
    db = c.db()
    try:
        assert len(db.all("SELECT 1 FROM findings WHERE source_tool = 'naabu' AND title = 'open'")) == bool(code)
    finally:
        db.close()
    report = c.run_dir / "services" / "port_check.json"
    assert report.exists() is not bool(code)
    if not code:
        assert 3389 in json.loads(report.read_text())[IP]["tried"]


def test_a_stored_web_url_that_cannot_be_split_is_not_fatal(tmp_path):
    c = web_ctx(tmp_path)
    f = earlier(c, "zap", "x", HOST, ips=[IP], web_url="https://[abc/")
    assert not_targeted(c, "zap", set()) == {HOST: [f["id"]]}


@pytest.mark.parametrize("case,resolved", [("answered", True), ("404", True), ("failed", False), ("capped", False),
                                           ("upgraded, failed", False), ("upgraded, answered", True),
                                           ("gone from the page", True)])
def test_software_cves_are_not_resolved_for_a_product_cvedb_was_not_asked_about(tmp_path, case, resolved):
    c = web_ctx(tmp_path)
    cp = "cpe:2.3:a:f5:nginx:1.0"

    async def cvedb(url, **k):
        if case in ("failed", "404", "upgraded, failed", "gone from the page"):
            raise urllib.error.HTTPError(url, 404, "nf", None, None) if case == "404" else OSError("timed out")
        return {"cves": []}
    c.providers.http_json = cvedb
    f = with_cpe(c, earlier(c, "intel-cve", "x", "www.acme.com", ips=[]))
    c.file("tech/fingerprints.json").write_text(json.dumps({"www.acme.com": {}}))
    others = [f"cpe:2.3:a:a:p{i:03}:1.0" for i in range(100)] if case == "capped" else []     # these sort first
    page = ["cpe:2.3:a:f5:nginx:2.0"] if case.startswith("upgraded") else [cp]
    if case == "gone from the page":
        page = ["cpe:2.3:a:apache:http_server:2.4"]
    c.file("tech/cpes.json").write_text(json.dumps({"www.acme.com": page + others}))
    db = c.db()
    try:
        fmod.record(db, "s1", "vulns", "info", "1 CVE listed", "www.acme.com", "intel-cve", "x")
        db.run("UPDATE findings SET cpe = ? WHERE scan_id = 's1'", cp)
    finally:
        db.close()
    summary = asyncio.run(intel.st_intel(c))
    assert reads_resolved(f, "intel", summary) is resolved
    db = c.db()
    try:
        kept = db.all("SELECT 1 FROM findings WHERE scan_id = 's1'")
    finally:
        db.close()
    assert bool(kept) is not resolved      # a re-run in the same scan keeps the row too


WEB = [t for t in STAGE_OF if t != "intel-cve"]
SILENT, HEARD = "www.acme.com", "b.acme.com"
# what testssl.sh 3.x in the image writes for a port that accepts and never answers, or speaks no TLS; a closed one gets "scanProblem"
SILENT_TESTSSL = [{"id": "engine_problem", "severity": "WARN", "finding": "No engine or GOST support"},
                  {"id": "optimal_proto", "severity": "WARN", "finding": "93.184.216.34:443 doesn't seem to be a TLS/SSL enabled server."},
                  {"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}]


def answering_ctx(tmp_path, silent):
    """web_ctx with two live hosts the stages are given; the ones in `silent` answer nothing."""
    c = web_ctx(tmp_path)
    now(c, HEARD, is_live=1, web_url=f"https://{HEARD}/", ips=[IP])
    c.light_hosts.append(HEARD)
    up = [h for h in (SILENT, HEARD) if h not in silent]

    async def run(stage, argv, *a, **k):
        if stage == "tls":
            c.file("tls/tlsx.json").write_text("".join(json.dumps({"host": h, "probe_status": True}) + "\n" for h in up))     # no row for a silent host
        if stage == "tls_deep":
            rows = [{"id": "overall_grade", "severity": "OK", "finding": "A"}] if argv[-1] in up else SILENT_TESTSSL
            c.file(f"tls/testssl/{argv[-1]}.json").write_text(json.dumps(rows))
        if stage == "zap":
            (tmp_path / "zap/zap-estate.json").write_text(json.dumps({"site": [{"@name": f"https://{h}", "alerts": []} for h in up]}))

    async def page(url, **k):
        host = url.split("/")[2]
        return {"status": 404, "headers": {}, "cookies": {}, "body": "", "url": url} if host in up else None
    c.runner.run = run
    c.providers.http_page = page
    return c


@pytest.mark.parametrize("case,resolved", [("answered", True), ("silent", False), ("silent, port closed", True)])
@pytest.mark.parametrize("tool", WEB)
def test_a_targeted_host_that_gave_no_answer_is_not_resolved(tmp_path, tool, case, resolved):
    c = answering_ctx(tmp_path, set() if case == "answered" else {SILENT})
    f = earlier(c, tool, "x", SILENT, ips=[IP], web_url=f"https://{SILENT}/")
    if case == "silent, port closed":
        naabu(c, IP, 22)
    stage, summary = run_stage(c, tool)
    assert reads_resolved(f, stage, summary) is resolved
    assert (SILENT in summary.get("no_answer", [])) is not resolved


@pytest.mark.parametrize("tool", WEB)
def test_a_rerun_keeps_a_silent_hosts_finding(tmp_path, tool):
    c = answering_ctx(tmp_path, {SILENT})
    db = c.db()
    try:
        fmod.record(db, "s1", "web", "medium", "open", SILENT, tool, "x")
    finally:
        db.close()
    run_stage(c, tool)
    db = c.db()
    try:
        assert db.all("SELECT 1 FROM findings WHERE title = 'open'")
    finally:
        db.close()


@pytest.mark.parametrize("tool", ["webfiles", "api-docs", "js-keys", "admin-pages"])
def test_a_host_that_only_says_it_is_busy_gave_no_answer(tmp_path, tool):
    c = answering_ctx(tmp_path, set())
    f = earlier(c, tool, "x", SILENT, ips=[IP])

    async def busy(url, **k):
        return {"status": 503, "headers": {}, "cookies": {}, "body": "", "url": url}
    c.providers.http_page = busy
    assert not reads_resolved(f, *run_stage(c, tool))


def test_a_host_whose_javascript_could_not_be_read_gave_no_answer(tmp_path, monkeypatch):
    c = answering_ctx(tmp_path, set())
    f = earlier(c, "js-keys", "x", SILENT, ips=[IP])

    def broken(page):
        raise ValueError
    monkeypatch.setattr(js_keys, "scripts_of", broken)
    assert not reads_resolved(f, *run_stage(c, "js-keys"))


def titled(c, tool, title):
    f = earlier(c, tool, "x", SILENT, ips=[IP], web_url=f"https://{SILENT}/")
    db = c.db()
    try:
        db.run("UPDATE findings SET title = ?", title)
    finally:
        db.close()
    return {**f, "title": title}


def partly(c, bad, status):
    """The host answers 404 to everything but `bad`, which times out (status None) or gets `status`."""
    async def page(url, **k):
        path = "/" + url.split("/", 3)[3]
        if path == bad and status is None:
            return None
        return {"status": status if path == bad else 404 if path != "/" else 200, "headers": {}, "cookies": {}, "url": url,
                "body": '<script src="/app.js"></script>' if path == "/" else ""}
    c.providers.http_page = page


GIT = "Exposed Git repository config (/.git/config)"
PARTIAL = [("webfiles", GIT, "/.git/config", "/.env"),
           ("api-docs", api_docs.API, "/v3/api-docs", "/graphql"),
           ("api-docs", api_docs.GRAPHQL, "/graphql", "/openapi.json"),
           ("api-docs", api_docs.UNSIGNED, "/saml/metadata", "/graphql"),
           ("admin-pages", admin_pages.ADCS, admin_pages.CERTSRV, "/nothing-asked"),
           ("admin-pages", admin_pages.REACHABLE + "Proxmox VE", "/", None)]      # the front page: the whole host, as before


@pytest.mark.parametrize("status", [None, 503, 429])
@pytest.mark.parametrize("same", [True, False])
@pytest.mark.parametrize("tool,title,path,other", [p for p in PARTIAL if p[3]])
def test_a_finding_whose_own_request_got_no_answer_is_not_resolved(tmp_path, tool, title, path, other, same, status):
    c = answering_ctx(tmp_path, set())
    f = titled(c, tool, title)
    partly(c, path if same else other, status)
    got = reads_resolved(f, *run_stage(c, tool))
    # a 429, or silence on the first request, makes api_docs stop asking that host, so a later path goes unasked
    later = tool == "api-docs" and (status == 429 and api_docs.PATHS.index(other) < api_docs.PATHS.index(path)
                                    or status is None and other == api_docs.PATHS[0])     # or a silent first request
    assert got is not (same or later)


@pytest.mark.parametrize("status,resolved", [(None, False), (503, False), (429, False), (404, True)])
def test_a_javascript_key_is_not_resolved_when_a_script_got_no_answer(tmp_path, status, resolved):
    c = answering_ctx(tmp_path, set())
    f = titled(c, "js-keys", "Secret in JavaScript")
    partly(c, "/app.js", status)
    assert reads_resolved(f, *run_stage(c, "js-keys")) is resolved


@pytest.mark.parametrize("status,resolved", [(503, False), (429, False), (500, False), (404, True), (403, True)])
def test_a_host_that_answered_zap_only_with_an_error_is_not_resolved(tmp_path, status, resolved):
    c = answering_ctx(tmp_path, set())
    f = earlier(c, "zap", "x", SILENT, ips=[IP], web_url=f"https://{SILENT}/")
    run = c.runner.run

    async def zapped(stage, argv, *a, line_filter, **k):
        await run(stage, argv)      # the report lists a site that answered at all
        line_filter(f"Job spider error accessing URL https://{SILENT}/ status code returned : {status} expected 200")
    c.runner.run = zapped
    stage, summary = run_stage(c, "zap")
    assert reads_resolved(f, stage, summary) is resolved
    assert (SILENT in summary.get("no_answer", [])) is not resolved


def test_the_coverage_card_counts_hosts_the_tls_and_web_checks_got_no_answer_from():
    rows = {k: {"status": "done", "summary": json.dumps({"no_answer": hosts})} for k, hosts in
            (("tls", ["a"]), ("zap", ["a", "b"]), ("webfiles", ["b"]), ("admin_pages", []))}
    assert "the TLS and web checks of 2 hosts (no answer, or not asked)" in coverage_gaps(rows)


def test_a_later_scan_that_also_skips_the_request_still_looks_further_back(tmp_path):
    c = answering_ctx(tmp_path, set())
    titled(c, "webfiles", GIT)
    partly(c, "/.git/config", None)
    stage, summary = run_stage(c, "webfiles")
    db = c.db()
    try:
        db.run("INSERT OR REPLACE INTO stages (scan_id, stage_key, status, summary) VALUES ('s1', ?, 'done', ?)", stage, json.dumps(summary))
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s2', 'acme.com', 'completed', '2026-02-02', '/tmp')")
        db.run("INSERT INTO metrics (scan_id, metrics) VALUES ('s0', '{}'), ('s1', '{}')")
        assert [f["title"] for f in earlier_findings(db, scan_row(db, "s2"))] == [GIT]
    finally:
        db.close()


@pytest.mark.parametrize("line", [
    f'page text: Job spider error accessing URL https://{SILENT}/ status code returned : 503 expected 200',      # not ZAP's own line
    f"Job spider error accessing URL https://{SILENT}/elsewhere status code returned : 503 expected 200",        # not a URL ZAP was given
    f"Job spider error accessing URL https://{SILENT}/ status code returned : {'5' * 5000} expected 200"])
def test_only_zaps_own_line_about_a_target_counts(tmp_path, line):
    c = answering_ctx(tmp_path, set())
    f = earlier(c, "zap", "x", SILENT, ips=[IP], web_url=f"https://{SILENT}/")
    run = c.runner.run

    async def zapped(stage, argv, *a, line_filter, **k):
        await run(stage, argv)
        line_filter(line)
    c.runner.run = zapped
    assert reads_resolved(f, *run_stage(c, "zap"))
