from pathlib import Path
"""Milestone 4: authorisation gate, options, the full pipeline with fake tool binaries, cancel/resume/retry."""
import json
import os
import time
from types import SimpleNamespace

import pytest

from asgi_client import pump
from fake_tool import write_tool
from test_discovery import DNS, FakeProviders

FAKE_TOOLS = {
    "bbot": r'''
        import json, os, sys
        a = sys.argv[1:]
        home = os.environ["HOME"]
        open(os.path.join(home, "bbot_calls.log"), "a").write(" ".join(a) + "\n")
        if os.path.exists(os.path.join(home, "BBOT_ERROR")):
            print('[ERRR] Could not find config option "x.y"'); sys.exit(1)
        mi = a.index("-m") + 1
        mods = []
        for tok in a[mi:]:
            if tok.startswith("-"): break
            mods.append(tok)
        if os.path.exists(os.path.join(home, "LOAD_FORBIDDEN")): mods.append("nuclei")
        # BBOT refuses to start when a module name is unknown, reporting the first bad one at a time.
        for bad in ("zzbad", "zzbad2"):
            if bad in mods:
                print(f'[ERRR] Could not find scan module "{bad}". Did you mean "portscan"?'); sys.exit(1)
        print(f"[INFO] Loaded {len(mods)}/{len(mods)} scan modules ({','.join(mods)})")
        if "--dry-run" in a: sys.exit(0)
        if "zzidle" in mods:                      # simulate a wedged module: write partial output, then
            import time as _t                     # emit only idle heartbeats and never finish
            o = a[a.index("-o") + 1]; nm = a[a.index("-n") + 1]; dd = os.path.join(o, nm); os.makedirs(dd, exist_ok=True)
            open(os.path.join(dd, "output.json"), "w").write(json.dumps({"type": "DNS_NAME", "data": "idle.acme.com", "host": "idle.acme.com"}) + "\n")
            open(os.path.join(home, "BBOT_WEDGED"), "w").close()
            for _ in range(100):
                print("[INFO] active: No events in queue (0 processed in the past 15 seconds)", flush=True); _t.sleep(0.2)
            sys.exit(0)
        out = a[a.index("-o") + 1]; name = a[a.index("-n") + 1]
        hosts = [h.strip() for h in open(a[a.index("-t") + 1]) if h.strip()]
        d = os.path.join(out, name); os.makedirs(d, exist_ok=True)
        if os.path.exists(os.path.join(home, "BBOT_STUCK_" + name)):      # what BBOT writes before any module has run (seen in 200 real files)
            import time as _t
            with open(os.path.join(d, "output.json"), "w") as f:
                for t, m in (("SCAN", "SEED"), ("DNS_NAME", "SEED"), ("ORG_STUB", "speculate"), ("DNS_NAME", "NS"), ("DNS_NAME", "SOA")):
                    f.write(json.dumps({"type": t, "module": m, "data": hosts[0], "host": hosts[0], "resolved_hosts": ["93.184.216.34"]}) + "\n")
                if os.path.exists(os.path.join(home, "BBOT_LINGERS")):        # it finished, then hangs while it shuts down
                    f.write(json.dumps({"type": "SCAN", "module": "SEED", "data_json": {"status": "FINISHED"}}) + "\n")
                if os.path.exists(os.path.join(home, "BBOT_FAILS")):          # an error inside BBOT: it says FAILED and still exits 0
                    f.write(json.dumps({"type": "SCAN", "module": "SEED", "data_json": {"status": "FAILED"}}) + "\n"); sys.exit(0)
            _t.sleep(60)
        if os.path.exists(os.path.join(home, "BBOT_PARTIAL_" + name)):     # one unrelated result, then it breaks off
            with open(os.path.join(d, "output.json"), "w") as f:
                f.write(json.dumps({"type": "FINDING", "host": hosts[-1], "module": "http", "data_json": {"severity": "LOW", "description": "partial " + name}}) + "\n")
                f.write(json.dumps({"type": "SCAN", "module": "SEED", "data_json": {"status": "FAILED"}}) + "\n")
            sys.exit(0)
        end = "FAILED" if os.path.exists(os.path.join(home, "BBOT_FAILS")) else "FINISHED"
        with open(os.path.join(d, "output.json"), "w") as f:
            for h in hosts:
                f.write(json.dumps({"type": "DNS_NAME", "data": h, "host": h, "resolved_hosts": ["93.184.216.34"] if "cdn" not in h else ["104.16.0.1"], "tags": ["cdn-cloudflare"] if "cdn" in h else []}) + "\n")
                if name == "light":
                    # BBOT 3 format: structured values live in "data_json"
                    f.write(json.dumps({"type": "URL", "data_json": {"url": f"https://{h}/", "hash": {}}, "host": h}) + "\n")
                    f.write(json.dumps({"type": "URL", "data_json": {"url": f"https://{h}/login"}, "host": h}) + "\n")
                    f.write(json.dumps({"type": "TECHNOLOGY", "data_json": {"technology": "nginx", "host": h}, "host": h}) + "\n")
            f.write(json.dumps({"type": "URL", "data": "https://evil.example/", "host": "evil.example"}) + "\n")
            if name == "light" and "asn" in mods:
                f.write(json.dumps({"type": "ASN", "host": "93.184.216.34", "data_json": {"asn": "16509", "subnet": "93.184.216.0/24", "name": "AMAZON-02", "description": "Amazon.com, Inc."}}) + "\n")
                f.write(json.dumps({"type": "ASN", "host": "198.51.100.1", "data_json": {"asn": "64500", "subnet": "198.51.100.0/24", "name": "ACME-NET", "description": "Acme Corp"}}) + "\n")
            if name == "dnsonly":
                f.write(json.dumps({"type": "FINDING", "host": hosts[0], "module": "baddns", "data_json": {"severity": "MEDIUM", "description": "Dangling CNAME, possible subdomain takeover"}}) + "\n")
            if name == "baddns":
                f.write(json.dumps({"type": "FINDING", "host": hosts[0], "module": "baddns", "data_json": {"severity": "HIGH", "description": "Dangling CNAME to sites.framer.app, possible takeover"}}) + "\n")
            if name == "active":
                f.write(json.dumps({"type": "VULNERABILITY", "host": hosts[0], "module": "nuclei", "data_json": {"severity": "HIGH", "description": "Exposed .env file", "url": f"https://{hosts[0]}/.env"}}) + "\n")
        if name == "light" and os.path.exists(os.path.join(home, "BBOT_HANG")):
            import time
            secs = int(open(os.path.join(home, "BBOT_HANG")).read() or 30)
            for i in range(secs):
                print(f"[INFO] light: Modules running (incoming:processing:outgoing) http({secs - i}:2:0), gowitness({i}:1:0)", flush=True)
                print(f"[INFO] light: Events produced so far: DNS_NAME: {10 + i}, URL: {4 * i}, TECHNOLOGY: {i}", flush=True)
                time.sleep(1)
        with open(os.path.join(d, "output.json"), "a") as f:              # last, so a killed pass never gets here
            f.write(json.dumps({"type": "SCAN", "module": "SEED", "data_json": {"status": end}}) + "\n")
        os.makedirs(os.path.join(d, "gowitness", "screenshots"), exist_ok=True)
        open(os.path.join(d, "gowitness", "screenshots", "http---a-443-.jpeg"), "wb").write(b"jpg")
        print("[SUCC] done")
    ''',
    "zap.sh": r'''
        import json, sys, yaml, os, time
        a = sys.argv[1:]
        plan = yaml.safe_load(open(a[a.index("-autorun") + 1]))
        assert {j["type"] for j in plan["jobs"]} <= {"spider", "spiderAjax", "activeScan", "passiveScan-wait", "report"}
        active = any(j["type"] == "activeScan" for j in plan["jobs"])
        zhome = a[a.index("-dir") + 1]                       # ZAP keeps every request and response in its home (#316)
        os.makedirs(os.path.join(zhome, "session"), exist_ok=True)
        open(os.path.join(zhome, "session", "untitled1.data"), "w").write("planted")
        open(os.path.join(os.environ["HOME"], "ZAP_HOME"), "w").write(zhome)
        sl = os.path.join(os.environ["HOME"], "ZAP_SLEEP")
        if os.path.exists(sl): time.sleep(float(open(sl).read()))
        rep = next(j["parameters"] for j in plan["jobs"] if j["type"] == "report" and j["parameters"]["reportFile"].endswith(".json"))
        base_alerts = [{"name": "Content Security Policy (CSP) Header Not Set", "riskdesc": "Medium (High)", "count": "3", "pluginid": "10038"}]
        if active: base_alerts.append({"name": "SQL Injection", "riskdesc": "High (Medium)", "count": "1", "pluginid": "40018"})
        sites = [{"@name": u, "alerts": list(base_alerts)} for ctx in plan["env"]["contexts"] for u in ctx["urls"]]
        sites.append({"@name": "https://fonts.googleapis.com", "alerts": [{"name": "x", "riskdesc": "Low (Low)", "count": "1"}]})
        json.dump({"site": sites}, open(os.path.join(rep["reportDir"], rep["reportFile"]), "w"))
        print("Job report finished")
    ''',
    "tlsx": r'''
        import json, sys
        a = sys.argv[1:]
        out = a[a.index("-o") + 1]
        hosts = [h.strip() for h in open(a[a.index("-l") + 1]) if h.strip()]
        with open(out, "w") as f:
            for i, h in enumerate(hosts):
                f.write(json.dumps({"host": h, "tls_version": "tls11" if i == 0 else "tls13", "not_after": "2020-01-01T00:00:00Z" if i == 1 else "2099-01-01T00:00:00Z", "expired": i == 1, "self_signed": False, "mismatched": False}) + "\n")
    ''',
    "smap": r'''
        import sys
        a = sys.argv[1:]
        ips = [l.strip() for l in open(a[a.index("-iL") + 1]) if l.strip()]
        assert "-oP" not in a
        with open(a[a.index("-oN") + 1], "w") as f:      # nmap normal format, as real smap writes it
            f.write("# Nmap 7.99 scan initiated\n")
            for i, ip in enumerate(ips):
                f.write(f"Nmap scan report for host{i}.acme.com ({ip})\nHost is up.\n\nPORT     STATE SERVICE\n"
                        f"443/tcp  open  https?\n3389/tcp open  ms-wbt-server?\n\n")
    ''',
    "gau": r'''
        import sys
        a = sys.argv[1:]
        open(a[a.index("--o") + 1], "w").write("https://www.acme.com/api/v1/x\nhttps://www.acme.com/about\nhttps://notacme.com/admin\nhttps://www.acme.com/.env\n")
    ''',
    "uro": r'''
        import sys
        a = sys.argv[1:]
        open(a[a.index("-o") + 1], "w").write("".join(sorted(set(open(a[a.index("-i") + 1]).readlines()))))
    ''',
    "dnstwist": r'''
        import json, sys
        d = sys.argv[-1]
        print(json.dumps([{"fuzzer": "*original", "domain": d}, {"fuzzer": "omission", "domain": "acm.com", "dns_mx": ["mx.acm.com"]}, {"fuzzer": "tld-swap", "domain": "acme.net"}]))
    ''',
}


class PipelineProviders(FakeProviders):
    async def records(self, name, rtype):
        table = {("acme.com", "MX"): ["mx1.acme.com"], ("acme.com", "TXT"): ["v=spf1 include:_spf.google.com ~all"],
                 ("_dmarc.acme.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:x@acme.com"]}
        return table.get((name, rtype), [])

    async def http_json(self, url, headers=None, data=None, timeout=60):
        if "breacheddomain" in url:
            assert headers["hibp-api-key"] == "HIBPKEY-1234567"
            return {"alice": ["Adobe"], "bob": ["LinkedIn", "Adobe"]}
        return await super().http_json(url, headers, data, timeout)


def _add_fake_dnsreaper(tools):
    """takeover's dnsReaper binary, faked the same way tests/test_extras.py fakes it (acme fixture data)."""
    write_tool(tools / "bin" / "dnsreaper", r'''
        import json, os, sys
        a = sys.argv[1:]
        open(os.path.join(os.environ["HOME"], "dnsreaper_calls.log"), "a").write(" ".join(a) + "\n")
        out = a[a.index("--out") + 1] + ".json"
        if a[0] == "file":
            hosts = [h.strip() for h in open(a[a.index("--filename") + 1]) if h.strip()]
            rows = [{"domain": hosts[0], "signature": "AWS S3", "info": "bucket missing", "confidence": "CONFIRMED"},
                    {"domain": "other.example", "signature": "x", "confidence": "CONFIRMED"}]
        else:
            rows = [{"domain": "zoneonly.acme.com", "signature": "Heroku", "confidence": "POTENTIAL"},
                    {"domain": "notmine.org", "signature": "Heroku", "confidence": "CONFIRMED"}]
        json.dump(rows, open(out, "w"))
    ''')


def run_scan_now(client, sid):
    """Invoke run_scan() directly — the refactored single entry point — on the client's event loop.
    The HTTP start endpoint (api_run._start) snapshots the scope and flattens the stored options
    ({**opts, **opts["run"]}) before launching run_scan; the direct call replicates both."""
    from asm.app import state
    from asm.scope import snapshot_scope
    from asm.scan_run.run import run_scan
    db = state.db()
    try:
        run_dir = Path(db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"])
        snapshot_scope(db, sid, run_dir)
        opts = json.loads(db.one("SELECT options FROM scans WHERE id = ?", sid)["options"])
        db.run("UPDATE scans SET options = ? WHERE id = ?", json.dumps({**opts, **opts["run"]}), sid)
    finally:
        db.close()
    client.loop.run_until_complete(run_scan(state, sid, providers=state.providers, use_bbot=True))


@pytest.fixture
def tools(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"; bindir.mkdir()
    for name, src in FAKE_TOOLS.items():
        write_tool(bindir / name, src)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    import asm.discovery
    monkeypatch.setattr(asm.discovery, "bbot_key_modules", lambda: {})
    return tmp_path


AUTH = {"approved_by": "Jane CISO", "role": "CISO", "approved_on": "2026-11-18", "scope_reference": "TKT-1",
        "soc_notified": True, "soc_contact": "soc@acme.com", "source_ip": "198.51.100.10",
        "test_window": "2026-11-18 09:00-17:00", "attested": True}


def ready_scan(authed, tools, extra_dns=None):
    client, h, tmp = authed
    from asm.app import state
    dns = {**DNS, **(extra_dns or {})}
    state.providers = PipelineProviders(dns=dns)
    state.use_bbot = False                      # discovery from fakes only
    sid = client.post("/api/scans", json={"root_domain": "acme.com"}, headers=h).json()["id"]
    client.post(f"/api/scans/{sid}/discover", json={"sources": []}, headers=h)
    assert pump(client, lambda: client.get(f"/api/scans/{sid}").json()["status"] == "awaiting_scope")
    client.request("PATCH", f"/api/scans/{sid}/scope", json={"exclude_add": ["pay.acme.com"], "add": ["cdn.acme.com"]}, headers=h)
    assert client.post(f"/api/scans/{sid}/scope/confirm", headers=h).status_code == 200
    state.use_bbot = True
    return client, h, sid


def wait_done(client, sid, timeout=40):
    assert pump(client, lambda: client.get(f"/api/scans/{sid}").json()["status"] in
                ("completed", "completed_with_errors", "failed", "cancelled"), timeout=timeout)
    return client.get(f"/api/scans/{sid}/stages").json()


def test_start_requires_scope_and_authorisation(authed, tools):
    client, h, tmp = authed
    sid = client.post("/api/scans", json={"root_domain": "acme.com"}, headers=h).json()["id"]
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 409
    assert client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h).status_code == 409   # scope not confirmed
    client, h, sid = ready_scan(authed, tools)
    r = client.post(f"/api/scans/{sid}/start", headers=h)
    assert r.status_code == 409 and "authorisation" in r.json()["error"]
    bad = {**AUTH, "attested": False}
    r = client.put(f"/api/scans/{sid}/authorisation", json=bad, headers=h)
    assert r.status_code == 422 and any(i["field"] == "attested" for i in r.json()["issues"])
    bad = {**AUTH, "soc_notified": False}
    assert client.put(f"/api/scans/{sid}/authorisation", json=bad, headers=h).status_code == 422
    assert client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h).status_code == 200


def test_options_validation(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    assert client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["portscan"]}, headers=h).status_code == 422
    assert client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "extra_ips": ["10.0.0.1"]}, headers=h).status_code == 422
    assert client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "zap_spider_minutes": 99}, headers=h).status_code == 422
    r = client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["tls", "email"], "extra_ips": ["9.9.9.9"]}, headers=h)
    assert r.status_code == 200
    o = client.get(f"/api/scans/{sid}/options").json()
    assert o["options"]["stages"] == ["tls", "email"] and len(o["stages"]) == 36
    est = client.get(f"/api/scans/{sid}/estimate").json()
    assert set(est["minutes"]) == {"tls", "email", "consolidate"} and est["hosts"] >= 3


def test_full_pipeline(authed, tools):
    client, h, sid = ready_scan(authed, tools, extra_dns={"cdn.acme.com": {"cname": [], "ips": ["104.16.0.1"]}})
    client.put("/api/secrets/hibp", json={"value": "HIBPKEY-1234567"}, headers=h)
    assert client.put(f"/api/scans/{sid}/authorisation", json={**AUTH, "valid_until": "2099-12-31"}, headers=h).status_code == 200
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "zap", "tls", "ports", "email", "gau", "lookalikes", "hibp", "cloud"],
                                               "extra_ips": ["1.0.0.1"], "zap_max_hosts": 2}, headers=h)
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    st = wait_done(client, sid)
    by = {s["key"]: s for s in st["stages"]}
    assert st["status"] == "completed", {k: (v["status"], v["summary"]) for k, v in by.items()}
    from asm.app import state
    db = state.db(); run_dir = Path(db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"]); db.close()
    assert json.loads((run_dir / "scope" / "authorisation.json").read_text())["valid_until"] == "2099-12-31"
    chosen = {"bbot_light", "zap", "tls", "ports", "email", "gau", "lookalikes", "hibp", "cloud", "consolidate"}
    assert all(by[k]["status"] == "done" for k in chosen), {k: v["status"] for k, v in by.items()}
    assert all(v["status"] == "skipped" for k, v in by.items() if k not in chosen)

    # BBOT: two passes; third-party/no-DNS hosts only ever get baddns
    calls = (tools / "home" / "bbot_calls.log").read_text().splitlines()
    light = [c for c in calls if " -n light " in c and "--dry-run" not in c][0]
    dnsonly = [c for c in calls if " -n dnsonly " in c and "--dry-run" not in c][0]
    assert "-m baddns -ef" in dnsonly and "http" not in dnsonly.split("-ef")[0]
    assert "--strict-scope" in light and "-b " in light and all("--dry-run" in c or "--no-deps" in c for c in calls)
    assert by["bbot_light"]["summary"]["live_hosts"] >= 3 and by["bbot_light"]["summary"]["screenshots"] == 1

    # ZAP: capped at 2 hosts, root first; third-party site ignored
    assert by["zap"]["summary"] == {"sites": 2, "third_party_sites": 1, "alerts": 2, "over_limit": ["2 of 4 hosts in the ZAP crawl"]}
    plan = (client.get(f"/api/scans/{sid}").json())  # noqa
    # TLS, ports, email, gau, lookalikes, hibp, cloud
    assert by["tls"]["summary"]["expired"] == 1 and by["tls"]["summary"]["legacy_tls"] == 1
    assert by["ports"]["summary"]["risky_services"] >= 1          # 3389 on a non-CDN IP
    assert by["email"]["summary"] == {"domains": 1, "dmarc_reject": 0}
    assert by["gau"]["summary"] == {"historical_urls": 3, "interesting": 2}   # notacme.com dropped
    assert by["lookalikes"]["summary"] == {"registered": 2, "with_mx": 1}
    assert by["hibp"]["summary"] == {"known_breaches": 0, "exposed_accounts": 2, "domains": 1, "sources": ["XposedOrNot", "HIBP"]}
    assert by["cloud"]["summary"]["ips_checked"] == 1

    m = client.get(f"/api/scans/{sid}/metrics").json()["metrics"]
    assert m["surface"]["hosts_in_scope"] >= 5 and m["findings"]["email"]["medium"] == 1
    assert m["findings"]["exposure"]["high"] >= 2      # RDP on acme.com + RDP on the pasted extra IP (1.0.0.1)
    # nothing from out-of-scope hosts, and the HIBP key never reaches the log
    ev = client.get(f"/api/scans/{sid}/events?after=0").json()["events"]
    assert all("HIBPKEY-1234567" not in e["message"] for e in ev)
    from asm.app import state
    db = state.db()
    try:
        assert not db.one("SELECT 1 FROM assets WHERE scan_id = ? AND host IN ('evil.example','fonts.googleapis.com','pay.acme.com')", sid)
        cdn = db.one("SELECT ports FROM assets WHERE scan_id = ? AND host = 'cdn.acme.com'", sid)
        assert "3389" not in cdn["ports"]                     # CDN IPs aren't checked for exposed services
    finally:
        db.close()
    # scope is locked after the run
    r = client.request("PATCH", f"/api/scans/{sid}/scope", json={"exclude": ["www.acme.com"]}, headers=h)
    assert r.status_code == 409


def test_run_scan_entry_point_end_to_end_acme(authed, tools):
    """Phase 4 locality check: the refactored single entry point run_scan() still runs the whole
    pipeline against the acme.com fixture, completing every chosen stage with real findings."""
    _add_fake_dnsreaper(tools)
    client, h, sid = ready_scan(authed, tools, extra_dns={"cdn.acme.com": {"cname": [], "ips": ["104.16.0.1"]}})
    client.put("/api/secrets/hibp", json={"value": "HIBPKEY-1234567"}, headers=h)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    stages = ["bbot_light", "zap", "tls", "ports", "email", "gau", "lookalikes", "hibp", "cloud", "takeover"]
    r = client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": stages,
                                                      "extra_ips": ["1.0.0.1"], "zap_max_hosts": 2}, headers=h)
    assert r.status_code == 200, r.text
    run_scan_now(client, sid)

    st = client.get(f"/api/scans/{sid}/stages").json()
    by = {s["key"]: s for s in st["stages"]}
    assert st["status"] == "completed", {k: (v["status"], v["summary"]) for k, v in by.items()}
    assert all(by[k]["status"] == "done" for k in stages + ["consolidate"]), \
        {k: (v["status"], v["summary"]) for k, v in by.items()}
    assert all(v["status"] == "skipped" for k, v in by.items() if k not in stages + ["consolidate"])

    # real findings, not a partial/skipped run
    assert by["tls"]["summary"]["expired"] == 1 and by["tls"]["summary"]["legacy_tls"] == 1
    assert by["hibp"]["summary"]["exposed_accounts"] == 2
    assert by["gau"]["summary"] == {"historical_urls": 3, "interesting": 2}
    assert by["ports"]["summary"]["risky_services"] >= 1
    # takeover ran its two probes: dnsReaper (confirmed AWS S3 on the first in-scope host) and baddns live
    assert by["takeover"]["summary"]["confirmed"] == 1 and by["takeover"]["summary"]["baddns_live_hits"] == 1
    m = client.get(f"/api/scans/{sid}/metrics").json()["metrics"]
    assert m["surface"]["hosts_in_scope"] >= 5 and m["findings"]["exposure"]["high"] >= 3   # RDP + dnsReaper + baddns


def test_broken_probe_surfaces_as_stage_failure(authed, tools, monkeypatch):
    """Phase 4 locality check: a deliberately broken probe inside one stage is caught by run_scan's
    error boundary — the stage fails with a proper summary, the scan completes with errors, and no
    ImportError or unhandled exception escapes to kill the whole run."""
    _add_fake_dnsreaper(tools)
    from asm.scan_run.stages import takeover as takeover_mod

    async def broken_run_baddns(c, hosts, stage="takeover"):
        raise RuntimeError("broken probe")

    monkeypatch.setattr(takeover_mod, "run_baddns", broken_run_baddns)
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "takeover", "email"]},
               headers=h)
    run_scan_now(client, sid)

    st = client.get(f"/api/scans/{sid}/stages").json()
    by = {s["key"]: s for s in st["stages"]}
    assert st["status"] == "completed_with_errors", st["status"]          # not "failed": nothing escaped run_scan
    assert by["takeover"]["status"] == "failed"
    assert "RuntimeError: broken probe" in by["takeover"]["summary"]["error"]
    assert by["bbot_light"]["status"] == "done" and by["email"]["status"] == "done"   # independent stages unaffected
    ev = [e["message"] for e in client.get(f"/api/scans/{sid}/events?after=0").json()["events"]]
    assert not any("Pipeline error" in m or "ImportError" in m for m in ev), ev


def test_forbidden_module_in_dry_run_fails_stage(authed, tools, monkeypatch):
    (tools / "home" / "LOAD_FORBIDDEN").write_text("1")
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "email"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    by = {s["key"]: s for s in st["stages"]}
    assert st["status"] == "completed_with_errors"
    assert by["bbot_light"]["status"] == "failed" and "forbidden modules: nuclei" in by["bbot_light"]["summary"]["error"]
    assert by["email"]["status"] == "done"            # independent stages still run
    calls = (tools / "home" / "bbot_calls.log").read_text().splitlines()
    assert all("--dry-run" in c for c in calls)        # the real pass never started


def test_cancel_then_resume_and_retry(authed, tools, monkeypatch):
    (tools / "home" / "ZAP_SLEEP").write_text("30")
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "email", "zap", "tls"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    assert pump(client, lambda: any(s["key"] == "zap" and s["status"] == "running"
                                    for s in client.get(f"/api/scans/{sid}/stages").json()["stages"]), timeout=20)
    assert client.post(f"/api/scans/{sid}/cancel", headers=h).status_code == 200
    st = wait_done(client, sid)
    by = {s["key"]: s["status"] for s in st["stages"]}
    assert st["status"] == "cancelled" and by["zap"] == "cancelled" and by["bbot_light"] == "done" and by["tls"] == "done" and by["email"] == "done"   # email ran alongside BBOT
    # retry the cancelled stage quickly
    (tools / "home" / "ZAP_SLEEP").write_text("0")
    assert client.post(f"/api/scans/{sid}/stages/zap/retry", headers=h).status_code == 202
    assert pump(client, lambda: next(s for s in client.get(f"/api/scans/{sid}/stages").json()["stages"] if s["key"] == "zap")["status"] == "done", timeout=20)


def test_interrupted_on_restart(tmp_path):
    from asm.db import DB, migrate
    from asm.scan_run.run import mark_interrupted
    p = tmp_path / "x.db"; migrate(p)
    db = DB(p)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('a','acme.com','running','x','/tmp')")
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('b','acme.com','discovering','x','/tmp')")
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES ('a','zap','running')")
    assert mark_interrupted(db) == 1
    assert db.one("SELECT status FROM scans WHERE id='a'")["status"] == "interrupted"
    assert db.one("SELECT status FROM scans WHERE id='b'")["status"] == "draft"
    assert db.one("SELECT status FROM stages WHERE scan_id='a'")["status"] == "cancelled"
    db.close()


@pytest.mark.parametrize("fails", [False, True])
def test_zap_home_is_deleted_however_the_stage_ends(authed, tools, fails):          # #316
    if fails:
        write_tool(tools / "bin" / "zap.sh", FAKE_TOOLS["zap.sh"].replace("    json.dump(", "    sys.exit(1)\n        json.dump(", 1))
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "zap"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    assert next(s for s in st["stages"] if s["key"] == "zap")["status"] == ("failed" if fails else "done")
    home = Path((tools / "home" / "ZAP_HOME").read_text())
    assert home.parts[-2:] == ("zap", "home") and home.parent.is_dir() and not home.exists()


def test_zap_plan_builder_is_passive_and_scoped():
    from asm.runner import StageFailed
    from asm.scan_run.context import Ctx
    from asm.scan_run.stages.zap import build_zap_plan, validate_zap_plan
    from asm.settings_model import Settings
    from dataclasses import replace
    import re
    c = Ctx(state=None, scan_id="x", run_dir=__import__("pathlib").Path("/tmp/r"), runner=None, providers=None,
            settings=Settings(), options={"zap_spider_minutes": 2, "zap_ajax_minutes": 1}, roots=["acme.com"],
            light_hosts=["www.acme.com"], dns_hosts=[], exclusions=["pay.acme.com"], secrets={})
    plan = build_zap_plan(c, ["https://www.acme.com"])
    validate_zap_plan(plan)
    inc = plan["env"]["contexts"][0]["includePaths"][0]
    assert re.fullmatch(inc, "https://www.acme.com/login") and not re.fullmatch(inc, "https://www.acme.com.evil.io/")
    assert not re.fullmatch(inc, "https://api.acme.com/")      # exact hosts only, not the whole domain
    ajax = build_zap_plan(replace(c, options={"zap_ajax_hosts": "all"}), ["https://www.acme.com"])["jobs"][1]
    assert ajax["type"] == "spiderAjax" and ajax["parameters"]["scopeCheck"] == "Strict"   # its browser stays on the host (#319)
    plan["jobs"].append({"type": "activeScan"})
    with pytest.raises(StageFailed):
        validate_zap_plan(plan)


def test_resume_after_cancel_runs_only_unfinished(authed, tools):
    (tools / "home" / "ZAP_SLEEP").write_text("30")
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "zap", "email"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    assert pump(client, lambda: any(s["key"] == "zap" and s["status"] == "running"
                                    for s in client.get(f"/api/scans/{sid}/stages").json()["stages"]), timeout=20)
    client.post(f"/api/scans/{sid}/cancel", headers=h)
    wait_done(client, sid)
    n_before = len((tools / "home" / "bbot_calls.log").read_text().splitlines())
    (tools / "home" / "ZAP_SLEEP").write_text("0")
    r = client.post(f"/api/scans/{sid}/start", headers=h)
    assert r.status_code == 202 and r.json()["resumed"] is True
    st = wait_done(client, sid)
    by = {s["key"]: s["status"] for s in st["stages"]}
    assert st["status"] == "completed" and by["zap"] == "done" and by["email"] == "done"
    assert len((tools / "home" / "bbot_calls.log").read_text().splitlines()) == n_before   # BBOT not re-run


def _limit(monkeypatch, name, seconds):
    """Give one BBOT pass a short time limit. The others keep theirs: on a busy machine a healthy pass can take longer to start (#373)."""
    from asm.runner import Runner
    real = Runner.run

    async def run(self, stage, argv, timeout_s, *args, **kw):
        ours = "-n" in argv and argv[argv.index("-n") + 1] == name and "--dry-run" not in argv
        return await real(self, stage, argv, seconds if ours else timeout_s, *args, **kw)
    monkeypatch.setattr(Runner, "run", run)


def test_bbot_timeout_keeps_partial_results(authed, tools, monkeypatch):
    _limit(monkeypatch, "light", 8)            # it has to start and write its results first
    (tools / "home" / "BBOT_HANG").write_text("30")
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    bb = next(s for s in st["stages"] if s["key"] == "bbot_light")
    assert bb["status"] == "done" and bb["summary"]["live_hosts"] > 0, bb["summary"]
    assert any("BBOT pass light stopped early" in e["message"] for e in client.get(f"/api/scans/{sid}/events").json()["events"])     # the limit did fire
    calls = (tools / "home" / "bbot_calls.log").read_text()
    light_call = next(l for l in calls.splitlines() if "-n light" in l and "--dry-run" not in l)
    assert "baddns" not in light_call and "-c " not in light_call


def _stuck(authed, tools, monkeypatch, name, **options):
    """Run the first stage (and takeover, if asked) with one BBOT pass stuck before its first result. Returns (stages by key, client, headers, scan id)."""
    _limit(monkeypatch, name, 2)
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"], **options}, headers=h)
    (tools / "home" / f"BBOT_STUCK_{name}").write_text("")
    client.post(f"/api/scans/{sid}/start?confirm=active", headers=h)
    st = wait_done(client, sid)
    return {s["key"]: s for s in st["stages"]}, client, h, sid


def test_a_bbot_pass_that_times_out_with_nothing_is_not_a_clean_result(authed, tools, monkeypatch):          # #374
    by, *_ = _stuck(authed, tools, monkeypatch, "light")
    assert by["bbot_light"]["status"] == "failed" and "before it found anything" in by["bbot_light"]["summary"]["error"]


@pytest.mark.parametrize("name, options", [("dnsonly", {}), ("active", {"bbot_active": True})])
def test_a_stuck_later_pass_fails_the_stage_but_keeps_what_the_others_found(authed, tools, monkeypatch, name, options):
    by, client, _h, sid = _stuck(authed, tools, monkeypatch, name, **options)
    assert by["bbot_light"]["status"] == "failed" and f"BBOT pass {name}" in by["bbot_light"]["summary"]["error"]
    assert any(a["is_live"] for a in client.get(f"/api/scans/{sid}/assets").json()["assets"])


def test_a_stuck_later_pass_keeps_its_own_earlier_findings(authed, tools, monkeypatch):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    titles = lambda: [f["title"] for f in client.get(f"/api/scans/{sid}/findings").json()["findings"] if "Dangling" in f["title"]]
    before = titles()
    assert before
    _limit(monkeypatch, "dnsonly", 2)
    (tools / "home" / "BBOT_STUCK_dnsonly").write_text("")
    client.post(f"/api/scans/{sid}/stages/bbot_light/retry", headers=h)
    st = wait_done(client, sid)
    assert next(s for s in st["stages"] if s["key"] == "bbot_light")["status"] == "failed" and titles() == before
    # re-reading the saved output neither turns that into a clean result nor runs BBOT again
    calls = (tools / "home" / "bbot_calls.log").read_text()
    client.post(f"/api/scans/{sid}/stages/bbot_light/retry?reuse=1", headers=h)
    st = wait_done(client, sid)
    bb = next(s for s in st["stages"] if s["key"] == "bbot_light")
    assert bb["status"] == "failed" and "no saved output" in bb["summary"]["error"] and titles() == before
    assert (tools / "home" / "bbot_calls.log").read_text() == calls


@pytest.mark.parametrize("name", ["light", "dnsonly"])
def test_a_bbot_pass_that_fails_with_nothing_is_not_a_clean_result_though_bbot_exits_0(authed, tools, monkeypatch, name):      # #377
    (tools / "home" / "BBOT_FAILS").write_text("")
    by, *_ = _stuck(authed, tools, monkeypatch, name)
    assert by["bbot_light"]["status"] == "failed" and f"{name} stopped with an error before it found anything" in by["bbot_light"]["summary"]["error"]


def test_a_bbot_pass_that_finishes_and_then_hangs_is_a_clean_result(authed, tools, monkeypatch):
    (tools / "home" / "BBOT_LINGERS").write_text("")
    by, *_ = _stuck(authed, tools, monkeypatch, "dnsonly")
    assert by["bbot_light"]["status"] == "done"


def test_a_bbot_pass_that_fails_part_way_keeps_its_results_and_says_so(authed, tools):
    (tools / "home" / "BBOT_FAILS").write_text("")
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    bb = next(s for s in wait_done(client, sid)["stages"] if s["key"] == "bbot_light")
    assert bb["summary"]["live_hosts"] > 0
    assert any("BBOT pass light stopped early" in e["message"] for e in client.get(f"/api/scans/{sid}/events").json()["events"])


@pytest.mark.parametrize("ends, status", [((), "failed"), (("FINISHED",), "done"), (("FAILED",), "failed")], ids=["cancelled", "finished", "failed"])
def test_rereading_the_output_of_a_pass_that_was_cancelled_is_not_a_clean_result(authed, tools, ends, status):
    """It holds BBOT's targets only. The same from a pass that finished means it found nothing."""
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    out = next((tools).rglob("bbot/dnsonly/output.json"), None) or next(tools.parent.rglob("bbot/dnsonly/output.json"))
    out.write_text("\n".join([json.dumps({"type": "SCAN", "module": "SEED", "data_json": {"status": s}}) for s in ("RUNNING", *ends)]
                             + [json.dumps({"type": "DNS_NAME", "module": "SEED", "data": "acme.com", "host": "acme.com"})]))
    client.post(f"/api/scans/{sid}/stages/bbot_light/retry?reuse=1", headers=h)
    assert next(s for s in wait_done(client, sid)["stages"] if s["key"] == "bbot_light")["status"] == status


def test_only_a_check_counts_as_a_bbot_result():
    from asm.scan_run.bbot import _is_result
    before_any_check = [("SCAN", "SEED"), ("DNS_NAME", "SEED"), ("DNS_NAME", "NS"), ("DNS_NAME", "host"), ("ORG_STUB", "speculate"), ("ASN", "asn")]
    assert not any(_is_result({"type": t, "module": m}) for t, m in before_any_check)
    assert _is_result({"type": "URL", "module": "http"}) and _is_result({"type": "FINDING", "module": "baddns"})


def test_rereading_output_leaves_out_a_pass_that_never_ran(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    assert client.request("PATCH", f"/api/scans/{sid}/switches", json={"bbot_active": True}, headers=h).status_code == 200    # switched on since
    calls = (tools / "home" / "bbot_calls.log").read_text()
    client.post(f"/api/scans/{sid}/stages/bbot_light/retry?reuse=1&confirm=active", headers=h)
    st = wait_done(client, sid)
    bb = next(s for s in st["stages"] if s["key"] == "bbot_light")
    assert bb["status"] == "done" and bb["summary"]["live_hosts"] > 0, bb["summary"]
    assert (tools / "home" / "bbot_calls.log").read_text() == calls
    assert any("active hasn't run" in e["message"] for e in client.get(f"/api/scans/{sid}/events").json()["events"])


def test_a_stuck_takeover_pass_fails_the_stage_but_keeps_dnsreapers_results(authed, tools, monkeypatch):
    _add_fake_dnsreaper(tools)
    by, client, _h, sid = _stuck(authed, tools, monkeypatch, "baddns", stages=["bbot_light", "takeover"])
    assert by["bbot_light"]["status"] == "done" and by["takeover"]["status"] == "failed"
    assert any("Possible subdomain takeover" in f["title"] for f in client.get(f"/api/scans/{sid}/findings").json()["findings"])


def test_a_stuck_takeover_pass_keeps_its_own_earlier_findings(authed, tools, monkeypatch):
    _add_fake_dnsreaper(tools)
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "takeover"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    live = lambda: [f["title"] for f in client.get(f"/api/scans/{sid}/findings").json()["findings"] if f["source_tool"] == "baddns-live"]
    before = live()
    assert before
    _limit(monkeypatch, "baddns", 2)
    (tools / "home" / "BBOT_STUCK_baddns").write_text("")
    client.post(f"/api/scans/{sid}/stages/takeover/retry", headers=h)
    st = wait_done(client, sid)
    assert next(s for s in st["stages"] if s["key"] == "takeover")["status"] == "failed" and live() == before


@pytest.mark.parametrize("name, stage, tool, partial", [
    ("light", "bbot_light", "asn", True), ("dnsonly", "bbot_light", "bbot:baddns", True), ("baddns", "takeover", "baddns-live", True),
    ("dnsonly", "bbot_light", "bbot:baddns", False)])
def test_a_pass_that_breaks_off_replaces_only_the_findings_it_reports_again(authed, tools, name, stage, tool, partial):     # #401
    _add_fake_dnsreaper(tools)
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "takeover"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    titles = lambda: sorted(f["title"] for f in client.get(f"/api/scans/{sid}/findings").json()["findings"] if f["source_tool"] == tool)
    before = titles()
    assert before
    # either it reports something else and stops, or (partial False) it reports the same again and then says it failed
    (tools / "home" / (f"BBOT_PARTIAL_{name}" if partial else "BBOT_FAILS")).write_text("")
    client.post(f"/api/scans/{sid}/stages/{stage}/retry", headers=h)
    st = wait_done(client, sid)
    assert next(s for s in st["stages"] if s["key"] == stage)["status"] == "done"
    assert titles() == before                      # kept, and not twice
    from asm.app import state
    db = state.db()
    run_dir = Path(db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"])
    try:       # each finding's raw output is still the file it was read from, also when a re-run moved that aside (#435)
        for f in db.all("SELECT title, evidence_file FROM findings WHERE scan_id = ? AND source_tool = ?", sid, tool):
            assert ('"ASN"' if tool == "asn" else f["title"]) in (run_dir / f["evidence_file"]).read_text()
    finally:
        db.close()
    from asm.scan_view.age import stage_statuses
    db = state.db()
    try:
        assert f"{stage}/{name}" in stage_statuses(db, sid)      # stored, so a later comparison knows (#434)
    finally:
        db.close()
    if partial:
        assert any(f["title"] == f"partial {name}" for f in client.get(f"/api/scans/{sid}/findings").json()["findings"]) == (name != "baddns")


def test_bbot_error_fails_stage_and_zap_falls_back_to_tls(authed, tools):
    (tools / "home" / "BBOT_ERROR").write_text("1")
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "tls", "zap"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    by = {s["key"]: s for s in st["stages"]}
    assert by["bbot_light"]["status"] == "failed" and "would not start" in by["bbot_light"]["summary"]["error"]
    assert st["status"] == "completed_with_errors"
    assert by["tls"]["status"] == "done"
    assert by["zap"]["status"] == "done", by["zap"]["summary"]
    ev = [e["message"] for e in client.get(f"/api/scans/{sid}/events").json()["events"]]
    assert any("using hosts that answered on TLS" in m for m in ev)


def test_bbot_idle_watchdog_reaps_wedged_pass(authed, tools, monkeypatch):
    """A pass that stops producing events is reaped by the idle watchdog, keeping partial results,
    instead of grinding to the outer time budget."""
    from asm.scan_run import bbot as bbot_mod
    from asm.scan_run.stages import bbot_light as bbot_light_mod
    from asm import runner as runner_mod
    real, wrote = time.monotonic, []

    def clock():        # stands still until the wedged pass has written, so a slow start isn't counted as idle (#438)
        if not wrote and (tools / "home" / "BBOT_WEDGED").exists():
            wrote.append(real())
        return real() - wrote[0] if wrote else 0.0
    monkeypatch.setattr(runner_mod, "time", SimpleNamespace(monotonic=clock))
    monkeypatch.setattr(bbot_mod, "BBOT_IDLE_TIMEOUT_S", 2)                 # reap after 2s of only heartbeats
    monkeypatch.setattr(bbot_light_mod, "LIGHT_MODULES", bbot_light_mod.LIGHT_MODULES + ["zzidle"])
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "email"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    by = {s["key"]: s for s in st["stages"]}
    assert by["bbot_light"]["status"] == "done", by["bbot_light"]["summary"]
    msgs = [e["message"] for e in client.get(f"/api/scans/{sid}/events").json()["events"]]
    assert any("No new activity" in m for m in msgs)                  # the watchdog fired
    assert any("keeping the results gathered so far" in m for m in msgs)


def test_bbot_progress_line_predicate():
    from asm.scan_run.bbot import _bbot_progress_line as p
    assert p("[INFO] active: No events in queue (0 processed in the past 15 seconds)") is False
    assert p("[INFO] active: No events in queue (3 processed in the past 15 seconds)") is True   # work happening
    assert p("[INFO] active: Modules running (incoming:processing:outgoing) generic_ssrf(0:1:0)") is False
    assert p("[INFO] active: Events produced so far: FINDING: 26") is False
    assert p("[FINDING] http://x/ reflected parameter") is True
    assert p("[INFO] nuclei: [0:00:10] | Templates: 11330 | Requests: 158") is True


def test_bbot_self_heals_unknown_modules(authed, tools, monkeypatch):
    """Unknown/renamed module names must not kill the pass: each is dropped and the pass loops until clean."""
    from asm.scan_run.stages import bbot_light as bbot_light_mod
    monkeypatch.setattr(bbot_light_mod, "LIGHT_MODULES", bbot_light_mod.LIGHT_MODULES + ["zzbad", "zzbad2"])   # two stale names
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "email"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    by = {s["key"]: s for s in st["stages"]}
    assert by["bbot_light"]["status"] == "done", by["bbot_light"]["summary"]
    calls = (tools / "home" / "bbot_calls.log").read_text().splitlines()
    light_dry = [l for l in calls if "-n light" in l and "--dry-run" in l]
    light_real = [l for l in calls if "-n light" in l and "--dry-run" not in l]
    # the loop needed at least three dry runs (both bad, drop one, drop other, clean) and the real
    # pass requested neither stale name
    assert len(light_dry) >= 3
    assert light_real and all("zzbad" not in l for l in light_real)
    ev = [e["message"] for e in client.get(f"/api/scans/{sid}/events").json()["events"]]
    assert any("does not have module" in m and "zzbad" in m and "zzbad2" in m for m in ev)
    assert by["bbot_light"]["summary"]["modules_dropped"] == ["zzbad", "zzbad2"]
    ov = client.get(f"/api/scans/{sid}/overview").json()
    assert any("zzbad, zzbad2" in n for n in ov["not_collected"])
    assert next(s for s in ov["sources"] if s["short"] == "TLS")["why"] == "turned off for this scan"


def test_lookalike_severity():
    from asm.scan_run.stages.lookalikes import lookalike_severity as ls
    assert ls("acme.com", "acne.com", "replacement")[0] == "low"
    assert ls("acme.com", "acme-acme.com", "addition")[0] == "medium"
    assert ls("acme.com", "acmelogin.com", "addition")[0] == "medium"
    assert ls("acme.com", "xn--cme-5cd.com", "homoglyph")[0] == "medium"
    assert ls("eventbrite.com", "eventbrlte.com", "replacement")[0] == "medium"


def test_rerun_all_and_retry_turned_off_stage_and_counts(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "tls", "email"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    by = {s["key"]: s["status"] for s in st["stages"]}
    assert by["gau"] == "skipped"
    c = client.get(f"/api/scans/{sid}/counts").json()
    assert c["domains"] == 1 and c["subdomains_in_scope"] > 0 and c["live_hosts"] > 0 and c["web_endpoints"] > 0
    assert c["certificates"] > 0 and c["issues"] == sum(c["issues_by_severity"].values())
    # running a stage that was turned off turns it on
    assert client.post(f"/api/scans/{sid}/stages/gau/retry", headers=h).status_code == 202
    st = wait_done(client, sid)
    assert {s["key"]: s["status"] for s in st["stages"]}["gau"] == "done"
    assert "gau" in client.get(f"/api/scans/{sid}").json()["options"]["stages"]
    # re-run everything that's enabled
    n = len((tools / "home" / "bbot_calls.log").read_text().splitlines())
    r = client.post(f"/api/scans/{sid}/rerun", headers=h)
    assert r.status_code == 202 and set(r.json()["rerunning"]) == {"bbot_light", "tls", "email", "gau", "consolidate"}
    st = wait_done(client, sid)
    assert st["status"] == "completed"
    assert len((tools / "home" / "bbot_calls.log").read_text().splitlines()) > n


def test_bbot_progress_parse():
    from asm.api_run import _bbot_progress
    assert _bbot_progress("x: Events produced so far: DNS_NAME: 1,449, URL: 403, FINDING: 2 (1 LOW, 1 INFO)") == \
        {"DNS_NAME": 1449, "URL": 403, "FINDING": 2}


def test_dry_run_check_with_non_ascii_earlier_log(authed, tools):
    """Regression: the dry-run check sliced characters by a byte offset, so multi-byte text from an
    earlier run (gowitness prints bullets) hid BBOT's 'Loaded ... modules' line."""
    client, h, sid = ready_scan(authed, tools)
    from asm.app import state
    db = state.db()
    run_dir = Path(db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"]); db.close()
    (run_dir / "logs").mkdir(parents=True, exist_ok=True)
    (run_dir / "logs" / "bbot_light.log").write_text("  \u2022 gowitness scan file -f x\n" * 400, encoding="utf-8")
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    bb = next(s for s in st["stages"] if s["key"] == "bbot_light")
    assert bb["status"] == "done", bb["summary"]


def test_counts_survive_second_bbot_pass(authed, tools):
    """The ticker must not drop to 0 when BBOT's DNS-only pass starts reporting its own (smaller) totals."""
    client, h, sid = ready_scan(authed, tools)
    from asm.app import state
    from asm.api_run import live_counts
    from asm.db import now
    db = state.db()
    try:
        db.run("UPDATE scans SET status = 'running' WHERE id = ?", sid)
        db.run("INSERT INTO stages (scan_id, stage_key, status, started_at) VALUES (?, 'bbot_light', 'running', ?)", sid, "2000-01-01T00:00:00+00:00")
        for msg in ("[INFO] light: Events produced so far: DNS_NAME: 300, URL: 250",
                    "[INFO] light: Events produced so far: DNS_NAME: 449, URL: 398, FINDING: 2 (1 LOW, 1 INFO)",
                    "[INFO] dnsonly: Events produced so far: DNS_NAME: 12, SCAN: 1"):
            db.run("INSERT INTO events (scan_id, stage_key, ts, level, message) VALUES (?, 'bbot_light', ?, 'log', ?)", sid, now(), msg)
        c = live_counts(db, sid, db.one("SELECT * FROM scans WHERE id = ?", sid))
    finally:
        db.close()
    assert c["web_endpoints"] == 398 and c["bbot_live"]["DNS_NAME"] == 461


def test_bbot3_output_parsed_and_reuse(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "zap"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    by = {s["key"]: s for s in st["stages"]}
    sm = by["bbot_light"]["summary"]
    n_live = sm["live_hosts"]
    assert n_live > 0 and sm["web_endpoints"] == 2 * n_live and sm["technologies"] == n_live and sm["screenshots"] == 1
    assert by["zap"]["status"] == "done", by["zap"]["summary"]
    # re-read saved output without running BBOT again
    calls = len((tools / "home" / "bbot_calls.log").read_text().splitlines())
    r = client.post(f"/api/scans/{sid}/stages/bbot_light/retry?reuse=1", headers=h)
    assert r.status_code == 202 and r.json()["reuse_output"] is True
    st = wait_done(client, sid)
    assert next(s for s in st["stages"] if s["key"] == "bbot_light")["summary"]["web_endpoints"] == 2 * n_live
    assert len((tools / "home" / "bbot_calls.log").read_text().splitlines()) == calls


def test_ev_data_formats():
    from asm.scan_run.events import ev_data, ev_url
    assert ev_url({"data_json": {"url": "https://a.example/x"}}) == "https://a.example/x"
    assert ev_url({"data_json": "{'url': 'https://a.example/'}"}) == "https://a.example/"
    assert ev_url({"data": "https://b.example/"}) == "https://b.example/"
    assert ev_url({"data": None}) is None and ev_url({}) is None
    assert ev_data({"data": "x.example:443"}) == "x.example:443"


def test_parse_nmap_normal():
    from asm.scan_run.stages.ports import parse_nmap_normal
    text = """# Nmap 7.99 scan initiated Wed Nov 18 18:10:12 2026
Nmap scan report for readmessl.com (104.16.241.118)
Host is up.

PORT     STATE SERVICE      VERSION
80/tcp   open  http?
2052/tcp open  clearvisn?

Nmap scan report for 198.51.100.7
PORT   STATE SERVICE
22/tcp open  ssh
"""
    assert parse_nmap_normal(text) == {"104.16.241.118": [80, 2052], "198.51.100.7": [22]}


def test_shared_infra():
    from asm.scan_run.stages.ports import is_shared_infra
    assert is_shared_infra("certara2.mktoweb.com", ["acme.com"])
    assert not is_shared_infra("api.acme.com", ["acme.com"])
    assert not is_shared_infra(None, ["acme.com"])


def test_stages_run_in_parallel_respecting_dependencies(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "tls", "zap", "ports", "email", "gau", "lookalikes"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    assert st["status"] == "completed"
    ev = client.get(f"/api/scans/{sid}/events").json()["events"]
    order = [(e["stage_key"], e["message"].split(":")[0]) for e in ev if e["message"].startswith(("Stage started", "Stage complete"))]
    pos = {k: i for i, k in enumerate(order)}
    # independent stages start before BBOT finishes
    assert pos[("tls", "Stage started")] < pos[("bbot_light", "Stage complete")]
    assert pos[("email", "Stage started")] < pos[("bbot_light", "Stage complete")]
    # dependants wait
    assert pos[("zap", "Stage started")] > pos[("bbot_light", "Stage complete")]
    assert pos[("zap", "Stage started")] > pos[("tls", "Stage complete")]
    assert pos[("ports", "Stage started")] > pos[("bbot_light", "Stage complete")]
    assert pos[("consolidate", "Stage started")] == max(i for (k, kind), i in pos.items() if kind == "Stage started")


def test_humanize_samples():
    from asm.humanize import humanize as hz
    h = hz("bbot_light", "log", "[INFO] light: Events produced so far: DNS_NAME: 1,449, URL: 403, OPEN_TCP_PORT: 377, FINDING: 2 (1 LOW, 1 INFO), SCAN: 1")
    assert h["text"] == "Found so far: 1,449 host names · 403 web pages · 2 findings" and h["key"] == "found:light"
    h = hz("bbot_light", "log", "[INFO] dnsonly: Modules running (incoming:processing:outgoing) baddns(614:8:0), dnsresolve(0:0:0)")
    assert h["text"] == "Working: checking for takeovers (8 active, 614 queued)" and h["kind"] == "progress"
    assert hz("bbot_light", "log", "[INFO] light: No events in queue (0 processed in the past 15 seconds)") is None
    assert hz("zap", "log", "Job spider set context = estate") is None
    assert hz("zap", "log", "Job spider requesting URL https://a.example/")["text"] == "Spider: visiting https://a.example/"
    assert "Finding (medium): Dangling CNAME" in hz("bbot_light", "log", "[FINDING]           \tSeverity: [MEDIUM] Confidence: [MEDIUM] Dangling CNAME, possible takeover\tbaddns\t(x)")["text"]
    assert hz("tls", "log", '{"host":"a.example","tls_version":"tls13","not_after":"2027-01-02T00:00:00Z","mismatched":true}')["text"] == \
        "a.example: TLS 1.3 · certificate valid to 2027-01-02 · name mismatch"
    assert hz("bbot_light", "cmd", "$ bbot -t x -n dnsonly -y")["text"] == "Starting BBOT takeover checks"
    assert hz(None, "info", "Stage complete: a 1, b 2")["text"] == "Finished: a 1 · b 2"


def test_start_keeps_discovery_record(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["email"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    c = client.get(f"/api/scans/{sid}/candidates").json()
    assert c["discovery"] and c["discovery"]["status"] == "done"


def test_zap_plan_one_context_per_host_and_limits():
    from asm.scan_run.context import Ctx
    from asm.scan_run.stages.zap import build_zap_plan, zap_minutes
    from asm.settings_model import Settings
    import re
    c = Ctx(state=None, scan_id="x", run_dir=__import__("pathlib").Path("/tmp/r"), runner=None, providers=None,
            settings=Settings(), options={"zap_spider_minutes": 3, "zap_ajax_minutes": 3}, roots=["acme.com"],
            light_hosts=[], dns_hosts=[], exclusions=[], secrets={})
    targets = [f"https://h{i}.acme.com" for i in range(30)]
    plan = build_zap_plan(c, targets)
    assert len(plan["env"]["contexts"]) == 30
    for ctx, t in zip(plan["env"]["contexts"], targets, strict=True):
        assert ctx["urls"] == [t] and len(ctx["includePaths"]) == 1
        assert not re.fullmatch(ctx["includePaths"][0], "https://h99.acme.com/")   # never another host
    spiders = [j for j in plan["jobs"] if j["type"] == "spider"]
    assert all(j["parameters"]["maxDepth"] and j["parameters"]["maxChildren"] for j in spiders)
    assert zap_minutes(c, 30) >= 30 * 7.5                                # sized to the plan, not a flat 4 hours


def test_status_rank_and_dead_hosts_skipped():
    from asm.scan_run.intake import status_rank
    assert status_rank(200) < status_rank(401) < status_rank(301) < status_rank(None) < status_rank(403) == status_rank(503)


def test_zap_waits_for_host_choice_then_scans_only_chosen(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"stages": ["bbot_light", "tls", "zap", "email"], "zap_confirm_targets": True, "zap_active": True, "zap_active_minutes": 5}, headers=h)
    client.post(f"/api/scans/{sid}/start?confirm=active", headers=h)
    stage = lambda k: next(s for s in client.get(f"/api/scans/{sid}/stages").json()["stages"] if s["key"] == k)
    assert pump(client, lambda: stage("zap")["status"] == "waiting", timeout=20)
    assert stage("email")["status"] == "done"                      # other stages carried on
    info = client.get(f"/api/scans/{sid}/zap/targets").json()
    assert info["waiting"] and len(info["candidates"]) >= 2 and info["selected"] == info["recommended"]
    pick = [info["candidates"][-1]["host"]]
    assert client.put(f"/api/scans/{sid}/zap/targets", json={"hosts": ["evil.example"]}, headers=h).status_code == 422
    r = client.post(f"/api/scans/{sid}/zap/confirm", json={"hosts": pick}, headers=h)
    assert r.status_code == 200 and r.json()["confirmed"] == 1
    st = wait_done(client, sid)
    assert st["status"] == "completed" and next(s for s in st["stages"] if s["key"] == "zap")["summary"]["sites"] == 1
    from asm.app import state
    db = state.db()
    run_dir = Path(db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"]); db.close()
    plan = __import__("yaml").safe_load((run_dir / "zap" / "plan.yaml").read_text())
    assert [c["urls"][0] for c in plan["env"]["contexts"]] == [info["candidates"][-1]["url"]]


def test_pause_freezes_and_resume_continues(authed, tools):
    (tools / "home" / "ZAP_SLEEP").write_text("4")
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "zap"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    stage = lambda k: next(s for s in client.get(f"/api/scans/{sid}/stages").json()["stages"] if s["key"] == k)
    assert pump(client, lambda: stage("zap")["status"] == "running", timeout=20)
    assert client.post(f"/api/scans/{sid}/pause", headers=h).status_code == 200
    assert client.get(f"/api/scans/{sid}/stages").json()["paused"] is True
    import time as _t
    t0 = _t.time()
    pump(client, lambda: False, timeout=6)                         # ZAP would finish in 4s if it weren't frozen
    assert stage("zap")["status"] == "running"
    assert client.post(f"/api/scans/{sid}/resume", headers=h).status_code == 200
    st = wait_done(client, sid)
    assert st["status"] == "completed" and _t.time() - t0 >= 6


def test_a_broken_off_pass_records_the_hosts_it_did_not_reach(authed, tools):      # #441
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    (tools / "home" / "BBOT_PARTIAL_light").write_text("")
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    bb = next(s for s in st["stages"] if s["key"] == "bbot_light")
    assert bb["status"] == "done" and "not_reached" not in bb["summary"], bb["summary"]      # not shown with the counts
    from asm.app import state
    db = state.db()
    try:
        row = db.one("SELECT summary FROM stages WHERE scan_id = ? AND stage_key = 'bbot_light'", sid)
        live = {r["host"] for r in db.all("SELECT host FROM assets WHERE scan_id = ? AND is_live = 1", sid)}
    finally:
        db.close()
    lost = json.loads(row["summary"])["not_reached"]
    assert lost["web"] and lost["ip"] and not live & set(lost["web"])


def test_a_light_pass_that_fails_outright_records_the_hosts_it_did_not_reach(authed, tools, monkeypatch):      # #444
    by, _client, _h, sid = _stuck(authed, tools, monkeypatch, "light")
    assert by["bbot_light"]["status"] == "failed"
    from asm.app import state
    db = state.db()
    try:
        row = db.one("SELECT summary FROM stages WHERE scan_id = ? AND stage_key = 'bbot_light'", sid)
    finally:
        db.close()
    lost = json.loads(row["summary"]).get("not_reached", {})
    assert lost.get("web") and lost.get("ip"), row["summary"]


def test_retrying_a_bbot_stage_keeps_what_the_later_stages_never_checked(authed, tools):      # #445
    from asm.app import state
    from asm.scan_view.age import left_out
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    (tools / "home" / "BBOT_PARTIAL_light").write_text("")
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    db = state.db()
    try:      # as if the web files stage had then run, with no way to check the hosts that pass never reached
        db.run("UPDATE stages SET status = 'done', summary = '{}' WHERE scan_id = ? AND stage_key = 'webfiles'", sid)
    finally:
        db.close()

    def unchecked():
        db = state.db()
        try:
            return {u for u in left_out(db, sid) if u[0] == "webfiles"}
        finally:
            db.close()

    before = unchecked()
    assert before
    (tools / "home" / "BBOT_PARTIAL_light").unlink()
    for _ in range(2):      # nor does a second retry, once the stage's own summary no longer lists them
        client.post(f"/api/scans/{sid}/stages/bbot_light/retry", headers=h)
        st = wait_done(client, sid)
        assert unchecked() == before
    assert all("unreached" not in s["summary"] for s in st["stages"])      # not shown with the counts
    client.post(f"/api/scans/{sid}/stages/webfiles/retry", headers=h)       # it has now run against them
    wait_done(client, sid)
    assert not unchecked()


def _summary(sid, key):
    from asm.app import state
    db = state.db()
    try:
        return json.loads(db.one("SELECT summary FROM stages WHERE scan_id = ? AND stage_key = ?", sid, key)["summary"] or "{}")
    finally:
        db.close()


@pytest.mark.parametrize("url", ["stages/bbot_light/retry", "rerun"])
def test_a_cancelled_retry_keeps_the_hosts_the_broken_off_pass_did_not_reach(authed, tools, url):      # #465
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    (tools / "home" / "BBOT_PARTIAL_light").write_text("")
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    lost = _summary(sid, "bbot_light")["not_reached"]
    (tools / "home" / "BBOT_PARTIAL_light").unlink()
    (tools / "home" / "BBOT_HANG").write_text("30")
    assert client.post(f"/api/scans/{sid}/{url}", headers=h).status_code == 202
    assert pump(client, lambda: any(s["key"] == "bbot_light" and s["status"] == "running"
                                    for s in client.get(f"/api/scans/{sid}/stages").json()["stages"]), timeout=20)
    client.post(f"/api/scans/{sid}/cancel", headers=h)
    assert wait_done(client, sid)["status"] == "cancelled"
    assert _summary(sid, "bbot_light")["not_reached"] == lost
    (tools / "home" / "BBOT_HANG").unlink()
    time.sleep(1)      # #478: two moves of a pass's old output within one second collide
    client.post(f"/api/scans/{sid}/stages/bbot_light/retry", headers=h)     # a run that finishes replaces the list
    wait_done(client, sid)
    assert "not_reached" not in _summary(sid, "bbot_light")


def test_retrying_only_reenrich_keeps_what_it_reached_and_missed_before(authed, tools, monkeypatch):      # #465
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "reenrich"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    before = {"reached": {"web": ["a.acme.com"], "ip": []}, "not_reached": {"web": ["b.acme.com"], "ip": []}}
    db = state.db()
    try:
        db.run("UPDATE stages SET summary = ? WHERE scan_id = ? AND stage_key = 'reenrich'", json.dumps(before), sid)
    finally:
        db.close()
    client.post(f"/api/scans/{sid}/stages/reenrich/retry", headers=h)
    wait_done(client, sid)
    after = _summary(sid, "reenrich")
    assert "a.acme.com" in after["reached"]["web"] and after["not_reached"]["web"] == ["b.acme.com"]
    from asm.scan_run.stages import bbot_light
    monkeypatch.setattr(bbot_light, "_new_inscope_hosts", lambda c, cap=300: ["b.acme.com"])
    client.post(f"/api/scans/{sid}/stages/reenrich/retry", headers=h)
    wait_done(client, sid)
    assert _summary(sid, "reenrich")["not_reached"]["web"] == []


def test_a_stage_that_stores_no_result_keeps_the_reach_lists(authed, tools, tmp_path):      # #465
    from asm.app import state
    from asm.runner import Runner
    _client, _h, sid = ready_scan(authed, tools)
    r = Runner(state.cfg.db_path, sid, tmp_path, [])
    lists = lambda: {k: v for k, v in json.loads(db.one("SELECT summary FROM stages WHERE stage_key = 'reenrich'")["summary"]).items()
                     if k.endswith("reached")}
    db = state.db()
    r.set_stage("reenrich", "done", summary=json.dumps({"not_reached": {"web": ["a", "b"]}, "reached": {"web": ["c"]}}))
    for status in ("skipped", "failed"):
        r.set_stage("reenrich", "running")
        r.set_stage("reenrich", status, summary=json.dumps({"reason": "x"}))
        assert lists() == {"not_reached": {"web": ["a", "b"]}, "reached": {"web": ["c"]}}
    r.set_stage("reenrich", "running")
    r.set_stage("reenrich", "done", summary=json.dumps({"reached": {"web": ["a"]}}))
    assert lists() == {"not_reached": {"web": ["b"]}, "reached": {"web": ["a", "c"]}}
    r.set_stage("reenrich", "running")      # a complete run asked b and found it dead: nothing is left to check
    r.set_stage("reenrich", "done", summary=json.dumps({"asked": ["b"]}))
    assert lists() == {"not_reached": {"web": []}, "reached": {"web": ["a", "c"]}}
    assert "asked" not in _summary(sid, "reenrich")
    db.close()


def test_a_finished_light_pass_clears_the_list_even_if_a_later_pass_fails(authed, tools, monkeypatch):      # #465
    _limit(monkeypatch, "dnsonly", 2)
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light"]}, headers=h)
    (tools / "home" / "BBOT_PARTIAL_light").write_text("")
    client.post(f"/api/scans/{sid}/start", headers=h)
    wait_done(client, sid)
    assert _summary(sid, "bbot_light")["not_reached"]
    (tools / "home" / "BBOT_PARTIAL_light").unlink()
    (tools / "home" / "BBOT_STUCK_dnsonly").write_text("")
    client.post(f"/api/scans/{sid}/stages/bbot_light/retry", headers=h)
    st = wait_done(client, sid)
    assert next(s for s in st["stages"] if s["key"] == "bbot_light")["status"] == "failed"
    assert not _summary(sid, "bbot_light").get("not_reached")
