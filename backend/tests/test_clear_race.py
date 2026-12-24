"""Issue 43: st_ports _clear(internetdb) must not delete st_cloud internetdb-extra findings.

ports and cloud have no dependency on each other, so they can run side by
side; a prefix-LIKE clear let one stage delete the other rows mid-flight.
"""
from test_pipeline import AUTH, ready_scan, tools, wait_done  # noqa: F401


def test_clear_deletes_only_its_own_label(tmp_path):
    from asm.db import DB, migrate
    from asm.scan_run.intake import _clear
    p = tmp_path / "x.db"
    migrate(p)
    db = DB(p)
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) "
               "VALUES (?, ?, ?, ?, ?)", "s1", "acme.com", "completed", "now", "/tmp")
        for tool in ("internetdb", "internetdb-extra"):
            db.run("INSERT INTO findings (scan_id, area, severity, title, host, source_tool) "
                   "VALUES (?, ?, ?, ?, ?, ?)", "s1", "exposure", "high",
                          "RDP exposed on port 3389", "1.0.0.1", tool)
        _clear(db, "s1", "internetdb")
        left = [r["source_tool"] for r in db.all(
            "SELECT source_tool FROM findings WHERE scan_id = ?", "s1")]
    finally:
        db.close()
    assert left == ["internetdb-extra"], left


def test_ports_clear_cannot_delete_cloud_extra_ip_findings(authed, tools, monkeypatch):
    import asm.scan_run.stages.ports as ports_mod

    client, h, sid = ready_scan(authed, tools,
        extra_dns={"cdn.acme.com": {"cname": [], "ips": ["104.16.0.1"]}})
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={
        "zap_confirm_targets": False,
        "stages": ["bbot_light", "ports", "email"],
        "extra_ips": ["1.0.0.1"]}, headers=h)

    real_smap = ports_mod._smap
    injected = [False]

    async def smap_then_cloud(c, stage, ips, tag):
        out = await real_smap(c, stage, ips, tag)
        if stage == "ports" and not injected[0]:
            injected[0] = True
            await ports_mod.st_cloud(c)   # cloud commits mid-flight
        return out

    monkeypatch.setattr(ports_mod, "_smap", smap_then_cloud)
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    st = wait_done(client, sid)

    def exposure_highs():
        from asm.app import state
        db = state.db()
        try:
            sql = "SELECT source_tool, host FROM findings"
            sql += " WHERE scan_id = ? AND area = ? AND severity = ?"
            return [dict(r) for r in db.all(sql, sid, "exposure", "high")]
        finally:
            db.close()

    by = {s["key"]: s for s in st["stages"]}
    assert st["status"] == "completed", {k: (v["status"], v["summary"]) for k, v in by.items()}
    assert injected[0], {k: (v["status"], v["summary"]) for k, v in by.items()}
    assert by["ports"]["summary"]["risky_services"] >= 1
    rows = exposure_highs()
    on_extra = [r for r in rows if r["host"] == "1.0.0.1"]
    assert on_extra and all(r["source_tool"] == "internetdb-extra" for r in on_extra), rows

    assert client.post(f"/api/scans/{sid}/stages/ports/retry", headers=h).status_code == 202
    st = wait_done(client, sid)
    assert st["status"] == "completed", st["status"]
    rows = exposure_highs()
    on_extra = [r for r in rows if r["host"] == "1.0.0.1"]
    assert on_extra and all(r["source_tool"] == "internetdb-extra" for r in on_extra), rows
    assert not any(r["source_tool"] == "internetdb" and r["host"] == "1.0.0.1" for r in rows), rows


def _count_by_tool(sid, tool):
    from asm.app import state
    db = state.db()
    try:
        return db.one("SELECT COUNT(*) AS n FROM findings WHERE scan_id = ? AND source_tool = ?", sid, tool)["n"]
    finally:
        db.close()


def test_bbot_light_retry_does_not_duplicate_asn_findings(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "email"]}, headers=h)
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert _count_by_tool(sid, "asn") == 2           # the fake bbot emits two netblocks

    assert client.post(f"/api/scans/{sid}/stages/bbot_light/retry", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert _count_by_tool(sid, "asn") == 2           # a re-run replaces them, it does not add to them


def test_reenrich_retry_does_not_duplicate_historical_findings(authed, tools, monkeypatch):
    import asm.scan_run.stages.bbot_light as bl
    real_pass = bl._bbot_pass

    async def pass_unless_reenrich(c, name, *a, **kw):
        return None if name == "reenrich" else await real_pass(c, name, *a, **kw)

    monkeypatch.setattr(bl, "_new_inscope_hosts", lambda c, cap=300: ["old.acme.com"])   # seen only in history
    monkeypatch.setattr(bl, "_bbot_pass", pass_unless_reenrich)                          # ...and it never resolves
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False,
                                                   "stages": ["bbot_light", "reenrich", "email"]}, headers=h)
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert _count_by_tool(sid, "reenrich") == 1

    assert client.post(f"/api/scans/{sid}/stages/reenrich/retry", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert _count_by_tool(sid, "reenrich") == 1


def test_a_reenrich_probe_that_checked_nothing_does_not_call_its_hosts_gone(authed, tools, monkeypatch):      # #374
    import asm.scan_run.stages.bbot_light as bl
    from asm.runner import StageFailed
    real_pass = bl._bbot_pass

    async def stuck(c, name, *a, **kw):
        if name == "reenrich":
            raise StageFailed("BBOT pass reenrich ran out of time")
        return await real_pass(c, name, *a, **kw)

    monkeypatch.setattr(bl, "_new_inscope_hosts", lambda c, cap=300: ["old.acme.com"])
    monkeypatch.setattr(bl, "_bbot_pass", stuck)
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False, "stages": ["bbot_light", "reenrich", "email"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    st = wait_done(client, sid)
    by = {s["key"]: s["status"] for s in st["stages"]}
    assert by["reenrich"] == "failed" and by["email"] == "done" and _count_by_tool(sid, "reenrich") == 0


# --- issue 51: st_reenrich's bbot:{mod} findings share a label with st_bbot_light's ---------------------------

def _reenrich_with_finding(monkeypatch):
    """Reenrich candidate old.acme.com whose BBOT pass reports one FINDING. The #50 test above stubs the pass to
    nothing; here it must write real output, so only name == "reenrich" is replaced and the rest run the fake bbot."""
    import json
    import asm.scan_run.stages.bbot_light as bl
    real_pass = bl._bbot_pass

    async def pass_with_finding(c, name, *a, **kw):
        if name != "reenrich":
            return await real_pass(c, name, *a, **kw)
        out = c.run_dir / "bbot" / "reenrich" / "output.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"type": "FINDING", "host": "old.acme.com", "module": "http",
                                   "data_json": {"severity": "LOW", "description": "reenrich-only http finding"}}) + "\n")
        return out

    monkeypatch.setattr(bl, "_new_inscope_hosts", lambda c, cap=300: ["old.acme.com"])
    monkeypatch.setattr(bl, "_bbot_pass", pass_with_finding)


def _bbot_rows(sid, reenrich: bool):
    """bbot:* rows whose evidence file is (or is not) the reenrich pass output."""
    from asm.app import state
    db = state.db()
    try:
        op = "" if reenrich else "NOT "
        return db.one("SELECT COUNT(*) AS n FROM findings WHERE scan_id = ? AND source_tool LIKE 'bbot:%' "
                      f"AND COALESCE(evidence_file, '') {op}LIKE 'bbot/reenrich/%'", sid)["n"]
    finally:
        db.close()


def _run_both(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False,
                                                   "stages": ["bbot_light", "reenrich", "email"]}, headers=h)
    assert client.post(f"/api/scans/{sid}/start", headers=h).status_code == 202
    assert wait_done(client, sid)
    return client, h, sid


def test_reenrich_retry_does_not_duplicate_its_bbot_findings(authed, tools, monkeypatch):
    _reenrich_with_finding(monkeypatch)
    client, h, sid = _run_both(authed, tools)
    assert _bbot_rows(sid, reenrich=True) == 1

    assert client.post(f"/api/scans/{sid}/stages/reenrich/retry", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert _bbot_rows(sid, reenrich=True) == 1


def test_bbot_light_retry_keeps_reenrich_bbot_findings(authed, tools, monkeypatch):
    _reenrich_with_finding(monkeypatch)
    client, h, sid = _run_both(authed, tools)
    light = _bbot_rows(sid, reenrich=False)
    assert light > 0 and _bbot_rows(sid, reenrich=True) == 1

    assert client.post(f"/api/scans/{sid}/stages/bbot_light/retry", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert _bbot_rows(sid, reenrich=True) == 1       # bbot_light's prefix clear must not take reenrich's row
    assert _bbot_rows(sid, reenrich=False) == light  # and its own rows are replaced, not added to


def test_clear_prefix_scopes_by_evidence_file_and_treats_null_as_bbot_light(tmp_path):
    from asm.db import DB, migrate
    from asm.scan_run.intake import REENRICH_EVIDENCE, _clear_prefix
    p = tmp_path / "x.db"
    migrate(p)
    db = DB(p)

    def seed():
        db.run("DELETE FROM findings")
        for host, efile in (("a", "bbot/light/output.json"), ("b", REENRICH_EVIDENCE + "output.json"), ("c", None)):
            db.run("INSERT INTO findings (scan_id, area, severity, title, host, source_tool, evidence_file) "
                   "VALUES ('s1', 'web', 'info', 't', ?, 'bbot:http', ?)", host, efile)

    def left():
        return sorted(r["host"] for r in db.all("SELECT host FROM findings"))
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'completed', 'now', '/tmp')")
        seed(); _clear_prefix(db, "s1", "bbot:", except_efile=REENRICH_EVIDENCE)
        assert left() == ["b"]                       # light + the NULL-evidence row go, reenrich's stays
        seed(); _clear_prefix(db, "s1", "bbot:", only_efile=REENRICH_EVIDENCE)
        assert left() == ["a", "c"]                  # only reenrich's goes; NULL is never reenrich's
    finally:
        db.close()


def test_reenrich_rows_carry_the_shared_evidence_prefix(authed, tools, monkeypatch):
    from asm.app import state
    from asm.scan_run.intake import REENRICH_EVIDENCE
    _reenrich_with_finding(monkeypatch)
    _, _, sid = _run_both(authed, tools)
    db = state.db()
    try:
        rows = db.all("SELECT evidence_file FROM findings WHERE scan_id = ? AND source_tool = 'bbot:http'", sid)
    finally:
        db.close()
    assert rows and all(r["evidence_file"].startswith(REENRICH_EVIDENCE) for r in rows), rows


def test_a_reenrich_pass_that_breaks_off_calls_no_host_gone_and_keeps_what_it_had(authed, tools, monkeypatch):      # #401
    import json
    import asm.scan_run.stages.bbot_light as bl
    real_pass = bl._bbot_pass
    broke = []

    async def pass_that_breaks_off(c, name, *a, **kw):
        if name != "reenrich":
            return await real_pass(c, name, *a, **kw)
        out = c.run_dir / "bbot" / "reenrich" / "output.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        host = "new.acme.com" if broke else "old.acme.com"
        events = [{"type": "FINDING", "host": host, "module": "http", "data_json": {"severity": "LOW", "description": f"found on {host}"}}]
        if broke:
            c.partial_passes.setdefault("reenrich", set()).add(name)
            events.append({"type": "DNS_NAME", "data": "gone.acme.com", "host": "gone.acme.com", "resolved_hosts": ["93.184.216.34"]})
        out.write_text("".join(json.dumps(e) + "\n" for e in events))
        return out

    first = ["gone.acme.com", "new.acme.com", "old.acme.com"]
    monkeypatch.setattr(bl, "_new_inscope_hosts", lambda c, cap=300: first + (["unreached.acme.com"] if broke else []))
    monkeypatch.setattr(bl, "_bbot_pass", pass_that_breaks_off)
    client, h, sid = _run_both(authed, tools)
    assert _count_by_tool(sid, "reenrich") == 3 and _bbot_rows(sid, reenrich=True) == 1
    broke.append(True)
    assert client.post(f"/api/scans/{sid}/stages/reenrich/retry", headers=h).status_code == 202
    assert wait_done(client, sid)
    # no "gone" row for the host it never reached, the one that now resolves loses its row, the others keep theirs
    assert _count_by_tool(sid, "reenrich") == 2 and _bbot_rows(sid, reenrich=True) == 2


def test_a_reenrich_retry_keeps_the_findings_of_hosts_it_added_before(authed, tools, monkeypatch):      # #433
    import json
    import asm.scan_run.stages.bbot_light as bl
    real_pass = bl._bbot_pass
    new = ["old.acme.com"]

    async def pass_per_host(c, name, hosts, *a, **kw):
        if name != "reenrich":
            return await real_pass(c, name, hosts, *a, **kw)
        out = c.run_dir / "bbot" / "reenrich" / "output.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("".join(json.dumps({"type": "FINDING", "host": h, "module": "http",
                                           "data_json": {"severity": "LOW", "description": f"found on {h}"}}) + "\n" for h in hosts))
        return out

    monkeypatch.setattr(bl, "_new_inscope_hosts", lambda c, cap=300: list(new))
    monkeypatch.setattr(bl, "_bbot_pass", pass_per_host)
    client, h, sid = _run_both(authed, tools)
    assert _bbot_rows(sid, reenrich=True) == 1
    new[:] = ["other.acme.com"]                      # old.acme.com is an asset now, so this run doesn't ask it
    assert client.post(f"/api/scans/{sid}/stages/reenrich/retry", headers=h).status_code == 202
    assert wait_done(client, sid)
    assert _bbot_rows(sid, reenrich=True) == 2 and _count_by_tool(sid, "reenrich") == 2


def test_moved_aside_output_still_belongs_to_its_pass(tmp_path):      # #435
    from asm.db import DB, migrate
    from asm.findings import record
    from asm.scan_run.intake import REENRICH_EVIDENCE, _clear_prefix, _repoint
    from asm.stages import stage_of_finding

    migrate(tmp_path / "x.db")
    db = DB(tmp_path / "x.db")
    try:
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'completed', 'now', '/tmp')")
        for host, name in (("a", "light"), ("b", "reenrich")):
            record(db, "s1", "web", "info", host, host, "bbot:http", efile=f"bbot/{name}/output.json")
            _repoint(db, "s1", name, f"{name}.prev.20260101000000")
        rows = db.all("SELECT * FROM findings ORDER BY id")
        assert rows[1]["evidence_file"] == "bbot/reenrich.prev.20260101000000/output.json"
        assert [stage_of_finding(r).key for r in rows] == ["bbot_light", "reenrich"]
        _clear_prefix(db, "s1", "bbot:", except_efile=REENRICH_EVIDENCE)
        assert [r["host"] for r in db.all("SELECT host FROM findings")] == ["b"]
        _clear_prefix(db, "s1", "bbot:", only_efile=REENRICH_EVIDENCE)
        assert db.all("SELECT host FROM findings") == []
    finally:
        db.close()


def test_moving_output_aside_twice_in_one_second_gives_two_names(tmp_path):      # #478
    from asm.scan_run.intake import _rotate
    names = []
    for _ in range(2):
        (tmp_path / "pass").mkdir()
        (tmp_path / "pass" / "output.json").write_text("{}")
        names.append(_rotate(tmp_path / "pass"))
    assert len(set(names)) == 2
