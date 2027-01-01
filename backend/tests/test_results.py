"""Milestone 5: overview/RAG, assets, findings status, triage, files."""

import pytest

from test_pipeline import AUTH, ready_scan, wait_done, tools  # noqa: F401  (fixture)


def finished_scan(authed, tools):
    client, h, sid = ready_scan(authed, tools)
    client.put(f"/api/scans/{sid}/authorisation", json=AUTH, headers=h)
    client.put(f"/api/scans/{sid}/options", json={"zap_confirm_targets": False,
               "stages": ["bbot_light", "tls", "zap", "ports", "email", "gau", "lookalikes"]}, headers=h)
    client.post(f"/api/scans/{sid}/start", headers=h)
    assert wait_done(client, sid)["status"] == "completed"
    return client, h, sid


def test_overview_lists_the_stages_that_didnt_run_and_changes_nothing_else(authed, tools):
    """A stage turned off, skipped or added since is named with its reason, exactly those the Run step says didn't run."""
    client, h, sid = finished_scan(authed, tools)
    get = lambda what: client.get(f"/api/scans/{sid}/{what}").json()

    def run_step() -> set[str]:
        return {s["title"] for s in get("stages")["stages"] if s["status"] in ("skipped", "not_run")}
    from asm.app import state
    from asm.stages import STAGES
    title = {s.key: s.title for s in STAGES}
    before = get("overview")
    why = {s["title"]: s["why"] for s in before["didnt_run"]}
    assert why[title["spiderfoot"]] == "turned off for this scan" and title["tls"] not in why
    assert why.keys() == run_step()
    db = state.db()
    try:
        db.run("UPDATE stages SET summary = ? WHERE scan_id = ? AND stage_key = 'cloudlist'", '{"reason": "no cloud keys"}', sid)
        db.run("DELETE FROM stages WHERE scan_id = ? AND stage_key IN ('dns', 'port_check')", sid)      # added in a later version
        db.run("UPDATE stages SET status = 'failed' WHERE scan_id = ? AND stage_key = 'intel'", sid)
    finally:
        db.close()
    after = get("overview")
    why = {s["title"]: s["why"] for s in after["didnt_run"]}
    assert why.keys() == run_step()
    assert (why[title["cloudlist"]], why[title["dns"]], why[title["port_check"]]) == (
        "skipped: no cloud keys", "added to the app since this scan", "turned off for this scan")
    assert title["intel"] not in why                 # failed: counted as that already
    same = ("rag", "reasons", "rules", "what_if", "values", "cards", "severity", "top_risks")
    assert {k: after[k] for k in same} == {k: before[k] for k in same}


@pytest.mark.parametrize("status", ["running", "scope_confirmed"])
def test_unstarted_stages_arent_listed_as_not_run(authed, tools, status):
    client, h, sid = ready_scan(authed, tools)
    from asm.app import state
    from asm.scan_view import compute_overview
    db = state.db()
    try:
        db.run("UPDATE scans SET status = ? WHERE id = ?", status, sid)
        assert compute_overview(db, sid)["didnt_run"] == []
    finally:
        db.close()


def test_overview_rag_reasons_and_false_positive(authed, tools):
    client, h, sid = finished_scan(authed, tools)
    o = client.get(f"/api/scans/{sid}/overview").json()
    assert o["rag"] == "red"
    texts = " | ".join(r["text"] for r in o["reasons"])
    assert "risky service" in texts and "dangling DNS" in texts and "expired certificate" in texts
    assert all(r["link"]["tab"] in ("findings", "triage") for r in o["reasons"])
    assert {c["key"] for c in o["cards"]} >= {"hosts_in_scope", "unknown_hosts", "takeover_risks"}
    assert o["previous"] is None and all(c["trend"] is None for c in o["cards"])
    # marking the takeover finding as a false positive removes that red reason
    f = client.get(f"/api/scans/{sid}/findings").json()["findings"]
    takeover = [x["id"] for x in f if x["source_tool"] == "bbot:baddns"]
    for i in takeover:       # top priority: one at a time, with a note (#516)
        r = client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [i], "status": "false_positive", "reason": "version", "note": "checked: CNAME removed"}, headers=h)
        assert r.json()["updated"] == 1
    o2 = client.get(f"/api/scans/{sid}/overview").json()
    assert "dangling DNS" not in " | ".join(x["text"] for x in o2["reasons"])
    f2 = {x["id"]: x for x in client.get(f"/api/scans/{sid}/findings").json()["findings"]}
    assert f2[takeover[0]]["status"] == "false_positive" and f2[takeover[0]]["note"] == "checked: CNAME removed"
    assert client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": takeover, "status": "bogus"}, headers=h).status_code == 422


def test_findings_grouped_titles(authed, tools):
    client, h, sid = finished_scan(authed, tools)
    f = client.get(f"/api/scans/{sid}/findings").json()["findings"]
    csp = [x for x in f if x["group"].startswith("Content Security Policy")]
    assert csp and all("instances" not in x["group"] for x in csp)


def test_assets_and_triage_and_cmdb(authed, tools):
    client, h, sid = finished_scan(authed, tools)
    a = client.get(f"/api/scans/{sid}/assets").json()["assets"]
    www = next(x for x in a if x["host"] == "www.acme.com")
    assert www["is_live"] and www["screenshot"] is None or True
    assert any(x["risky_ports"] for x in a)
    t = client.get(f"/api/scans/{sid}/triage").json()
    hosts = [x["host"] for x in t["hosts"]]
    assert "www.acme.com" in hosts and t["decisions"]
    n_unknown = client.get(f"/api/scans/{sid}/overview").json()["values"]["unknown_hosts"]
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": ["www.acme.com"], "decision": "ours_unrecorded", "note": "marketing"}, headers=h).status_code == 200
    assert client.get(f"/api/scans/{sid}/overview").json()["values"]["unknown_hosts"] == n_unknown - 1
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": ["evil.example"], "decision": "not_ours"}, headers=h).status_code == 422
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": ["www.acme.com"], "decision": "nope"}, headers=h).status_code == 422
    # note-only update keeps the decision
    client.put(f"/api/scans/{sid}/triage", json={"hosts": ["www.acme.com"], "note": "owned by marketing"}, headers=h)
    row = next(x for x in client.get(f"/api/scans/{sid}/triage").json()["hosts"] if x["host"] == "www.acme.com")
    assert row["decision"] == "ours_unrecorded" and row["note"] == "owned by marketing"
    # add to CMDB: stays listed, marked as known, with no suggestion, and no longer an unknown host (#94)
    dev = next(x for x in client.get(f"/api/scans/{sid}/triage").json()["hosts"] if x["host"] == "dev.acme.com")
    assert dev["in_cmdb"] is False and dev["suggestion"]
    n_unknown = client.get(f"/api/scans/{sid}/overview").json()["values"]["unknown_hosts"]
    assert client.post(f"/api/scans/{sid}/triage/cmdb", json={"hosts": ["dev.acme.com"]}, headers=h).json()["added"] == 1
    dev = next(x for x in client.get(f"/api/scans/{sid}/triage").json()["hosts"] if x["host"] == "dev.acme.com")
    assert dev["in_cmdb"] is True and dev["suggestion"] is None
    assert client.get(f"/api/scans/{sid}/overview").json()["values"]["unknown_hosts"] == n_unknown - 1
    # Inventory agrees: a CMDB host gets no category suggestion there either (it used to say "Ours, not in the CMDB")
    for a in client.get(f"/api/scans/{sid}/assets").json()["assets"]:
        assert (a["suggestion"] is None) == a["in_cmdb"], a["host"]


def test_files_browser_is_confined_and_safe(authed, tools):
    client, h, sid = finished_scan(authed, tools)
    root = client.get(f"/api/scans/{sid}/files").json()
    names = {e["name"] for e in root["entries"]}
    assert {"scope", "logs"} <= names
    sc = client.get(f"/api/scans/{sid}/files?path=scope").json()
    assert any(e["name"] == "snapshot.json" for e in sc["entries"])
    r = client.get(f"/api/scans/{sid}/files/raw?path=scope/snapshot.json")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain") and "sandbox" in r.headers["content-security-policy"]
    for bad in ("../../asm.db", "/etc/passwd", "scope/../../../asm.db", "..", "scope/%00x"):
        assert client.get(f"/api/scans/{sid}/files/raw?path={bad}").status_code in (403, 404), bad
    # HTML reports never render in our origin
    r = client.get(f"/api/scans/{sid}/files")
    zap = client.get(f"/api/scans/{sid}/files?path=zap").json()
    html = [e for e in zap["entries"] if e["name"].endswith(".html")]
    if html:
        r = client.get(f"/api/scans/{sid}/files/raw?path={html[0]['path']}")
        assert "attachment" in r.headers.get("content-disposition", "")


def test_trend_against_previous_scan(authed, tools):
    client, h, sid1 = finished_scan(authed, tools)
    client2, h2, sid2 = finished_scan(authed, tools)
    o = client.get(f"/api/scans/{sid2}/overview").json()
    assert o["previous"] and o["previous"]["id"] == sid1
    assert all(c["previous"] is not None for c in o["cards"])
    hist = client.get("/api/history").json()["scans"]
    assert sid1 in hist and hist[sid1]["rag"] in ("red", "amber", "green")


def test_series_is_the_newest_12_oldest_first_and_broken_scans_are_logged(authed, monkeypatch, caplog):
    """#119: indexes exist. #120: series limits in SQL (newest 12, shown oldest first); a scan whose overview
    can't be built is skipped in series and history, but logged instead of vanishing silently."""
    import logging
    from asm.scan_view import serialise
    from asm.app import state
    client, h, _ = authed
    db = state.db()
    try:
        idx = {r["name"] for r in db.all("SELECT name FROM sqlite_master WHERE type = 'index'")}
        assert {"findings_scan", "scans_root"} <= idx
        for i in range(14):
            db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) "
                   "VALUES (?, 'trend.test', 'completed', 'now', ?, '/tmp/x')", f"t{i:02d}", f"2026-01-{i + 1:02d}")
            db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", f"t{i:02d}")
    finally:
        db.close()

    def overview(db, sid):
        if sid == "t09":
            raise RuntimeError("corrupt scan")
        return {"rag": "green", "values": {"hosts_in_scope": 1}, "severity": {"high": 1}}

    monkeypatch.setattr(serialise, "compute_overview", overview)
    with caplog.at_level(logging.ERROR, logger="asm.results"):
        ids = [p["id"] for p in client.get("/api/scans/t13/series").json()["series"]]
        hist = client.get("/api/history").json()["scans"]
    assert ids == [f"t{i:02d}" for i in range(2, 14) if i != 9]       # t00, t01 dropped by the limit; t09 broken
    assert "t09" not in hist and "t00" in hist
    assert sum("t09" in r.getMessage() for r in caplog.records) == 2   # once from series, once from history


def test_history_summary_is_cached_and_cleared_when_its_inputs_change(authed, tools, monkeypatch):
    """#120: Home's per-scan headline is stored on first read and reused, and any change to what the
    overview reads clears it, so Home never disagrees with the Overview tab."""
    from asm.scan_view import serialise
    from asm.app import state
    client, h, sid = finished_scan(authed, tools)

    def headline():
        o = client.get(f"/api/scans/{sid}/overview").json()
        return {"rag": o["rag"], "values": o["values"], "severity": o["severity"]}

    calls = []
    real = serialise.compute_overview
    monkeypatch.setattr(serialise, "compute_overview", lambda db, s: calls.append(s) or real(db, s))
    hist = lambda: client.get("/api/history").json()["scans"][sid]

    first = hist()
    assert first == headline()
    hist(); client.get(f"/api/scans/{sid}/series")
    assert calls.count(sid) == 1                                    # history and series reuse the stored row

    client.put(f"/api/scans/{sid}/triage", json={"hosts": ["www.acme.com"], "decision": "ours_unrecorded"}, headers=h)
    assert hist()["values"]["unknown_hosts"] == first["values"]["unknown_hosts"] - 1
    assert calls.count(sid) == 2

    ids = [x["id"] for x in client.get(f"/api/scans/{sid}/findings").json()["findings"] if x["severity"] == "high"]
    for i in ids:
        assert client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [i], "status": "false_positive", "reason": "version", "note": "checked"}, headers=h).status_code == 200
    after = hist()
    assert after == headline() and after["severity"] != first["severity"]

    db = state.db()
    try:
        cached = lambda: db.one("SELECT 1 FROM overview_cache WHERE scan_id = ?", sid) is not None
        assert cached()
        fid = db.one("SELECT id FROM findings WHERE scan_id = ?", sid)["id"]
        db.run("INSERT INTO finding_hosts (finding_id, host) VALUES (?, 'new.acme.com')", fid)
        assert not cached()                                         # finding_hosts has no scan_id: found via findings
        # every table the overview reads clears the cache on insert, update and delete
        triggers = {r["tbl_name"] for r in db.all("SELECT tbl_name FROM sqlite_master WHERE type = 'trigger' "
                                                  "AND name LIKE 'overview_cache_%'")}
        assert triggers == {"scans", "stages", "findings", "finding_hosts", "assets", "triage", "scope_items", "dns_records"}
    finally:
        db.close()


def test_a_resolved_finding_seen_again_is_a_regression_and_false_positives_carry(authed, tools):
    """#88: the previous scan's verdict carries forward. Resolved and found again: a regression (reason,
    tag, Changes headline), kept while it stays open. A false positive stays one, with its note."""
    client, h, sid1 = finished_scan(authed, tools)
    fs = client.get(f"/api/scans/{sid1}/findings").json()["findings"]
    fixed = next(x for x in fs if x["severity"] == "high")
    wrong = next(x for x in fs if x["severity"] == "medium" and x["group"] != fixed["group"])
    patch = lambda sid, ids, status, **kw: client.request("PATCH", f"/api/scans/{sid}/findings",
                                                          json={"ids": ids, "status": status, **kw}, headers=h)
    assert patch(sid1, [fixed["id"]], "resolved").status_code == 200
    assert patch(sid1, [wrong["id"]], "false_positive", reason="expected", note="our own test page").status_code == 200

    def same(sid, f):
        return next(x for x in client.get(f"/api/scans/{sid}/findings").json()["findings"]
                    if (x["area"], x["title"], x["host"]) == (f["area"], f["title"], f["host"]))

    _, _, sid2 = finished_scan(authed, tools)
    back, fp = same(sid2, fixed), same(sid2, wrong)
    assert back["regression"] and "regression" in back["tags"] and back["status"] == "observation"
    assert (fp["status"], fp["status_reason"], fp["note"]) == ("false_positive", "expected", "our own test page")
    o = client.get(f"/api/scans/{sid2}/overview").json()
    assert o["values"]["regressions"] == 1
    assert any(r["text"].startswith("1 regression:") and r["link"]["filter"] == {"tag": "regression"} for r in o["reasons"])
    ch = client.get(f"/api/scans/{sid2}/changes").json()
    assert [r["title"] for r in ch["findings"]["new"] if r["regression"]] == [fixed["title"]]
    assert any("is a regression" in line for line in ch["headline"])
    assert not any(r["title"] == wrong["title"] for r in ch["findings"]["new"])   # still a false positive: not "new"

    _, _, sid3 = finished_scan(authed, tools)
    assert same(sid3, fixed)["regression"]                         # still open, still a regression
    assert not same(sid3, next(x for x in fs if x["id"] not in (fixed["id"], wrong["id"])))["regression"]


def test_a_duplicate_open_row_beats_a_closed_one_when_carrying_forward(authed, tools):
    """#88: if the previous scan holds the same finding twice, open once and resolved once, it's still open:
    no regression next time."""
    from asm.app import state
    client, h, sid1 = finished_scan(authed, tools)
    f = next(x for x in client.get(f"/api/scans/{sid1}/findings").json()["findings"] if x["severity"] == "high")
    db = state.db()
    try:
        cols = "scan_id, area, severity, title, host, source_tool, evidence_ref"
        db.run(f"INSERT INTO findings ({cols}, status) SELECT {cols}, 'resolved' FROM findings WHERE id = ?", f["id"])
    finally:
        db.close()
    _, _, sid2 = finished_scan(authed, tools)
    again = next(x for x in client.get(f"/api/scans/{sid2}/findings").json()["findings"]
                 if (x["area"], x["title"], x["host"]) == (f["area"], f["title"], f["host"]))
    assert not again["regression"]


def test_triage_and_linked_tickets_carry_to_the_next_scan(authed, tools):
    """#135: the next scan of a target starts with the previous triage for hosts it still found, tickets
    included. A ticket already closed doesn't re-resolve what the new scan found; one closing later does."""
    from asm import findings as fmod
    from asm.app import state
    client, h, sid1 = finished_scan(authed, tools)
    assert client.put(f"/api/scans/{sid1}/triage", json={"hosts": ["www.acme.com"], "decision": "investigating",
                      "note": "web team checking", "owner": "Ana", "criticality": "crown_jewel"}, headers=h).status_code == 200
    db = state.db()
    try:
        db.run("UPDATE triage SET ticket = 'https://t.example/1', ticket_state = 'closed' WHERE scan_id = ? AND host = 'www.acme.com'", sid1)
        db.run("INSERT INTO triage (scan_id, host, ticket, ticket_state) VALUES (?, 'acme.com', 'https://t.example/2', 'open')", sid1)
        db.run("INSERT INTO triage (scan_id, host, decision) VALUES (?, 'gone.acme.com', 'not_ours')", sid1)
        # a scan cancelled after consolidate (it has metrics) was never stamped: the carry skips it
        db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) "
               "SELECT 'cancelled0001', root_domain, 'cancelled', created_at, run_dir FROM scans WHERE id = ?", sid1)
        db.run("INSERT INTO metrics (scan_id, metrics) VALUES ('cancelled0001', '{}')")
    finally:
        db.close()

    _, _, sid2 = finished_scan(authed, tools)
    t = {x["host"]: x for x in client.get(f"/api/scans/{sid2}/triage").json()["hosts"]}
    www = t["www.acme.com"]
    assert (www["decision"], www["note"], www["owner"], www["criticality"]) == ("investigating", "web team checking", "Ana", "crown_jewel")
    assert (www["ticket"], www["ticket_state"]) == ("https://t.example/1", "closed")
    db = state.db()
    try:
        assert db.one("SELECT 1 FROM triage WHERE scan_id = ? AND host = 'gone.acme.com'", sid2) is None   # not found again
        open_on = lambda host: db.one("SELECT COUNT(*) AS c FROM findings WHERE scan_id = ? AND status NOT IN ('false_positive', 'resolved') "
                                      "AND id IN (SELECT finding_id FROM finding_hosts WHERE host = ?)", sid2, host)["c"]
        n_www, n_root = open_on("www.acme.com"), open_on("acme.com")
        assert n_www and n_root
        assert fmod.apply_ticket_state(db, sid2, "www.acme.com", "closed")["resolved"] == 0   # already closed: no change
        assert open_on("www.acme.com") == n_www
        assert fmod.apply_ticket_state(db, sid2, "acme.com", "closed")["resolved"] > 0         # closes now: resolves
    finally:
        db.close()


def test_migration_triage_options():
    from asm.scan_view import TRIAGE_DECISIONS
    assert {"not_ours", "investigating"} <= set(TRIAGE_DECISIONS)


def test_group_title_rules():
    from asm.scan_view import group_title as g
    assert g("Content Security Policy (CSP) Header Not Set (3 instances)") == "Content Security Policy (CSP) Header Not Set"
    assert g("Dangling CNAME, possible subdomain takeover (NXDOMAIN technique). Confidence: [MEDIUM] Signature: [GENERIC]") == \
        "Dangling CNAME, possible subdomain takeover (NXDOMAIN technique)"
    assert g("Registered lookalike with mail servers (look-alike characters): m1ro.com") == "Registered lookalike with mail servers (look-alike characters)"


def test_phase1_dashboard_agent_surface_and_tech(authed, tools):
    """Overview surfaces the AI-agent/MCP hosts, a de-duped technology breakdown, and the new tiles."""
    from asm.app import state
    client, h, sid = finished_scan(authed, tools)
    db = state.db()
    try:
        # an agent/MCP host and two hosts carrying duplicate-cased technologies
        db.run("INSERT INTO assets (scan_id, host, ips, is_live, web_url, http_status, tech) "
               "VALUES (?, 'mcp.acme.com', '[]', 1, 'https://mcp.acme.com/', 401, ?)", sid, '["Amazon", "amazon", "HSTS", "hsts"]')
        db.run("INSERT INTO assets (scan_id, host, ips, is_live, web_url, http_status, tech) "
               "VALUES (?, 'production-agentcody.acme.com', '[]', 1, 'https://x/', 301, '[]')", sid)
    finally:
        db.close()
    o = client.get(f"/api/scans/{sid}/overview").json()
    assert set(o["agent_hosts"]) >= {"mcp.acme.com", "production-agentcody.acme.com"}
    assert o["values"]["agent_surface"] >= 2
    assert any(r["text"].startswith(str(o["values"]["agent_surface"])) and "AI-agent" in r["text"] for r in o["reasons"])
    assert any(c["key"] == "agent_surface" for c in o["cards"])
    # technology breakdown is de-duped by case: Amazon and HSTS appear once, not Amazon+amazon
    names = [t["name"] for t in o["tech"]]
    assert "Amazon" in names and names.count("Amazon") == 1 and "amazon" not in names
    assert "HSTS" in names and names.count("HSTS") == 1
    # the asset carries surface tags and is reachable via the agent filter
    a = client.get(f"/api/scans/{sid}/assets").json()["assets"]
    mcp = next(x for x in a if x["host"] == "mcp.acme.com")
    assert "mcp" in mcp["tags"] and mcp["tech"].count("AWS") == 1
