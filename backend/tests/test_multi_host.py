"""#101: a finding that names several hosts counts on each of them (evidence, auto-resolve).
#114: the Findings list and the finding drawer give a finding the same risk."""
from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from test_tickets import GH, _set, http  # noqa: F401  (fixture)
from asm import findings

A, B = "acme.com", "www.acme.com"
URL_A, URL_B = "https://github.com/acme/infra/issues/7", "https://github.com/acme/infra/issues/8"


def _seed(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    db = state.db()
    try:
        both = findings.record(db, sid, "web", "medium", "CSP header not set", [A, B], "zap")
        only_b = findings.record(db, sid, "web", "high", "Open admin panel", B, "zap")
    finally:
        db.close()
    return client, h, sid, both, only_b


def _poll(client, h, sid, http, host, state):  # noqa: F811
    http[1].append({"state": state})
    return client.get(f"/api/scans/{sid}/triage/ticket-status?host={host}", headers=h).json()


def _status(client, h, sid, fid):
    return next(f["status"] for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"] if f["id"] == fid)


def test_a_multi_host_finding_is_in_every_named_hosts_evidence(authed, tools):  # noqa: F811
    from asm.scan_view import serialise
    from asm.app import state
    client, h, sid, both, only_b = _seed(authed, tools)
    db = state.db()
    try:
        found = serialise._evidence_inputs(db, sid)[3]
    finally:
        db.close()
    assert [f["id"] for f in found[A]] == [both]                  # not only on its primary host
    assert sorted(f["id"] for f in found[B]) == sorted([both, only_b])


def test_a_multi_host_finding_resolves_only_when_every_hosts_ticket_is_closed(authed, tools, http):  # noqa: F811
    client, h, sid, both, only_b = _seed(authed, tools)
    _set(client, h, GH)
    for host, url in ((A, URL_A), (B, URL_B)):
        assert client.put(f"/api/scans/{sid}/triage", json={"hosts": [host], "ticket": url}, headers=h).status_code == 200

    assert _poll(client, h, sid, http, A, "closed")["resolved"] == 0   # B's ticket is still open
    assert _status(client, h, sid, both) == "observation"
    r = _poll(client, h, sid, http, B, "closed")
    assert r["resolved"] == 2                                          # now both: the shared one and B's own
    assert _status(client, h, sid, both) == "resolved" and _status(client, h, sid, only_b) == "resolved"

    assert _poll(client, h, sid, http, A, "open")["reopened"] == 1     # A reopens: the shared finding comes back
    assert _status(client, h, sid, both) == "observation" and _status(client, h, sid, only_b) == "resolved"


def test_a_named_host_without_a_ticket_keeps_the_shared_finding_open(authed, tools, http):  # noqa: F811
    client, h, sid, both, only_b = _seed(authed, tools)
    _set(client, h, GH)
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": [A], "ticket": URL_A}, headers=h).status_code == 200
    assert _poll(client, h, sid, http, A, "closed")["resolved"] == 0   # B has no ticket at all
    assert _status(client, h, sid, both) == "observation"


def _row(client, h, sid, fid):
    return next(f for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"] if f["id"] == fid)


def test_hosts_resolve_one_at_a_time_by_ticket_or_by_hand(authed, tools, http):  # noqa: F811
    """#139: each host of a shared finding resolves on its own, by its ticket or by hand; the finding resolves
    with its last host and reopens with any of them. The list and the drawer show which hosts are done."""
    client, h, sid, both, only_b = _seed(authed, tools)
    _set(client, h, GH)
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": [A], "ticket": URL_A}, headers=h).status_code == 200
    _poll(client, h, sid, http, A, "closed")
    row = _row(client, h, sid, both)
    assert (row["status"], row["hosts_resolved"]) == ("observation", [A])           # 1 of 2
    d = client.get(f"/api/scans/{sid}/findings/{both}", headers=h).json()
    assert d["hosts_resolved"] == [A] and d["host_findings"][B] == [both]
    from asm import reports
    from asm.app import state
    db = state.db()
    try:
        src = reports.master_typ(reports.collect(db, sid), reports.Redactor(False))
        from asm.scan_view import serialise
        found = serialise._evidence_inputs(db, sid)[3]
        assert both not in [f["id"] for f in found.get(A, [])] and both in [f["id"] for f in found[B]]   # per-host views
    finally:
        db.close()
    assert "Already resolved on* 1 of 2 host(s)" in src                               # the report names what's left

    put = lambda host, resolved: client.request("PATCH", f"/api/scans/{sid}/findings/{both}/hosts",  # noqa: E731
                                              json={"host": host, "resolved": resolved}, headers=h)
    r = put(B, True).json()                                                           # the last host, by hand
    assert r == {"status": "resolved", "hosts_resolved": [A, B]}
    assert _row(client, h, sid, both)["resolved_by"] == "manual"
    assert put(B, False).json() == {"status": "observation", "hosts_resolved": [A]}   # reopening a host reopens it
    assert _row(client, h, sid, only_b)["status"] == "observation"                    # B's own finding untouched

    assert put("elsewhere.example", True).status_code == 404
    assert client.request("PATCH", f"/api/scans/{sid}/findings/{both}/hosts", json={"host": B, "resolved": "yes"}, headers=h).status_code == 422


def test_the_whole_finding_status_keeps_the_hosts_in_step(authed, tools):  # noqa: F811
    client, h, sid, both, _ = _seed(authed, tools)
    patch = lambda status: client.request("PATCH", f"/api/scans/{sid}/findings",  # noqa: E731
                                          json={"ids": [both], "status": status}, headers=h)
    patch("resolved")
    assert _row(client, h, sid, both)["hosts_resolved"] == [A, B]
    patch("observation")
    assert _row(client, h, sid, both)["hosts_resolved"] == []                         # no "2 of 2" on an open finding

    client.request("PATCH", f"/api/scans/{sid}/findings/{both}/hosts", json={"host": A, "resolved": True}, headers=h)
    patch("verified")                                                                 # not a resolve or reopen:
    assert _row(client, h, sid, both)["hosts_resolved"] == [A]                        # the progress stays


def test_a_ticket_reopening_doesnt_unmark_a_host_under_a_persons_resolve(authed, tools, http):  # noqa: F811
    client, h, sid, both, _ = _seed(authed, tools)
    _set(client, h, GH)
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": [A], "ticket": URL_A}, headers=h).status_code == 200
    _poll(client, h, sid, http, A, "closed")                                           # A resolved by its ticket
    client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [both], "status": "resolved"}, headers=h)
    _poll(client, h, sid, http, A, "open")                                             # the ticket reopens
    row = _row(client, h, sid, both)
    assert (row["status"], row["hosts_resolved"]) == ("resolved", [A, B])             # the person's resolve holds


def test_migration_024_backfills_without_resolving_a_reopened_finding(tmp_path, monkeypatch):
    """A finding a person reopened while every host's ticket stayed closed must stay fully open; a shared finding
    with one closed ticket gets that one host marked."""
    import shutil
    from asm import db as dbmod
    old = tmp_path / "m"
    old.mkdir()
    for p in dbmod.MIGRATIONS_DIR.iterdir():
        if p.name[:3].isdigit() and int(p.name[:3]) <= 23:
            shutil.copy(p, old / p.name)
    path = tmp_path / "asm.db"
    monkeypatch.setattr(dbmod, "MIGRATIONS_DIR", old)
    assert dbmod.migrate(path) == 23
    d = dbmod.DB(path)
    try:
        d.run("INSERT INTO scans (id, root_domain, created_at, run_dir) VALUES ('s1', 'acme.com', 'now', '/tmp/x')")
        def old_record(title, hosts):   # raw SQL: today's findings.record writes columns this schema lacks
            fid = d.run("INSERT INTO findings (scan_id, area, severity, title, host, source_tool) "
                        "VALUES ('s1', 'web', 'medium', ?, ?, 'zap')", title, hosts[0]).lastrowid
            for h in hosts:
                d.run("INSERT INTO finding_hosts (finding_id, host) VALUES (?, ?)", fid, h)
            return fid
        reopened = old_record("Reopened by a person", [A, B])
        partial = old_record("Shared, one ticket closed", [A, "c.acme.com"])
        for host in (A, B):
            d.run("INSERT INTO triage (scan_id, host, ticket, ticket_state) VALUES ('s1', ?, 'https://t/1', 'closed')", host)
    finally:
        d.close()
    monkeypatch.setattr(dbmod, "MIGRATIONS_DIR", dbmod.Path(dbmod.__file__).parent / "migrations")
    assert dbmod.migrate(path) >= 24
    d = dbmod.DB(path)
    try:
        done = findings.resolved_hosts(d, "s1")
    finally:
        d.close()
    assert reopened not in done and done[partial] == [A]


def test_every_list_row_has_the_risk_of_the_drawer_it_opens(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid, both, only_b = _seed(authed, tools)
    db = state.db()
    try:   # a second finding in the same issue, on a crown jewel: the issue's risk is higher than either row alone
        findings.record(db, sid, "web", "critical", "Open admin panel", A, "zap")
        db.run("INSERT INTO triage (scan_id, host, decision, criticality, decided_at) VALUES (?, ?, 'ours_unrecorded', "
               "'crown_jewel', 'now')", sid, A)
    finally:
        db.close()
    rows = client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]
    assert len(rows) >= 3
    for f in rows:
        d = client.get(f"/api/scans/{sid}/findings/{f['id']}", headers=h).json()
        assert (f["risk"], f["risk_band"], f["risk_reasons"]) == (d["risk"], d["risk_band"], d["risk_reasons"]), f["title"]
