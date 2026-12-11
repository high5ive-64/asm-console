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
    from asm import api_results
    from asm.app import state
    client, h, sid, both, only_b = _seed(authed, tools)
    db = state.db()
    try:
        found = api_results._evidence_inputs(db, sid)[3]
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
