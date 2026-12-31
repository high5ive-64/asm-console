"""Issue #31: a 'resolved' finding status, and auto-resolve from the host's linked ticket (both directions)."""
import pytest

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from test_tickets import GH, _set, http  # noqa: F401  (fixture)
from asm import findings

URL = "https://github.com/acme/infra/issues/7"


def _seed(authed, tools, http):  # noqa: F811
    """A scan with a GitHub ticket linked on acme.com and four findings there, plus one on another host."""
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    _set(client, h, GH)
    db = state.db()
    try:
        ids = {
            "obs": findings.record(db, sid, "vulns", "critical", "Open admin panel", "acme.com", "test-tool"),
            "ver": findings.record(db, sid, "vulns", "high", "Old TLS", "acme.com", "test-tool"),
            "fp": findings.record(db, sid, "vulns", "medium", "Swagger is public", "acme.com", "test-tool"),
            "man": findings.record(db, sid, "vulns", "low", "Server banner", "acme.com", "test-tool"),
            "other": findings.record(db, sid, "vulns", "critical", "Elsewhere", "www.acme.com", "test-tool"),
        }
    finally:
        db.close()
    patch = lambda key, st, **kw: client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [ids[key]], "status": st, **kw}, headers=h)  # noqa: E731
    assert patch("ver", "verified").status_code == 200
    assert patch("fp", "false_positive", reason="expected").status_code == 200
    assert patch("man", "resolved").status_code == 200
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": ["acme.com"], "ticket": URL}, headers=h).status_code == 200
    return client, h, sid, ids


def _status(client, h, sid):
    return {f["id"]: (f["status"], f["resolved_by"]) for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]}


def _poll(client, h, sid, http, state):  # noqa: F811
    http[1].append({"state": state})
    return client.get(f"/api/scans/{sid}/triage/ticket-status?host=acme.com", headers=h).json()


def test_resolved_is_a_status(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    assert "resolved" in client.get(f"/api/scans/{sid}/findings", headers=h).json()["statuses"]
    assert _status(client, h, sid)[ids["man"]] == ("resolved", "manual")


def test_closing_the_ticket_resolves_the_hosts_open_findings(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    r = _poll(client, h, sid, http, "closed")
    assert r["state"] == "closed" and r["resolved"] == 2 and r["reopened"] == 0
    st = _status(client, h, sid)
    assert st[ids["obs"]] == ("resolved", "ticket") and st[ids["ver"]] == ("resolved", "ticket")
    assert st[ids["fp"]] == ("false_positive", None)      # already closed: untouched
    assert st[ids["man"]] == ("resolved", "manual")
    assert st[ids["other"]] == ("observation", None)      # another host's finding
    assert _poll(client, h, sid, http, "closed")["resolved"] == 0   # no change, no work


def test_reopening_puts_back_only_what_the_ticket_resolved(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    _poll(client, h, sid, http, "closed")
    r = _poll(client, h, sid, http, "open")
    assert r["reopened"] == 2
    st = _status(client, h, sid)
    assert st[ids["obs"]] == ("observation", None) and st[ids["ver"]] == ("verified", None)   # earlier status restored
    assert st[ids["man"]] == ("resolved", "manual")       # a person's resolve stays
    assert st[ids["fp"]] == ("false_positive", None)


def test_a_manual_change_after_auto_resolve_survives_a_reopen(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    _poll(client, h, sid, http, "closed")
    client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [ids["obs"]], "status": "verified"}, headers=h)
    client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [ids["ver"]], "status": "resolved"}, headers=h)
    _poll(client, h, sid, http, "open")
    st = _status(client, h, sid)
    assert st[ids["obs"]] == ("verified", None) and st[ids["ver"]] == ("resolved", "manual")


def test_unknown_state_changes_nothing(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    before = _status(client, h, sid)
    http[1].append(__import__("asm.tickets", fromlist=["x"]).ConnectorError(502, "down"))
    r = client.get(f"/api/scans/{sid}/triage/ticket-status?host=acme.com", headers=h).json()
    assert r["state"] == "unknown" and r["resolved"] == 0 and _status(client, h, sid) == before


def test_a_ticket_closed_before_the_first_poll_still_resolves(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    assert _poll(client, h, sid, http, "closed")["resolved"] == 2   # no 'open' seen first


def test_relinking_a_ticket_forgets_the_old_state(authed, tools, http):  # noqa: F811
    from asm.app import state
    client, h, sid, ids = _seed(authed, tools, http)
    _poll(client, h, sid, http, "closed")
    client.put(f"/api/scans/{sid}/triage", json={"hosts": ["acme.com"], "note": "x"}, headers=h)   # same ticket: kept
    db = state.db()
    try:
        assert db.one("SELECT ticket_state FROM triage WHERE scan_id = ? AND host = 'acme.com'", sid)["ticket_state"] == "closed"
    finally:
        db.close()
    client.put(f"/api/scans/{sid}/triage", json={"hosts": ["acme.com"], "ticket": URL.replace("/7", "/8")}, headers=h)
    triage = {t["host"]: t for t in client.get(f"/api/scans/{sid}/triage", headers=h).json()["hosts"]}
    assert triage["acme.com"]["ticket_state"] is None


def test_resolved_findings_leave_counts_like_false_positives(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    issues = lambda: {i["title"] for i in client.get(f"/api/scans/{sid}/findings", headers=h).json()["issues"]}  # noqa: E731
    assert "Open admin panel" in issues() and "Server banner" not in issues() and "Swagger is public" not in issues()
    _poll(client, h, sid, http, "closed")
    assert "Open admin panel" not in issues() and "Old TLS" not in issues() and "Elsewhere" in issues()


def test_no_open_filter_forgets_resolved():
    """Every 'open findings' filter must exclude both closed statuses; a bare false_positive check misses resolved."""
    import pathlib
    import re
    root = pathlib.Path(findings.__file__).parent
    bad = [f"{p.name}:{i}" for p in root.rglob("*.py") for i, line in enumerate(p.read_text().splitlines(), 1)
           if re.search(r"""status["']?\]?\s*(!=|==)\s*["']false_positive""", line)]
    assert not bad, bad


def test_closed_findings_no_longer_raise_the_hosts_risk(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    risk = lambda: {a["host"]: a["risk"] for a in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"]}  # noqa: E731
    from asm.app import state
    db = state.db()
    try:
        db.run("INSERT INTO assets (scan_id, host, ips, is_live, tech, tls, ports) VALUES (?, 'acme.com', '[]', 0, '[]', '{}', '[]')", sid)
    finally:
        db.close()
    before = risk()
    _poll(client, h, sid, http, "closed")
    after = risk()
    assert after["acme.com"] < before["acme.com"]


NEW = "https://github.com/acme/infra/issues/8"


def _link(client, h, sid, ticket):
    r = client.put(f"/api/scans/{sid}/triage", json={"hosts": ["acme.com"], "ticket": ticket}, headers=h)
    assert r.status_code == 200
    return r.json()


@pytest.mark.parametrize("link", [NEW, ""])      # another ticket, or none
def test_changing_the_link_reopens_what_the_old_ticket_resolved(authed, tools, http, link):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    _poll(client, h, sid, http, "closed")
    assert _link(client, h, sid, link)["reopened"] == 2
    st = _status(client, h, sid)
    assert st[ids["obs"]] == ("observation", None) and st[ids["ver"]] == ("verified", None)
    assert st[ids["man"]] == ("resolved", "manual") and st[ids["fp"]] == ("false_positive", None)
    if link:                                                        # a new ticket that is closed too resolves them again
        assert _poll(client, h, sid, http, "closed")["resolved"] == 2
        assert _status(client, h, sid)[ids["obs"]] == ("resolved", "ticket")


def test_saving_the_same_link_or_another_field_changes_no_findings(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    _poll(client, h, sid, http, "closed")
    before = _status(client, h, sid)
    assert _link(client, h, sid, f"  {URL} ")["reopened"] == 0
    r = client.put(f"/api/scans/{sid}/triage", json={"hosts": ["acme.com"], "note": "n"}, headers=h)
    assert r.json()["reopened"] == 0 and _status(client, h, sid) == before


def test_a_person_resolving_after_the_ticket_keeps_it_resolved_when_the_ticket_reopens(authed, tools, http):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools, http)
    _poll(client, h, sid, http, "closed")
    r = client.request("PATCH", f"/api/scans/{sid}/findings/{ids['obs']}/hosts", json={"host": "acme.com", "resolved": True}, headers=h)
    assert r.status_code == 200, r.text
    assert _poll(client, h, sid, http, "open")["reopened"] == 1        # only the one no person touched
    st = _status(client, h, sid)
    assert st[ids["obs"]][0] == "resolved" and st[ids["ver"]] == ("verified", None)


def test_a_ticket_created_while_another_was_linked_and_closed_reopens_what_that_one_resolved(authed, tools, http, monkeypatch):  # noqa: F811
    """Create ticket waits on the provider: another link can be saved and seen closed before it returns."""
    from asm import tickets
    client, h, sid, ids = _seed(authed, tools, http)
    _link(client, h, sid, "")

    class Slow:
        def create_issue(self, creds, *, title, body):
            from asm.app import state
            db = state.db()          # what saving a link and seeing it closed does, while this request waits
            try:
                db.run("UPDATE triage SET ticket = ? WHERE scan_id = ? AND host = 'acme.com'", URL, sid)
                assert findings.apply_ticket_state(db, sid, "acme.com", "closed")["resolved"] == 2
            finally:
                db.close()
            return {"url": NEW, "ref": "#8", "provider": "github"}
    monkeypatch.setattr(tickets, "get_provider", lambda creds=None, url=None, real=tickets.get_provider: real(creds, url=url) if url else Slow())
    r = client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h)
    assert r.status_code == 201, r.text
    assert _status(client, h, sid)[ids["obs"]] == ("observation", None)


def test_hosts_sharing_a_finding_reopen_it_once_and_only_for_the_hosts_relinked(authed, tools, http):  # noqa: F811
    from asm.app import state
    client, h, sid, ids = _seed(authed, tools, http)
    db = state.db()
    try:
        fid = findings.record(db, sid, "vulns", "high", "Shared", ["acme.com", "www.acme.com"], "test-tool")
        for host in ("acme.com", "www.acme.com"):
            db.run("INSERT INTO triage (scan_id, host, ticket) VALUES (?, ?, ?) ON CONFLICT (scan_id, host) DO UPDATE SET ticket = excluded.ticket", sid, host, URL)
            findings.apply_ticket_state(db, sid, host, "closed")
        put = lambda hosts, t: client.put(f"/api/scans/{sid}/triage", json={"hosts": hosts, "ticket": t}, headers=h).json()  # noqa: E731
        assert _status(client, h, sid)[fid] == ("resolved", "ticket")
        put(["acme.com"], NEW)
        assert findings.resolved_hosts(db, sid)[fid] == ["www.acme.com"] and _status(client, h, sid)[fid][0] == "observation"
        assert put(["www.acme.com", "www.acme.com"], NEW)["reopened"] >= 0 and fid not in findings.resolved_hosts(db, sid)
    finally:
        db.close()
