"""#264 (replacing #28's per-severity table): one SLA clock per host, by its P1-P4 priority. A finding is overdue
when the clock of a host it is still open on is."""
from datetime import datetime, timedelta, UTC


from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from asm import findings
from asm.scan_view.work import clock_since

PSLA = {"P1": 7, "P2": 14, "P3": 30, "P4": 90}
NOW = datetime(2026, 12, 21, tzinfo=UTC)


def ago(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days, hours=1)).isoformat()


def day(n: int) -> str:
    return (NOW + timedelta(days=n)).isoformat()


# ---- the clock -------------------------------------------------------------------------------------------------------

def test_a_new_clock_starts_at_the_oldest_open_finding():
    assert clock_since(None, "P2", day(-5), PSLA, NOW) == day(-5)


def test_nothing_open_or_no_priority_means_no_clock():
    assert clock_since(("P2", day(-5)), "P4", None, PSLA, NOW) is None
    assert clock_since(("P2", day(-5)), None, day(-5), PSLA, NOW) is None


def test_the_clock_does_not_move_when_the_oldest_finding_goes():
    assert clock_since(("P2", day(-10)), "P2", day(-1), PSLA, NOW) == day(-10)


def test_a_raised_priority_only_brings_the_due_date_forward():
    # P3 on day 20 of 30 (due in 10) raised to P1: due in 7, not overdue at once
    since = clock_since(("P3", day(-20)), "P1", day(-20), PSLA, NOW)
    assert since == day(0)
    # P3 already 10 days overdue raised to P1: still 10 days overdue, not a fresh 7
    since = clock_since(("P3", day(-40)), "P1", day(-40), PSLA, NOW)
    assert datetime.fromisoformat(since) + timedelta(days=PSLA["P1"]) == NOW - timedelta(days=10)


def test_a_lowered_priority_keeps_the_start():
    assert clock_since(("P1", day(-5)), "P3", day(-5), PSLA, NOW) == day(-5)


def test_raising_and_lowering_a_priority_gains_no_time():      # #383: an owner can be set and cleared at will
    start, state = day(-28), ("P3", day(-28))
    for p in ("P2", "P3", "P1", "P2", "P3"):
        state = (p, clock_since(state, p, day(-1), PSLA, NOW, start))      # day(-1): the finding that started the clock is fixed
    assert state == ("P3", start)


def test_lowering_a_priority_never_brings_the_due_date_nearer():
    # a finding from day -200 was reopened after this clock started: fixing the newer one mustn't make the host 170 days overdue
    assert clock_since(("P1", day(-2)), "P3", day(-200), PSLA, NOW, day(-2)) == day(-2)
    # 40 days on a P4, then raised to P1 with 7 days left. As a P3 from the start it would be 10 days overdue; it keeps its 7 days
    since = clock_since(("P4", day(-40)), "P1", day(-40), PSLA, NOW, day(-40))
    assert since == day(0) and clock_since(("P1", since), "P3", day(-40), PSLA, NOW, day(-40)) == day(-23)


def test_changing_a_priority_never_gains_more_than_the_longest_target():      # #386: lowering first can gain some, but it doesn't add up
    start, state = day(-20), ("P2", day(-20))
    for p in ("P3", "P2") * 5:
        state = (p, clock_since(state, p, start, PSLA, NOW, start))
        assert datetime.fromisoformat(state[1]) + timedelta(days=PSLA[p]) <= datetime.fromisoformat(start) + timedelta(days=PSLA["P3"])


# ---- the endpoints ---------------------------------------------------------------------------------------------------

def _seed(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    db = state.db()
    try:
        old = findings.record(db, sid, "vulns", "critical", "Old critical", "www.acme.com", "test-tool")
        new = findings.record(db, sid, "vulns", "critical", "New critical", "api.acme.com", "test-tool")
        db.run("UPDATE findings SET first_seen = ? WHERE id = ?", ago(10), old)
        db.run("UPDATE findings SET first_seen = ? WHERE id = ?", ago(2), new)
    finally:
        db.close()
    return client, h, sid, old, new


def _by_id(client, h, sid):
    return {f["id"]: f for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]}


def _clock(client, h, sid, fid, host):
    rows = client.get(f"/api/scans/{sid}/findings/{fid}", headers=h).json()["work"]["rows"]
    return next(r["sla"] for r in rows if r["host"] == host)


def _psla(client, h, days):
    r = client.put("/api/settings", json={"priority_sla_days": {p: days for p in PSLA}}, headers=h)
    assert r.status_code == 200, r.text


def test_overdue_follows_the_host_priority_clock(authed, tools):  # noqa: F811
    client, h, sid, old, new = _seed(authed, tools)
    _psla(client, h, 5)
    rows = _by_id(client, h, sid)
    assert (rows[old]["overdue"], rows[old]["age_days"], rows[old]["sla_days"]) == (True, 10, 5)
    assert rows[new]["overdue"] is False and rows[new]["age_days"] == 2
    d = client.get(f"/api/scans/{sid}/findings/{old}", headers=h).json()
    assert d["overdue"] is True and d["sla_days"] == 5
    assert d["sla_days"] == _clock(client, h, sid, old, "www.acme.com")["target_days"]     # one clock, two views
    exp = {f["id"]: f for f in client.get(f"/api/scans/{sid}/export.json", headers=h).json()["findings"]}
    assert exp[old]["overdue"] is True and exp[new]["overdue"] is False
    _psla(client, h, 30)
    assert not any(f["overdue"] for f in _by_id(client, h, sid).values())


def test_severity_sla_setting_is_gone(authed):
    client, h, _ = authed
    assert "sla_days" not in client.get("/api/settings", headers=h).json()


def test_resolving_the_oldest_finding_does_not_restart_the_clock(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid, old, _ = _seed(authed, tools)
    db = state.db()
    try:
        newer = findings.record(db, sid, "web", "critical", "Second critical", "www.acme.com", "test-tool")
        db.run("UPDATE findings SET first_seen = ? WHERE id = ?", ago(2), newer)
        db.run("UPDATE finding_hosts SET first_seen = ? WHERE finding_id = ?", ago(2), newer)
        db.run("UPDATE finding_hosts SET first_seen = ? WHERE finding_id = ?", ago(10), old)
        assert _clock(client, h, sid, newer, "www.acme.com")["age_days"] == 10
        db.run("UPDATE findings SET status = 'resolved' WHERE id = ?", old)
    finally:
        db.close()
    assert _clock(client, h, sid, newer, "www.acme.com")["age_days"] == 10


def test_setting_and_clearing_an_owner_gains_no_time(authed, tools):  # noqa: F811      # #383, through the stored clock
    from asm.app import state
    client, h, sid, _old, _ = _seed(authed, tools)
    db = state.db()
    try:
        db.run("DELETE FROM findings WHERE scan_id = ?", sid)
        db.run("INSERT INTO assets (scan_id, host, is_live) VALUES (?, 'partners.acme.com', 1)", sid)
        db.run("INSERT INTO scope_items (scan_id, kind, value) VALUES (?, 'subdomain', 'partners.acme.com')", sid)
        fid = findings.record(db, sid, "web", "high", "Partner finding", "partners.acme.com", "test-tool")
        db.run("UPDATE findings SET first_seen = ? WHERE id = ?", ago(10), fid)
        db.run("UPDATE finding_hosts SET first_seen = ? WHERE finding_id = ?", ago(10), fid)
    finally:
        db.close()
    seen = []
    for owner in ("Sam", None, "Sam", None, "Sam"):
        assert client.put(f"/api/scans/{sid}/triage", json={"hosts": ["partners.acme.com"], "owner": owner}, headers=h).status_code == 200
        clock = _clock(client, h, sid, fid, "partners.acme.com")
        seen.append((clock["target_days"], clock["left_days"]))
    assert seen == [(30, 20), (14, 14), (30, 20), (14, 14), (30, 20)]


def test_a_host_joining_an_old_finding_starts_its_own_clock(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid, old, _ = _seed(authed, tools)
    db = state.db()
    try:
        db.run("UPDATE finding_hosts SET first_seen = ? WHERE finding_id = ?", ago(10), old)
        db.run("INSERT INTO finding_hosts (finding_id, host, first_seen) VALUES (?, 'mail.acme.com', ?)", old, ago(1))
    finally:
        db.close()
    assert _clock(client, h, sid, old, "mail.acme.com")["age_days"] == 1
    assert _clock(client, h, sid, old, "www.acme.com")["age_days"] == 10


def test_per_host_first_seen_and_clock_carry_to_the_next_scan(tmp_path):
    from asm.db import DB, migrate
    from asm.scan_view import stamp_first_seen
    migrate(tmp_path / "asm.db")
    db = DB(tmp_path / "asm.db")
    try:
        for sid, d in (("a", "2026-01-01"), ("b", "2026-02-01")):
            db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) "
                   "VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')", sid, d + "T00:00:00+00:00", d + "T01:00:00+00:00")
            db.run("INSERT INTO assets (scan_id, host) VALUES (?, 'x.acme.com')", sid)
            db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
        fa = findings.record(db, "a", "tls", "high", "Weak TLS", "x.acme.com", "tlsx")
        stamp_first_seen(db, "a")
        db.run("INSERT INTO host_clock (scan_id, host, priority, since, start) "
               "VALUES ('a', 'x.acme.com', 'P2', '2026-01-01T01:00:00+00:00', '2025-12-20T01:00:00+00:00')")
        fb = findings.record(db, "b", "tls", "high", "Weak TLS", ["x.acme.com", "y.acme.com"], "tlsx")
        stamp_first_seen(db, "b")
        seen = {r["host"]: r["first_seen"] for r in db.all("SELECT host, first_seen FROM finding_hosts WHERE finding_id = ?", fb)}
        assert seen["x.acme.com"].startswith("2026-01-01") and seen["y.acme.com"].startswith("2026-02-01")
        clock = db.one("SELECT since, start FROM host_clock WHERE scan_id = 'b' AND host = 'x.acme.com'")
        assert clock["since"].startswith("2026-01-01") and clock["start"].startswith("2025-12-20")
        assert fa != fb
    finally:
        db.close()
