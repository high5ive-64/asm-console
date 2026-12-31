"""When a host's ticket was linked (#544): what sets `triage.ticket_at`, what leaves it alone, and the dates /findings sends to compare with it."""
import shutil

import pytest

from asm import api_results, cmdb
from asm import db as dbmod
from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_view import build_findings_view, build_triage_view, stamp_first_seen
from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from test_tickets import GH, _set, http  # noqa: F401  (fixture)

HOST, OTHER = "www.acme.com", "api.acme.com"
OLD = "2020-01-01T00:00:00+00:00"


# ---- the migration ----------------------------------------------------------------------------------------------------

def test_the_migration_adds_an_empty_column_and_leaves_the_rows_alone(tmp_path, monkeypatch):
    path, old = tmp_path / "old.db", tmp_path / "migrations"
    shutil.copytree(dbmod.MIGRATIONS_DIR, old, ignore=lambda _d, names: [n for n in names if n[:3].isdigit() and int(n[:3]) >= 38])
    with monkeypatch.context() as m:
        m.setattr(dbmod, "MIGRATIONS_DIR", old)
        assert migrate(path) == 37
    d = DB(path)
    try:
        dump = lambda: [dict(r) for r in d.all("SELECT * FROM triage ORDER BY host")]  # noqa: E731
        d.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('a', 'acme.com', 'completed', ?, '/tmp')", OLD)
        d.run("INSERT INTO triage (scan_id, host, decision, note, owner, ticket, ticket_state, decided_at) VALUES ('a', ?, 'investigating', 'n', 'Ana', 'OPS-1', 'open', ?)", HOST, OLD)
        d.run("INSERT INTO triage (scan_id, host) VALUES ('a', ?)", OTHER)
        before = dump()
        assert migrate(path) >= 38
        assert dump() == [{**r, "ticket_at": None} for r in before] and len(before) == 2
        assert migrate(path) >= 38                             # a second start does nothing
    finally:
        d.close()


# ---- what writes a ticket ---------------------------------------------------------------------------------------------

@pytest.fixture
def api(authed, tools, monkeypatch):  # noqa: F811
    """put(hosts, **body) at a day in January 2027, and at(): the stored ticket date's day, of one scan."""
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    d = state.db()

    def put(day, hosts=("acme.com",), **body):
        put.clock(day)
        r = client.put(f"/api/scans/{sid}/triage", json={"hosts": list(hosts), **body}, headers=h)
        assert r.status_code == 200, r.text

    def at(host="acme.com"):
        served = {x["host"]: x["ticket_at"] for x in client.get(f"/api/scans/{sid}/triage", headers=h).json()["hosts"]}[host]
        assert served == d.one("SELECT ticket_at FROM triage WHERE scan_id = ? AND host = ?", sid, host)["ticket_at"]
        return served and int(served[8:10])
    put.client, put.h, put.sid, put.db = client, h, sid, d
    put.clock = lambda n: monkeypatch.setattr(api_results, "now", lambda: f"2027-01-{n:02d}T12:00:00+00:00")
    yield put, at
    d.close()


def test_linking_another_ticket_moves_the_date_and_nothing_else_does(api):
    put, at = api
    put(1, note="mine")
    assert at() is None                                        # no ticket yet
    put(2, ticket="OPS-1")
    assert at() == 2
    for body in ({"note": "x"}, {"owner": "Ana"}, {"team": "Web"}, {"criticality": "crown_jewel"}, {"decision": "investigating"},
                 {"actions": {"off": [], "extra": ["Do it"]}}, {"ticket": "OPS-1"}, {"ticket": " OPS-1 ", "note": "y"}):
        put(3, **body)
        assert at() == 2, body
    put(4, ticket="OPS-2")
    assert at() == 4
    put(5, ticket=" ")
    assert at() is None
    put(6, ticket="OPS-2")                                     # linked again
    assert at() == 6
    put(7, ticket=None)
    assert at() is None


def test_a_bulk_edit_dates_only_the_hosts_whose_ticket_changed(api):
    put, at = api
    put(1, ticket="OPS-1")
    put(2, hosts=("acme.com", HOST), ticket="OPS-1")
    assert (at(), at(HOST)) == (1, 2)


def test_a_ticket_linked_before_the_update_stays_undated_until_it_changes(api):
    put, at = api
    put(1, ticket="OPS-1")
    put.db.run("UPDATE triage SET ticket_at = NULL")
    put(2, ticket="OPS-1", note="x")
    assert at() is None
    put(3, ticket="OPS-2")
    assert at() == 3


@pytest.mark.parametrize("on_file", [False, True])
def test_creating_a_ticket_dates_it_whether_or_not_the_host_was_on_file(api, http, on_file):  # noqa: F811
    put, at = api
    if on_file:
        put(1, owner="Ana")
    _set(put.client, put.h, GH)
    http[1].append({"html_url": "https://github.com/acme/infra/issues/7", "number": 7})
    put.clock(5)
    assert put.client.post(f"/api/scans/{put.sid}/triage/ticket", json={"host": "acme.com"}, headers=put.h).status_code == 201
    assert at() == 5


def test_a_comment_a_state_change_and_the_cmdb_leave_the_date_alone(api, http):  # noqa: F811
    put, at = api
    _set(put.client, put.h, GH)
    put(1, ticket="https://github.com/acme/infra/issues/7")
    http[1].append({})
    assert put.client.post(f"/api/scans/{put.sid}/triage/ticket-comment", json={"host": "acme.com", "note": "one more"}, headers=put.h).status_code == 201
    for state in ("closed", "open"):
        fmod.apply_ticket_state(put.db, put.sid, "acme.com", state)
        assert at() == 1
    put.db.run("INSERT INTO assets (scan_id, host, ips) VALUES (?, 'acme.com', '[]') ON CONFLICT DO NOTHING", put.sid)
    put.db.run("INSERT INTO cmdb_entries (value, kind, imported_at, owner) VALUES ('acme.com', 'host', ?, 'Ana')", OLD)
    assert cmdb.apply_to_triage(put.db, put.sid) == 1 and at() == 1


# ---- between scans, and what /findings sends --------------------------------------------------------------------------

@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    yield d
    d.close()


def day(n: int) -> str:
    return f"2026-01-{n:02d}T01:00:00+00:00"


def scan(db, n, *finds, finished=True, domain="acme.com"):
    """Scan number n, ended on day n, holding `finds`: (severity, hosts, then record()'s keywords). Returns its id."""
    sid = f"s{n}"
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, ?, ?, ?, ?, '/tmp')",
           sid, domain, "completed" if finished else "cancelled", day(n), day(n) if finished else None)
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    for h in (HOST, OTHER):
        db.run("INSERT INTO assets (scan_id, host, ips) VALUES (?, ?, '[]')", sid, h)
    for sev, hosts, kw in finds:
        fmod.record(db, sid, "takeover", sev, "Dangling CNAME", hosts, "baddns-live", **kw)
    if finished:
        stamp_first_seen(db, sid)
    return sid


CALM, URGENT = ("medium", [HOST], {}), ("high", [HOST], {})
CONFIRMED = ("medium", [HOST], {"confidence": "confirmed"})      # top priority by its floor, whatever its severity
served = lambda db, sid: build_findings_view(db, sid)["findings"][0]  # noqa: E731


def test_the_date_goes_with_the_ticket_to_later_scans(db):
    a = scan(db, 1, URGENT)
    db.run("INSERT INTO triage (scan_id, host, owner, ticket, ticket_at) VALUES (?, ?, 'Ana', 'OPS-1', ?)", a, HOST, OLD)
    db.run("INSERT INTO triage (scan_id, host, owner, ticket) VALUES (?, ?, 'Ana', 'OPS-2')", a, OTHER)      # linked before the update
    scan(db, 2, URGENT)
    c = scan(db, 3, URGENT)
    assert [tuple(r) for r in db.all("SELECT host, ticket, ticket_at FROM triage WHERE scan_id = ? ORDER BY host", c)] == [(OTHER, "OPS-2", None), (HOST, "OPS-1", OLD)]
    db.run("INSERT INTO scope_items (scan_id, value, kind, decision) VALUES (?, ?, 'subdomain', 'included')", c, HOST)
    assert {h["host"]: h["ticket_at"] for h in build_triage_view(db, c)["hosts"]} == {"acme.com": None, HOST: OLD}


def test_each_host_has_the_date_the_finding_reached_it(db):
    scan(db, 1, URGENT)
    b = scan(db, 2, ("high", [HOST, OTHER], {}))
    assert served(db, b)["hosts_first_seen"] == {HOST: day(1), OTHER: day(2)}
    db.run("UPDATE finding_hosts SET first_seen = NULL WHERE host = ?", OTHER)
    assert served(db, b)["hosts_first_seen"] == {HOST: day(1), OTHER: None}      # not known, and not guessed


@pytest.mark.parametrize("scans,since", [
    ([URGENT], 1), ([URGENT, URGENT], 1), ([CONFIRMED, URGENT], 1),
    ([CALM, URGENT], 2), ([CALM, CONFIRMED], 2), ([CALM, URGENT, URGENT], 2),      # it was there, but could wait
    ([URGENT, CALM, URGENT], 3),                                                   # the ticket may date from when it could wait
    ([URGENT, None, URGENT], 1),                                                   # a scan without it says nothing
    ([CALM], None), ([URGENT, CALM], None),
])
def test_urgent_since_is_where_the_unbroken_run_of_urgent_scans_began(db, scans, since):
    for n, f in enumerate(scans, 1):
        last = scan(db, n, *([f] if f else []))
    assert served(db, last)["urgent_since"] == (since and day(since))


def test_urgent_since_follows_a_finding_whose_hosts_changed(db):
    scan(db, 1, URGENT)
    b = scan(db, 2, ("high", [HOST, OTHER], {}))
    assert served(db, b)["urgent_since"] == day(1)


def test_an_earlier_scan_holding_both_an_urgent_and_a_calm_copy_does_not_count(db):
    scan(db, 1, URGENT, CALM)
    b = scan(db, 2, URGENT)
    assert served(db, b)["urgent_since"] == day(2)


def test_urgent_since_reads_only_this_targets_scans_up_to_this_one_and_only_dated_ones(db):
    scan(db, 1, URGENT, domain="other.example")
    scan(db, 2, CALM)
    c = scan(db, 3, URGENT, finished=False)
    assert served(db, c)["urgent_since"] is None               # still running or cut off: no date to give
    d = scan(db, 4, URGENT)
    scan(db, 5, CALM)
    assert served(db, d)["urgent_since"] == day(4)


# ---- dismissed work was never handed over -----------------------------------------------------------------------------

def mark(db, sid, status, at):
    """What PATCH /findings writes for a status."""
    db.run("UPDATE findings SET status = ?, status_at = ? WHERE scan_id = ?", status, at, sid)


def test_a_scan_where_it_was_a_false_positive_ends_the_run(db):
    scan(db, 1, URGENT)
    mark(db, scan(db, 2, URGENT), "false_positive", day(3))
    c = scan(db, 4, URGENT)
    mark(db, c, "observation", None)                           # open there, however it came to be
    assert served(db, c)["urgent_since"] == day(4)


def test_one_reopened_in_the_same_scan_counts_from_its_last_status_change(db):
    scan(db, 1, URGENT)
    b = scan(db, 2, URGENT)
    mark(db, b, "false_positive", day(3))                      # dismissed, then a ticket linked on day 4
    mark(db, b, "observation", day(5))
    assert served(db, b)["urgent_since"] == day(5)
    c = scan(db, 6, URGENT)                                    # the next scan's own row has no status date
    assert served(db, c)["status_at"] is None and served(db, c)["urgent_since"] == day(5)


def test_a_status_change_still_counts_after_a_re_run_moved_the_end_of_the_scan(db):
    scan(db, 1, URGENT)
    b = scan(db, 2, URGENT)
    mark(db, b, "observation", day(5))
    db.run("UPDATE scans SET finished_at = ? WHERE id = ?", day(6), b)
    assert served(db, b)["urgent_since"] == day(5)


def test_a_status_change_on_a_scan_that_did_not_finish_counts(db):
    scan(db, 1, URGENT)
    b = scan(db, 2, URGENT, finished=False)
    mark(db, b, "observation", day(5))
    assert served(db, b)["urgent_since"] == day(5)


def test_a_verdict_carried_from_before_does_not_move_it_again(db):
    mark(db, scan(db, 1, URGENT), "verified", day(2))
    scan(db, 3, URGENT)
    d = scan(db, 4, URGENT)
    assert served(db, d)["status"] == "verified" and served(db, d)["urgent_since"] == day(2)
