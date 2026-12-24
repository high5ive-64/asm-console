"""Scheduled scans look for new hosts (#297). A name found that way is never contacted because of it until a person adds it."""
import asyncio
import json
from pathlib import Path

import pytest

from asm import new_hosts, notifier, scheduler
from asm.app import state
from asm.discovery import Collector, bbot_names
from asm.scope import snapshot_scope
from asm.stages import STAGES
from test_discovery import FakeProviders
from test_pipeline import tools, wait_done  # noqa: F401
from test_schedule_auth import _one, _run, finished_scan, launched, make_schedule, tick  # noqa: F401

NEW = "brand-new.acme.com"
ANSWER = {"cname": [], "ips": ["203.0.113.44"]}


def crt(*names):
    return [{"name_value": n} for n in names]


class Target:
    """A finished scan of acme.com with a schedule that runs only the new stage."""
    def __init__(self, authed, tools):  # noqa: F811
        self.client, self.h, self.sid = finished_scan(authed, tools)
        self.stages("new_hosts")
        self.schedule = make_schedule(self.client, self.h, self.sid)

    def stages(self, *keys):
        _run("UPDATE scans SET options = ? WHERE id = ?", json.dumps({"stages": list(keys)}), self.sid)

    def run(self, names=(NEW,), dns=None, **kw):
        """Run the schedule now, with the network faked. Returns the new scan's id."""
        state.providers = FakeProviders(crt=crt(*names), dns={NEW: ANSWER, "acme.com": ANSWER, **(dns or {})}, **kw)
        state.use_bbot = False
        r = self.client.post(f"/api/schedules/{self.schedule}/run", headers=self.h)
        assert r.status_code == 202, r.text
        wait_done(self.client, r.json()["started"])
        return r.json()["started"]

    def listed(self):
        return {x["host"]: x["decision"] for x in self.client.get(f"/api/scans/{self.sid}/new-hosts").json()["hosts"]}

    def decide(self, host, decision, sid=None):
        return self.client.post(f"/api/scans/{sid or self.sid}/new-hosts", json={"host": host, "decision": decision}, headers=self.h)

    def summary(self, sid):
        return json.loads(_one("SELECT summary FROM stages WHERE scan_id = ? AND stage_key = 'new_hosts'", sid)["summary"])

    def status(self, sid):
        return _one("SELECT status FROM stages WHERE scan_id = ? AND stage_key = 'new_hosts'", sid)["status"]


def snapshot(sid):
    return json.loads((Path(_one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"]) / "scope" / "snapshot.json").read_text())


@pytest.fixture
def target(authed, tools, monkeypatch):  # noqa: F811
    monkeypatch.setattr("asm.discovery.CRT_BACKOFF_S", 0)
    return Target(authed, tools)


def test_a_new_host_waits_and_no_scan_targets_it(target):
    first = target.run()
    assert target.listed() == {NEW: None} and target.summary(first)["new"] == 1
    second = target.run()
    for sid in (first, second):
        assert NEW not in json.dumps(snapshot(sid))
        assert _one("SELECT 1 FROM assets WHERE scan_id = ? AND host = ?", sid, NEW) is None
        assert _one("SELECT 1 FROM scope_items WHERE scan_id = ? AND value = ?", sid, NEW) is None
    assert target.summary(second)["new"] == 0 and target.summary(second)["waiting"] == 1


def test_an_added_host_is_scanned_from_the_next_run_and_finished_scans_do_not_change(target):
    first = target.run()
    before = [_one("SELECT COUNT(*) AS n FROM scope_items WHERE scan_id = ?", s)["n"] for s in (target.sid, first)]
    assert target.decide(NEW, "included").status_code == 200
    second = target.run()
    assert NEW in snapshot(second)["light_hosts"] and NEW not in snapshot(first)["light_hosts"]
    assert [_one("SELECT COUNT(*) AS n FROM scope_items WHERE scan_id = ?", s)["n"] for s in (target.sid, first)] == before


def test_a_host_left_out_is_excluded_and_not_offered_again_and_the_choice_can_be_changed(target):
    target.run()
    target.decide(NEW, "excluded")
    sid = target.run()
    assert NEW in snapshot(sid)["exclusions"] and target.listed() == {NEW: "excluded"} and target.summary(sid)["waiting"] == 0
    target.decide(NEW, "included")
    assert NEW in snapshot(target.run())["light_hosts"]


def rerun(target, sid):
    """Re-run a finished scan, as its Re-run button does. Returns the new scan's id."""
    r = target.client.post(f"/api/scans/{sid}/rescan", headers=target.h)
    assert r.status_code == 202, r.text
    new = next(v for v in r.json().values() if isinstance(v, str))
    wait_done(target.client, new)
    return new


def test_leaving_a_host_out_also_works_on_a_scan_that_already_has_it(target):
    target.run()
    target.decide(NEW, "included")
    has_it = target.run()
    target.decide(NEW, "excluded")
    without = rerun(target, has_it)
    assert NEW in snapshot(has_it)["light_hosts"] and NEW not in snapshot(without)["light_hosts"] and NEW in snapshot(without)["exclusions"]
    target.decide(NEW, "included")
    assert NEW in snapshot(rerun(target, without))["light_hosts"]


def test_leaving_a_host_out_leaves_out_the_names_under_it_that_were_in_scope(target):
    _run("INSERT INTO scope_items (scan_id, value, kind, grp, decision) VALUES (?, ?, 'subdomain', 'resolves', 'included')", target.sid, f"api.{NEW}")
    target.run()
    assert f"api.{NEW}" in snapshot(target.run())["light_hosts"]
    target.decide(NEW, "excluded")
    snap = snapshot(target.run())
    assert NEW not in json.dumps(snap["light_hosts"] + snap["dns_hosts"])


def test_a_persons_own_exclusion_beats_an_added_host_and_its_parent_too(target):
    target.run()
    target.decide(NEW, "included")
    _run("INSERT INTO scope_items (scan_id, value, kind, decision) VALUES (?, 'new.acme.com', 'exclusion', 'excluded')", target.sid)
    target.run(["a.new.acme.com"], dns={"a.new.acme.com": ANSWER})
    _run("INSERT INTO new_hosts (root_domain, host, grp, scan_id, first_seen, decision, decided_at) VALUES ('acme.com', 'a.new.acme.com', 'resolves', 'x', 'x', 'included', '2099-01-01')")
    assert "a.new.acme.com" not in snapshot(target.run())["light_hosts"]


def test_a_host_added_before_a_full_scan_was_set_up_is_not_slipped_into_it(target):
    target.run()
    target.decide(NEW, "included")
    _run("UPDATE new_hosts SET decided_at = '2020-01-01T00:00:00+00:00'")          # so the source scan is the newer one
    assert NEW not in snapshot(target.run())["light_hosts"]
    _run("UPDATE new_hosts SET decision = 'excluded'")
    assert NEW in snapshot(target.run())["exclusions"]                             # leaving out always holds


def test_the_run_log_names_the_hosts_a_decision_changed(target):
    target.run()
    target.decide(NEW, "included")
    sid = target.run()
    assert any(NEW in r["message"] and "Added to this scan" in r["message"] for r in target.client.get(f"/api/scans/{sid}/events").json()["events"])


def test_hosts_already_waiting_do_not_use_up_the_limit(target, monkeypatch):
    monkeypatch.setattr("asm.scan_run.stages.new_hosts.MAX_NEW", 1)
    target.run(["aaa.acme.com"], dns={"aaa.acme.com": ANSWER})
    target.run(["aaa.acme.com", NEW], dns={"aaa.acme.com": ANSWER})
    assert set(target.listed()) == {"aaa.acme.com", NEW}


def test_bbots_names_count_and_it_is_told_what_is_excluded(target, monkeypatch):
    seen = []

    async def names(runner, stage, run_dir, col, root, timeout, affiliates=False, exclusions=None):
        seen.append(exclusions.read_text())
        col.add(NEW, "subdomain-enum", "found by certspotter")
        return True
    monkeypatch.setattr("asm.scan_run.stages.new_hosts.bbot_names", names)
    r = target.run(fail_crt=True)                                                   # the schedule's own run has BBOT off: run the stage again with it on
    state.use_bbot = True
    target.client.post(f"/api/scans/{r}/stages/new_hosts/retry", headers=target.h)
    wait_done(target.client, r)
    assert target.status(r) == "done" and target.listed() == {NEW: None} and "pay.acme.com" in seen[0]


@pytest.mark.parametrize("names, status, listed", [([NEW], "done", {NEW: None}), ([], "failed", {})])
def test_what_a_search_found_before_it_broke_off_is_kept(target, monkeypatch, names, status, listed):       # #377
    async def broke_off(runner, stage, run_dir, col, root, timeout, affiliates=False, exclusions=None):
        for n in names:
            col.add(n, "subdomain-enum", "found by certspotter")
        return False
    monkeypatch.setattr("asm.scan_run.stages.new_hosts.bbot_names", broke_off)
    r = target.run(fail_crt=True)
    state.use_bbot = True
    target.client.post(f"/api/scans/{r}/stages/new_hosts/retry", headers=target.h)
    wait_done(target.client, r)
    assert target.status(r) == status and target.listed() == listed


def test_cancelling_during_a_lookup_records_nothing(target, monkeypatch):
    async def stop(runner, *a, **kw):
        runner.cancelled = True
        return True
    monkeypatch.setattr("asm.scan_run.stages.new_hosts._cert_transparency", stop)
    assert target.status(target.run()) != "done" and target.listed() == {}


def test_a_draft_does_not_bring_back_hosts_already_decided(target):
    sid = target.run()
    _run("INSERT INTO scope_items (scan_id, value, kind, decision) VALUES (?, ?, 'subdomain', 'excluded')", sid, NEW)
    target.client.post("/api/scans", json={"root_domain": "acme.com"}, headers=target.h)
    assert target.listed() == {}


def scope_row(sid, value, kind="subdomain", decision="included"):
    _run("INSERT INTO scope_items (scan_id, value, kind, grp, sources, decision) VALUES (?, ?, ?, 'resolves', '[\"crt\"]', ?)", sid, value, kind, decision)


def test_adding_again_brings_the_host_back_and_not_the_names_under_it(target):
    target.run()                                                                    # the host goes on the list
    scope_row(target.sid, NEW)                                                      # and discovery's own rows hold it and a name under it
    scope_row(target.sid, f"api.{NEW}")
    target.decide(NEW, "excluded")
    without = target.run()
    assert not {NEW, f"api.{NEW}"} & set(snapshot(without)["light_hosts"])
    target.decide(NEW, "included")
    light = snapshot(rerun(target, without))["light_hosts"]
    assert NEW in light and f"api.{NEW}" not in light


def test_adding_never_undoes_an_exclusion_a_person_made_in_the_scope(target):
    target.run()
    scope_row(target.sid, NEW, decision="excluded")
    scope_row(target.sid, f"api.{NEW}", decision="excluded")
    target.decide(NEW, "excluded")
    without = target.run()
    target.decide(NEW, "included")
    again = rerun(target, without)
    assert not {NEW, f"api.{NEW}"} & set(snapshot(again)["light_hosts"])
    assert any("Not added" in r["message"] and NEW in r["message"] for r in target.client.get(f"/api/scans/{again}/events").json()["events"])


CHILD = f"api.{NEW}"


def test_leaving_out_a_parent_beats_an_earlier_add_of_a_name_under_it(target):
    names = {"names": [NEW, CHILD], "dns": {CHILD: ANSWER}}
    target.run(**names)
    target.decide(CHILD, "included")
    has_it = target.run(**names)
    assert CHILD in snapshot(has_it)["light_hosts"]
    target.decide(NEW, "excluded")
    for sid in (rerun(target, has_it), target.run(**names)):
        assert CHILD not in json.dumps([snapshot(sid)[k] for k in ("light_hosts", "dns_hosts", "roots")])


@pytest.mark.parametrize("left_out", [NEW, CHILD])
@pytest.mark.parametrize("status", ["draft", "done"])
def test_an_exclusion_made_in_any_scope_after_an_add_beats_it(target, left_out, status):
    names = {"names": [CHILD], "dns": {CHILD: ANSWER}}
    target.run(**names)
    target.decide(CHILD, "included")
    has_it = target.run(**names)
    _run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('other', 'acme.com', ?, '2020-01-01', 'x')", status)      # set up before the decision
    _run("INSERT INTO scope_items (scan_id, value, kind, decision, decided_at) VALUES ('other', ?, 'exclusion', 'excluded', '2099-01-01T00:00:00+00:00')", left_out)
    for sid in (target.run(**names), rerun(target, has_it)):
        assert CHILD not in snapshot(sid)["light_hosts"]


def test_an_exclusion_outlives_the_scan_it_was_made_in_and_can_be_changed(target):
    target.run()
    target.decide(NEW, "included")
    other = target.client.post("/api/scans", json={"root_domain": "acme.com"}, headers=target.h).json()["id"]
    _run("INSERT INTO scope_items (scan_id, value, kind, sources, decision, decided_at) VALUES (?, ?, 'subdomain', '[]', 'excluded', '2099-01-01T00:00:00+00:00')", other, NEW)   # unticked
    assert target.client.delete(f"/api/scans/{other}", headers=target.h).status_code == 200
    assert target.listed() == {NEW: "excluded"}
    assert NEW not in snapshot(target.run())["light_hosts"]
    target.decide(NEW, "included")
    _run("UPDATE new_hosts SET decided_at = '2099-01-02T00:00:00+00:00'")            # a day after the exclusion
    assert NEW in snapshot(target.run())["light_hosts"]


def test_an_exclusion_in_the_same_second_as_an_add_wins(target):
    target.run()
    target.decide(NEW, "included")
    at = _one("SELECT decided_at FROM new_hosts WHERE host = ?", NEW)["decided_at"]
    other = target.client.post("/api/scans", json={"root_domain": "acme.com"}, headers=target.h).json()["id"]
    _run("INSERT INTO scope_items (scan_id, value, kind, sources, decision, decided_at) VALUES (?, ?, 'subdomain', '[]', 'excluded', ?)", other, NEW, at)
    assert NEW not in snapshot(target.run())["light_hosts"]


def test_a_refused_add_does_not_bring_back_names_under_the_host(target):
    target.run()
    scope_row(target.sid, NEW)
    scope_row(target.sid, CHILD)
    target.decide(NEW, "excluded")
    without = target.run()
    target.decide(NEW, "included")
    _run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('other', 'acme.com', 'done', '2020-01-01', 'x')")
    _run("INSERT INTO scope_items (scan_id, value, kind, decision, decided_at) VALUES ('other', ?, 'exclusion', 'excluded', '2099-01-01T00:00:00+00:00')", NEW)
    assert not {NEW, CHILD} & set(snapshot(rerun(target, without))["light_hosts"])


def test_leaving_out_reaches_hosts_of_an_unticked_related_domain_and_related_names(target):
    target.run()
    scope_row(target.sid, "brand.com", "related", "excluded")
    scope_row(target.sid, "x.brand.com")
    scope_row(target.sid, f"shop.{NEW}", "related")
    _run("INSERT INTO new_hosts (root_domain, host, grp, scan_id, first_seen, decision, decided_at) VALUES ('acme.com', 'x.brand.com', 'resolves', 'x', 'x', 'excluded', '2026-01-01')")
    target.decide(NEW, "excluded")
    snap = snapshot(target.run())
    assert not {"x.brand.com", f"shop.{NEW}"} & set(snap["light_hosts"] + snap["roots"])


def test_a_host_that_moved_to_someone_elses_servers_is_added_as_dns_only(target):
    target.run()
    target.decide(NEW, "excluded")
    without = target.run()
    _run("UPDATE new_hosts SET grp = 'third_party'")
    target.decide(NEW, "included")
    snap = snapshot(rerun(target, without))
    assert NEW in snap["dns_hosts"] and NEW not in snap["light_hosts"]


def test_bbots_exclusion_list_passes_the_allowlist(tmp_path):
    from asm.allowlist import Ctx, validate
    seen = []

    class Runner:
        async def run(self, stage, argv, timeout, line_filter=None):
            seen.append(argv)
            validate(argv, Ctx([tmp_path]))
            return 0

        def scrub(self, *a): pass

        def event(self, *a): said.append(a[1])
    said = []
    (tmp_path / "scope").mkdir()
    (tmp_path / "scope" / "blacklist.txt").write_text("pay.acme.com\n")
    (tmp_path / "bbot").mkdir()
    asyncio.run(bbot_names(Runner(), "new_hosts", tmp_path, Collector("acme.com", ["acme.com"], []), "acme.com", 60, exclusions=tmp_path / "scope" / "blacklist.txt"))
    assert "-b" in seen[0]


@pytest.mark.parametrize("ends, finished", [("FINISHED", True), ("FAILED", False), ("RUNNING", False)])
def test_a_search_that_bbot_gave_up_on_is_not_a_finished_one(tmp_path, ends, finished):
    """#377: an error inside BBOT still exits 0."""
    said = []

    class Runner:
        async def run(self, stage, argv, timeout, line_filter=None):
            d = tmp_path / "bbot" / argv[argv.index("-n") + 1]
            d.mkdir(parents=True)
            (d / "output.json").write_text('["odd"]\n' + json.dumps({"type": "SCAN", "data_json": {"status": "RUNNING"}}) + "\n" + json.dumps({"type": "SCAN", "data_json": {"status": ends}}))
            return 0

        def scrub(self, *a): pass

        def event(self, *a): said.append(a[1])
    (tmp_path / "scope").mkdir()
    got = asyncio.run(bbot_names(Runner(), "new_hosts", tmp_path, Collector("acme.com", ["acme.com"], []), "acme.com", 60))
    assert got is finished and any("did not finish" in s for s in said) is not finished


def test_an_added_host_on_someone_elses_servers_is_only_looked_up_in_dns(target):
    target.run(dns={NEW: {"cname": ["acme.myshopify.com"], "ips": ["23.227.38.1"]}})
    target.decide(NEW, "included")
    snap = snapshot(target.run())
    assert NEW in snap["dns_hosts"] and NEW not in snap["light_hosts"]


def test_only_names_under_approved_roots_that_exist_and_are_not_excluded_are_listed(target):
    sid = target.run(["www.acme.com", "gone.acme.com", "x.pay.acme.com", "acme.org", "notacme.com", "*.wild.acme.com", NEW],
                     dns={"x.pay.acme.com": ANSWER, "acme.org": ANSWER, "notacme.com": ANSWER, "wild.acme.com": ANSWER})
    assert set(target.listed()) == {NEW, "wild.acme.com"}                 # pay.acme.com is excluded, www is known, gone doesn't exist
    assert target.summary(sid)["not_in_dns"] == 1


def test_wildcard_answers_are_counted_not_listed(target, monkeypatch):
    monkeypatch.setattr("asm.discovery._has_ct_evidence", lambda c: False)
    sid = target.run(["a1.acme.com", "a2.acme.com"], wildcard=True)
    assert target.listed() == {} and target.summary(sid)["wildcard"] == 2


def test_no_answer_from_any_source_is_a_failure_not_nothing_new(target):
    assert target.status(target.run(fail_crt=True)) == "failed"


def test_it_is_skipped_right_after_discovery_and_runs_on_an_older_scan(target):
    _run("INSERT INTO stages (scan_id, stage_key, status, finished_at) VALUES (?, 'discovery', 'done', ?) "
         "ON CONFLICT(scan_id, stage_key) DO UPDATE SET status = 'done', finished_at = excluded.finished_at", target.sid, new_hosts.now())
    db = state.db()
    snapshot_scope(db, target.sid, Path(db.one("SELECT run_dir FROM scans WHERE id = ?", target.sid)["run_dir"]))       # as a start would
    db.close()
    state.providers, state.use_bbot = FakeProviders(crt=crt(NEW), dns={NEW: ANSWER}), False
    rerun = lambda: (target.client.post(f"/api/scans/{target.sid}/stages/new_hosts/retry", headers=target.h), wait_done(target.client, target.sid))  # noqa: E731
    rerun()
    assert target.status(target.sid) == "skipped" and target.listed() == {}
    _run("UPDATE stages SET finished_at = '2026-01-01T00:00:00+00:00' WHERE scan_id = ? AND stage_key = 'discovery'", target.sid)
    rerun()
    assert target.status(target.sid) == "done" and target.listed() == {NEW: None}


def test_a_schedule_without_the_stage_does_not_look(target):
    target.stages("dns")
    assert target.status(target.run()) == "skipped" and target.listed() == {}


def test_a_bad_decision_is_refused(target):
    target.run()
    assert target.decide("other.acme.com", "included").status_code == 404
    assert target.decide(NEW, "maybe").status_code == 422
    assert target.decide(NEW, "included", sid="nope").status_code == 404
    assert target.client.get("/api/scans/nope/new-hosts").status_code == 404
    assert target.client.post(f"/api/scans/{target.sid}/new-hosts", json={"host": NEW, "decision": "included"}).status_code == 403       # no CSRF token
    assert target.listed() == {NEW: None}


def test_a_decision_never_reaches_a_scan_whose_scope_does_not_cover_it(target):
    target.run()
    target.decide(NEW, "included")
    _run("INSERT INTO scope_items (scan_id, value, kind, decision) VALUES (?, ?, 'exclusion', 'excluded')", target.sid, NEW)
    snap = snapshot(target.run())
    assert NEW in snap["exclusions"] and NEW not in snap["light_hosts"]


def test_a_host_decided_in_a_newer_full_scan_leaves_the_list(target):
    sid = target.run()
    _run("INSERT INTO scope_items (scan_id, value, kind, decision) VALUES (?, ?, 'subdomain', 'included')", sid, NEW)
    assert target.listed() == {}


def test_the_webhook_says_hosts_are_waiting_once(target):
    db = state.db()
    try:
        s = notifier._summary(db, target.run())
        assert s["new_hosts"] == 1 and "1 new host waiting for your decision" in notifier._text(s) and NEW not in notifier._text(s)
        assert notifier._summary(db, target.run()) is None
    finally:
        db.close()


def test_deleting_the_last_scan_of_a_target_deletes_its_list(target):
    ids = [target.run(), target.sid]
    target.client.request("DELETE", f"/api/schedules/{target.schedule}", headers=target.h)
    for sid in ids:
        assert _one("SELECT COUNT(*) AS n FROM new_hosts")["n"] == 1
        assert target.client.request("DELETE", f"/api/scans/{sid}", headers=target.h).status_code == 200
    assert _one("SELECT COUNT(*) AS n FROM new_hosts")["n"] == 0


def test_the_stage_sends_no_active_traffic_so_a_schedule_keeps_it():
    s = next(x for x in STAGES if x.key == "new_hosts")
    assert s.traffic == "dns" and s.default and not s.active_switch
    assert scheduler.without_active({"stages": ["new_hosts", "port_check"]})["stages"] == ["new_hosts"]
