"""Every exposure type is listed, and one the scan didn't fully check never reads as clean (#594)."""
import json

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_run.stages import agent_probe, api_docs, buckets
from asm.scan_view import ScanView
from asm.scan_view.catalogue import COUNTS_UNANSWERED, KINDS, STATES, build_catalogue
from asm.stages import STAGES

CLEAN = {k: {"unanswered": 0} for k in COUNTS_UNANSWERED}      # a stage that got every answer
OFF = {"reason": "turned off in options"}


@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    d.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES ('s', 'acme.com', 'completed', ?, ?, '/tmp')",
          "2026-12-01T00:00:00+00:00", "2026-12-01T01:00:00+00:00")
    d.run("INSERT INTO metrics (scan_id, metrics) VALUES ('s', '{}')")
    for s in STAGES:
        stage(d, s.key, "done", CLEAN.get(s.key))
    yield d
    d.close()


def stage(db, key, status, summary=None):
    db.run("DELETE FROM stages WHERE scan_id = 's' AND stage_key = ?", key)
    if status:
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES ('s', ?, ?, ?)", key, status, json.dumps(summary or {}))


def asset(db, host, ports=(), ips=("203.0.113.5",), third_party=0, confirmed=None):
    db.run("INSERT INTO assets (scan_id, host, ips, ports, third_party, is_live, ports_confirmed) VALUES ('s', ?, ?, ?, ?, 1, ?)", host, json.dumps(ips), json.dumps(ports),
           third_party, json.dumps(confirmed) if confirmed is not None else None)


def rows(db, pages=(), shared=()):
    out = build_catalogue(ScanView.load(db, "s"), None if pages is None else list(pages), None if shared is None else set(shared))
    return {r["key"]: r for r in out["exposures"]}


def test_every_type_is_listed_whatever_the_scan_holds(db):
    assert list(rows(db)) == [k.key for k in KINDS]
    assert {r["state"] for r in rows(db).values()} == {"none", "no_record"}
    db.run("DELETE FROM stages")
    assert list(rows(db)) == [k.key for k in KINDS]
    assert not {r["state"] for r in rows(db).values()} & {"none", "no_record", "found"}


@pytest.mark.parametrize("status, summary, state, reason", [
    ("done", {}, "none", "Nothing found"),
    ("skipped", OFF, "off", "Turned off for this scan"),
    ("skipped", {"reason": "no GitHub organisation set (add one in this stage's options)"}, "not_set_up", "no GitHub organisation set"),
    ("skipped", {"reason": "no live web hosts"}, "nothing_to_check", "no live web hosts"),
    ("failed", {}, "failed", "Failed"),
    ("cancelled", {}, "failed", "Didn't finish"),
    ("running", {}, "pending", "Still running"),
    ("pending", {}, "pending", "Not started yet"),
    ("done", {"incomplete": True}, "partial", "not fully checked"),
    ("done", {"over_limit": ["3 of 9 repositories"]}, "partial", "3 of 9 repositories"),
])
def test_an_empty_type_says_why(db, status, summary, state, reason):
    stage(db, "code_secrets", status, summary)
    row = rows(db)["code_secrets"]
    assert row["state"] == state and reason in row["reason"]


def test_a_stage_the_scan_has_no_record_of(db):
    stage(db, "registration", None)      # on by default, so the app gained it later
    stage(db, "buckets", None)           # off by default, so nobody chose it
    assert rows(db)["domain_expiry"]["state"] == "not_in_scan" and rows(db)["storage"]["state"] == "off"
    db.run("UPDATE scans SET status = 'running'")
    assert rows(db)["domain_expiry"]["state"] == "pending"


def test_partly_checked_never_says_nothing_found(db):
    stage(db, "webfiles", "done", {"no_answer": ["www.acme.com"]})
    stage(db, "takeover", "failed")
    r = rows(db)
    assert r["web_files"]["state"] == r["takeover"]["state"] == "partial"
    stage(db, "bbot_light", "failed")      # it finds the live hosts the web checks visit
    assert rows(db)["js_keys"]["state"] == "partial"


@pytest.mark.parametrize("key, summary, row, says", [
    ("js_keys", {"hosts": 3, "hosts_partly_read": 3}, "js_keys", "3 hosts only partly read"),
    ("js_keys", {"hosts_not_checked": 1}, "js_keys", "1 host not checked"), ("api_docs", {"hosts_not_checked": 2}, "saml", "2 hosts not checked"),
    ("admin_pages", {"hosts_not_checked": 2}, "admin_pages", "2 hosts not checked"),
    ("tech", {"unanswered": 4}, "passwords", "4 requests got no answer"), ("tech", {}, "sso", "before the app counted"),
    ("buckets", {"unanswered": 80}, "storage", "80 requests"), ("buckets", {"names": 40}, "storage", "before the app counted"),
    ("feeds", {"unanswered": 1}, "leaks", "1 request got"), ("feeds", {"unanswered": 0, "no_key": ["LeakIX"]}, "leaks", "No key for LeakIX"),
    ("bbot_light", {"partial_passes": ["light"]}, "prompts", "finds live hosts"), ("reenrich", {"partial_passes": ["reenrich"]}, "web_files", "found late"),
    ("tls_deep", {"hosts": 1, "tested": "a.acme.com, b.acme.com"}, "certificates", "1 host gave no result"), ("tls", {"hosts": 0}, "certificates", "no host answered"),
])
def test_a_stage_that_finished_without_every_answer_isnt_clean(db, key, summary, row, says):
    """The stages that end "done" though part of their work failed, each with what its own summary says."""
    stage(db, key, "done", summary)
    r = rows(db)[row]
    assert r["state"] == "partial" and says in r["reason"]


def test_hosts_found_late_count_for_names_and_sign_in(db):
    stage(db, "reenrich", "failed")
    r = rows(db)
    assert {r[k]["state"] for k in ("legacy", "agents", "sso", "takeover", "databases")} == {"partial"}
    stage(db, "reenrich", "done", {"not_looked_up": 2})
    assert "2 hosts found late couldn't be looked up" in rows(db)["legacy"]["reason"]
    stage(db, "reenrich", "done", {"added_live": 1})      # the technology stage doesn't visit them
    assert rows(db)["sso"]["state"] == "partial" and rows(db)["legacy"]["state"] == "none"
    stage(db, "reenrich", "done", {"added_live": 0, "reached": {"web": ["old.acme.com"]}})      # run again: the first run's host still wasn't visited
    assert "1 live host found late was not visited" in rows(db)["sso"]["reason"]
    stage(db, "reenrich", "skipped", {"reason": "no late hosts"})
    assert rows(db)["sso"]["state"] == "none"


def test_a_cancelled_scan_doesnt_blame_the_app_version(db):
    stage(db, "registration", None)
    assert "added to the app" in rows(db)["domain_expiry"]["reason"]
    db.run("UPDATE scans SET status = 'cancelled'")
    assert rows(db)["domain_expiry"]["reason"] == "The scan ended before this check started"


def test_netlas_says_nothing_about_leaks(db):
    stage(db, "feeds", "done", {"unanswered": 0, "no_key": ["Netlas"], "over_limit": ["Netlas results that may be past its request limit"]})
    assert rows(db)["leaks"]["state"] == "none"


def test_extra_addresses_and_damaged_lists(db):
    for key, status in (("cloud", "failed"), ("cloudlist", "failed"), ("cloud", None)):
        stage(db, key, status)
        assert rows(db)["databases"]["state"] == "partial"
        stage(db, key, "done")
    stage(db, "ports", "skipped", OFF)
    stage(db, "cloud", "failed")
    assert rows(db)["databases"]["state"] == "off"      # the stage that looks never did
    stage(db, "ports", "done")
    stage(db, "cloud", "skipped", {"reason": "no extra IPs supplied and none from cloudlist"})
    asset(db, "www.acme.com", [3306])
    assert rows(db)["databases"]["state"] == "found"
    assert rows(db, shared=None)["databases"]["state"] == "partial"      # whose port it is can't be told


def test_no_live_hosts_after_a_broken_search_isnt_nothing_to_check(db):
    stage(db, "js_keys", "skipped", {"reason": "no live web hosts of yours to read"})
    assert rows(db)["js_keys"]["state"] == "nothing_to_check"
    stage(db, "bbot_light", "failed")
    assert rows(db)["js_keys"]["state"] == "failed"


def test_a_host_that_also_points_at_a_shared_platform(db):
    asset(db, "www.acme.com", [3306], ips=("203.0.113.5", "198.51.100.9"))
    fmod.record(db, "s", "exposure", "info", "1 port listed as open are closed now", "www.acme.com", "naabu", "203.0.113.5: 3306")
    row = rows(db, shared=["198.51.100.9"])["databases"]
    assert row["state"] == "found" and "shared platform" in row["items"][0]["text"]


SUMMARY = st.fixed_dictionaries({}, optional={"incomplete": st.just(True), "over_limit": st.just(["x"]), "no_answer": st.just(["a.acme.com"]), "partial_passes": st.just(["light"]),
                                              "modules_dropped": st.just(["m"]), "reason": st.sampled_from(["turned off in options", "no key", "no hosts"]),
                                              "unanswered": st.integers(0, 3), "hosts_not_checked": st.integers(0, 3), "hosts_partly_read": st.integers(0, 3)})
GAPS = ("incomplete", "over_limit", "partial_passes", "modules_dropped", "unanswered", "hosts_not_checked", "hosts_partly_read")
STATUS = st.sampled_from(["done", "failed", "skipped", "cancelled", "running", "waiting", "pending", "not_run", "something new"])


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.dictionaries(st.sampled_from([s.key for s in STAGES]), st.tuples(STATUS, SUMMARY)))
def test_nothing_found_needs_every_check_to_have_finished(db, said):
    view = ScanView.load(db, "s")
    for key, (status, summary) in said.items():
        view.stages[key] = {"stage_key": key, "status": status, "summary": json.dumps(summary)}
    for k, r in zip(KINDS, build_catalogue(view, [], set())["exposures"], strict=True):
        assert r["state"] in STATES and r["reason"]
        if r["state"] in ("none", "no_record"):
            assert all(view.stages[s]["status"] == "done" and not any(json.loads(view.stages[s]["summary"]).get(g) for g in GAPS) for s in k.stages)


def test_shodans_silence_isnt_a_closed_port(db):
    row = rows(db)["databases"]
    assert row["state"] == "no_record" and "Shodan has no record" in row["reason"]
    stage(db, "port_check", "skipped", OFF)
    assert "Would tell more: Confirm open ports" in rows(db)["databases"]["reason"]


def test_found_things_are_listed_worst_first_and_open(db):
    asset(db, "db.acme.com", [443, 5432, 9042])
    fid = fmod.record(db, "s", "exposure", "high", "PostgreSQL exposed on port 5432", "db.acme.com", "internetdb", "203.0.113.5:5432")
    row = rows(db)["databases"]
    assert (row["state"], row["count"], row["severity"]) == ("found", 1, "high")
    assert [(i["finding"], i["text"]) for i in row["items"]] == [(fid, "PostgreSQL exposed on port 5432"), (None, "Port 9042")]
    stage(db, "ports", "failed")
    assert "There may be more" in rows(db)["databases"]["reason"]


def test_a_closed_finding_isnt_listed_again_from_its_port(db):
    asset(db, "db.acme.com", [5432])
    fid = fmod.record(db, "s", "exposure", "high", "PostgreSQL exposed on port 5432", "db.acme.com", "internetdb", "203.0.113.5:5432")
    db.run("UPDATE findings SET status = 'false_positive' WHERE id = ?", fid)
    row = rows(db)["databases"]
    assert row["state"] == "none" and "1 found, and since closed" in row["reason"]


def test_ports_of_others_and_closed_ports_are_left_out(db):
    asset(db, "shop.acme.com", [3306], third_party=1)
    asset(db, "help.acme.com", [3306], ips=("198.51.100.9",))
    asset(db, "www.acme.com", [3306, 9042], confirmed=[443])
    fmod.record(db, "s", "exposure", "info", "2 ports listed as open are closed now", "www.acme.com", "naabu", "203.0.113.5: 3306, 9042")
    assert rows(db, shared=["198.51.100.9"])["databases"]["state"] == "no_record"


def test_sign_in_pages_and_names(db):
    asset(db, "mcp.acme.com")
    asset(db, "old.acme.com")
    pages = [{"host": "vpn.acme.com", "kind": "remote", "name": "OpenVPN", "second_step": False}, {"host": "app.acme.com", "kind": "provider", "name": "Okta", "second_step": False}]
    r = rows(db, pages)
    assert [r[k]["items"][0]["host"] for k in ("vpn", "sso", "agents", "legacy")] == ["vpn.acme.com", "app.acme.com", "mcp.acme.com", "old.acme.com"]
    assert r["passwords"]["state"] == "none"
    assert rows(db, None)["passwords"]["state"] == "not_in_scan"      # a scan from before the list was kept


@pytest.mark.parametrize("area, title, tool, key", [
    ("exposure", "Public S3 bucket is listable: acme-backup", buckets.TOOL, "storage"),
    ("web", api_docs.SAML, api_docs.TOOL, "saml"), ("web", api_docs.UNSIGNED, api_docs.TOOL, "saml"), ("web", api_docs.API, api_docs.TOOL, "apis"),
    ("exposure", fmod.ADMIN_BASIC, "admin-pages", "prompts"), ("exposure", "MCP server accepts unauthenticated sessions", agent_probe.TOOL, "agents"),
    ("exposure", "LeakIX reports an exposed GitConfigHttpPlugin (leak)", "leakix", "leaks"), ("exposure", "Alternate HTTPS / admin portal exposed on port 8443", "internetdb", "other_web"),
    ("exposure", "Redis on port 6379 answers without authentication", "service-auth", "databases"),
    ("exposure", "Docker API on port 2375 answers without authentication", "service-auth", "containers"),
    ("exposure", "Public DNS name resolves to a private/internal address", "dnsx", "private_dns"),
])
def test_what_the_stages_record_lands_in_its_row(db, area, title, tool, key):
    fmod.record(db, "s", area, "medium", title, "x.acme.com", tool)
    found = [k for k, r in rows(db).items() if r["state"] == "found"]
    assert key in found and not {"databases", "containers"} <= set(found) and not {"saml", "apis"} <= set(found)


def test_the_route(authed):
    client, h = authed[0], authed[1]
    sid = client.post("/api/scans", json={"root_domain": "acme.com"}, headers=h).json()["id"]
    assert client.get("/api/scans/nope/catalogue").status_code == 404
    body = client.get(f"/api/scans/{sid}/catalogue").json()
    assert len(body["exposures"]) == len(KINDS) and body["no_check"]
