"""Every threat says how sure the app is of it and why, and a type that wasn't fully checked never reads as clean (#597)."""
import json
import re
from pathlib import Path

import pytest
from test_catalogue import OFF, db, stage  # noqa: F401 - db is a fixture

from asm import attackpaths, confidence
from asm import findings as fmod
from asm import risk
from asm.confidence import BY_TOOL, STORED, STORED_BY_LEVEL, of_finding, of_path
from asm.findings import CONFIDENCES
from asm.scan_view import ScanView, compute_overview
from asm.scan_view.catalogue import STATES
from asm.scan_view.threats import THREATS, build_threats

STAGES_DIR = Path(confidence.__file__).parent / "scan_run"


def rows(db, paths=None, shared=()):
    v = ScanView.load(db, "s")
    return {r["key"]: r for r in build_threats(v, attackpaths.simulate(db, "s") if paths is None else paths, set(shared))}


def finding(tool, title="t", area="exposure", stored=None):
    return {"source_tool": tool, "title": title, "area": area, "confidence": stored}


@pytest.mark.parametrize("f, level", [
    (finding("intel-cve", area="vulns", stored="confirmed"), "confirmed"), (finding("intel-cve", area="vulns", stored="probable"), "probable"),
    (finding("intel-cve", area="vulns", stored="unconfirmed"), "unconfirmed"),
    (finding("dnsreaper", "Possible subdomain takeover (heroku, confirmed)"), "confirmed"), (finding("dnsreaper", "Possible subdomain takeover (heroku, potential)"), "unconfirmed"),
    (finding("webfiles", "Exposed Git repository"), "confirmed"), (finding("webfiles", "Credential in a public file: AWS key"), "probable"),
    (finding("testssl", "TLS (x): potentially VULNERABLE", "tls"), "probable"), (finding("testssl", "TLS (x): offered", "tls"), "confirmed"),
    (finding("zap"), None), (finding("bbot:nuclei"), None), (finding("something-new"), None),
    *((finding(t), level) for t, (level, _) in BY_TOOL.items()),
    *((finding(t, stored=level), level) for t, by in STORED_BY_LEVEL.items() for level in by),
    *((finding(t, stored="confirmed"), "confirmed") for t in STORED),
])
def test_each_source_has_one_rule_with_a_reason(f, level):
    got, why = of_finding(f)
    assert got == level and why
    assert why.startswith("Not rated") is (level is None)


def test_every_source_that_stores_a_confidence_says_what_it_rests_on(db):
    """A stage that starts to store one must add its words here, or its badge would only say "the source's own verdict"."""
    known = {*STORED, *STORED_BY_LEVEL}
    for path in STAGES_DIR.rglob("*.py"):
        code = path.read_text()
        tools = set(re.findall(r'^TOOL = "([\w-]+)"', code, re.M))
        if tools and re.search(r"\bconfidence=", code):
            assert tools <= known, path.name


def test_a_path_is_never_surer_than_the_finding_it_starts_from():
    def path(likelihood, *ids):
        return {"likelihood": likelihood, "steps": [{"evidence": {"finding_id": i}} for i in ids] + [{"evidence": {}}]}
    found = {1: finding("intel-cve", area="vulns", stored="unconfirmed"), 2: finding("dns-email"), 3: finding("zap")}
    assert of_path(path("observed", 1), found)[0] == "unconfirmed"
    assert of_path(path("observed", 1, 2), found)[0] == "confirmed"      # two ways in: the surer one
    assert of_path(path("plausible", 2), found)[0] == "probable"
    assert of_path(path("theoretical"), found)[0] == "unconfirmed"
    assert of_path(path("observed", 3), found)[0] is None


def test_every_type_is_listed_with_a_state_and_a_reason(db):
    got = rows(db)
    assert len(got) == len(THREATS) >= 20
    assert all(r["state"] in STATES and (r["reason"] or r["state"] == "found") for r in got.values())
    assert got["kev"]["state"] == "none"
    for key, status, summary, state in [("hibp", "skipped", OFF, "off"), ("hibp", "failed", {}, "failed"), ("hibp", None, None, "not_in_scan"),
                                        ("hibp", "done", {"unanswered": 1}, "partial"), ("hibp", "done", {}, "partial")]:
        stage(db, key, status, summary)
        assert rows(db)["breaches"]["state"] == state


@pytest.mark.parametrize("key, summary, row", [
    ("lookalikes", {"unanswered": 1}, "lookalikes"), ("urlscan", {"unanswered": 2}, "live_lookalikes"), ("spiderfoot", {"unanswered": 1}, "osint"),
    ("intel", {"epss_unavailable": 3}, "likely_exploited"), ("new_certs", {"not_checked": 1, "recent": []}, "issuers"), ("new_certs", {"left_out": {"acme.com": [True, "2026-11-01"]}, "recent": []}, "issuers"),
    ("service_auth", {"unknown": 1, "undecided": 1}, "open_services"), ("service_auth", {"unknown": 2, "no_answer": ["192.0.2.1:6379"]}, "open_services"),
    ("lookalikes", {"unanswered": 1}, "live_lookalikes"), ("squat", {"over_limit": ["x"]}, "live_lookalikes"), ("takeover", {"zones_failed": True}, "takeover"),
    ("js_keys", {"hosts_partly_read": 1}, "path_exfiltration"), ("code_secrets", {"incomplete": True}, "path_exfiltration"), ("feeds", {"unanswered": 0, "netlas_unanswered": 1}, "kev"),
    ("zap", {"not_picked": 39}, "web_flaws"),
    ("zap", {"not_crawled": ["a.acme.com"]}, "web_flaws"), ("tech", {"unanswered": 1}, "kev"), ("ports", {"incomplete": True}, "path_breach"),
])
def test_a_lookup_that_failed_quietly_isnt_a_clean_result(db, key, summary, row):
    stage(db, key, "done", summary)
    assert rows(db)[row]["state"] == "partial"


@pytest.mark.parametrize("key, row", [("cloudlist", "kev"), ("cloudlist", "attacker_ips"), ("cloudlist", "path_breach"), ("ports", "open_services"), ("cloud", "risky_services"),
                                     ("lookalikes", "live_lookalikes"), ("squat", "live_lookalikes"), ("js_keys", "path_exfiltration"), ("code_secrets", "path_exfiltration")])
def test_a_failed_stage_that_feeds_a_type_isnt_a_clean_result(db, key, row):
    stage(db, key, "failed")
    assert rows(db)[row]["state"] == "partial"
    if key not in ("lookalikes", "ports"):
        stage(db, key, "skipped", OFF)        # not wanted, so nothing is missing
        assert rows(db)[row]["state"] in ("none", "no_record")


def test_nothing_to_check_because_a_feeding_stage_failed_says_it_failed(db):
    nothing = {"reason": "no open data-service ports (Redis) on your own IPs"}
    stage(db, "service_auth", "skipped", nothing)
    assert rows(db)["open_services"]["state"] == "nothing_to_check"
    stage(db, "ports", "failed")
    row = rows(db)["open_services"]
    assert row["state"] == "failed" and "Exposed services: failed" in row["reason"]


@pytest.mark.parametrize("status, summary", [("failed", {}), ("done", {"unanswered": 0, "over_limit": ["Netlas lookups"]})])
def test_cves_netlas_wasnt_asked_about_are_a_gap(db, status, summary):
    stage(db, "feeds", status, summary)
    assert {rows(db)[k]["state"] for k in ("kev", "other_cves", "path_breach")} == {"partial"}


def test_a_clean_scan_isnt_partial(db):
    assert {r["state"] for r in rows(db).values()} == {"none", "no_record"}
    stage(db, "intel", "done", {"not_targeted": ["ip:198.51.100.9"]})      # a shared platform's address, which intel never asks about
    assert rows(db, shared=["198.51.100.9"])["kev"]["state"] == "none" and rows(db)["kev"]["state"] == "partial"
    stage(db, "new_certs", "done", {"not_listed": 9, "left_out": {"acme.com": [False, "2026-11-01"]}, "recent": []})      # only old issuers' were cut
    assert rows(db)["issuers"]["state"] == "none"


@pytest.mark.parametrize("tool, area, title, row", [
    ("internetdb", "exposure", "RDP exposed on port 3389", "risky_services"), ("naabu", "exposure", "Redis exposed on port 6379 (confirmed, not in Shodan's data)", "risky_services"),
    ("agent-probe", "exposure", "MCP server lists its tools without authentication (3 tools)", "open_agents"), ("bbot:nuclei", "web", "SQL injection", "web_flaws"),
    ("bbot:lightfuzz", "web", "Possible injection", "web_flaws"), ("bbot:badsecrets", "web", "Known secret", "web_flaws"), ("bbot:git", "web", "Exposed .git", "web_files"),
    ("bbot:gitdumper", "web", "Git repository", "web_files"), ("testssl", "tls", "TLS (heartbleed): VULNERABLE", "tls_flaws"), ("api-docs", "web", "GraphQL console", "web_flaws"),
    ("dnsreaper", "exposure", "Possible subdomain takeover (x, confirmed)", "takeover"),
])
def test_a_serious_finding_is_on_the_list(db, tool, area, title, row):
    fmod.record(db, "s", area, "high", title, "www.acme.com", tool, "e")
    assert [k for k, r in rows(db).items() if r["items"] and not k.startswith("path_")] == [row]


def test_damaged_confidence_breaks_nothing():
    assert of_finding(finding("intel-cve", area="vulns", stored="certain"))[0] is None
    p = {"likelihood": "observed", "steps": [{"evidence": {"finding_id": 1}}]}
    assert of_path(p, {1: finding("dns-email", stored="certain")})[0] == "confirmed"


def test_the_agent_probe_says_what_it_saw():
    assert "session" in of_finding(finding("agent-probe", "MCP server accepts unauthenticated sessions"))[1]
    assert "tools" in of_finding(finding("agent-probe", "MCP server lists its tools without authentication (2 tools)"))[1]


def test_a_source_that_never_answered_failed(db):
    stage(db, "new_certs", "skipped", {"reason": "crt.sh didn't answer"})
    stage(db, "registration", "skipped", {"reason": "no registry gave an expiry date for these domains"})
    got = rows(db)
    assert got["issuers"]["state"] == got["domain_loss"]["state"] == "failed"


def test_a_threat_on_several_hosts_is_one_threat_with_its_confidence(db):
    fmod.record(db, "s", "vulns", "high", "Known-exploited vulnerability for x: CVE-2024-0001", ["a.acme.com", "b.acme.com"], "intel-cve", "e",
                kev=True, cves=["CVE-2024-0001"], confidence="probable")
    r = rows(db)
    (item,) = r["kev"]["items"]
    assert (item["hosts"], item["confidence"], r["kev"]["count"], r["kev"]["severity"]) == (2, "probable", 1, "high") and item["why"]
    assert r["other_cves"]["items"] == r["likely_exploited"]["items"] == []
    (path,) = r["path_breach"]["items"]
    assert path["confidence"] == "probable" and path["path"] and path["finding"] is None      # the model calls it observed


def test_a_new_issuer_is_listed_and_an_old_one_isnt(db):
    c = {"domain": "acme.com", "serial": "1", "logged": "2026-11-20T00:00:00"}
    stage(db, "new_certs", "done", {"recent": [{**c, "issuer": "New CA", "issuer_since": "2026-11-20T00:00:00"}, {**c, "issuer": "Old CA", "issuer_since": "2020-01-01T00:00:00"}]})
    (item,) = rows(db)["issuers"]["items"]
    assert "New CA" in item["text"] and item["confidence"] == "probable"


def test_a_scenario_that_broke_isnt_a_clean_result(db, monkeypatch):
    def broken(*a):
        raise ValueError
    monkeypatch.setattr(attackpaths, "SCENARIOS", [broken])
    assert rows(db)["path_ddos"]["state"] == "partial"


def test_no_source_here_can_move_a_score(db):
    """Display only: nothing that scores a finding may read these rules."""
    for module in (risk, fmod):
        code = Path(module.__file__).read_text()
        assert "of_finding" not in code and "import confidence" not in code


def test_the_cve_card_counts_cves_only(db):
    """#563: its list is of the vulnerabilities area."""
    fmod.record(db, "s", "exposure", "high", "Public S3 bucket is listable: x", "acme.com", "buckets", "e", confidence="confirmed")
    fmod.record(db, "s", "vulns", "high", "CVE", "acme.com", "intel-cve", "e", confidence="confirmed")
    m = compute_overview(db, "s")["vuln_matrix"]
    assert m["act_now"] == 1 and sum(map(sum, (r.values() for r in m["matrix"].values()))) == 1


def test_all_levels_are_known():
    assert {lv for lv, _ in BY_TOOL.values()} | {lv for by in STORED_BY_LEVEL.values() for lv in by} <= set(CONFIDENCES)
    assert json.dumps(STORED)
