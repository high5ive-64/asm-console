"""#326: a target's own addresses against the published ARTEX lists. Nothing is sent, so nothing is mocked but the date."""
import asyncio
import ipaddress
import json
from datetime import date
from types import SimpleNamespace

import pytest

from asm import findings as fmod, report_refs, runner as rmod
from asm.db import DB, migrate
from asm.graph import build_graph, co_hosting
from asm.risk import exposure_points, score_finding
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import attacker_ips as ai
from asm.scan_view.grouping import finding_keys, tags_for
from asm.scan_view.model import coverage_gaps
from asm.stages import STAGES

TALOS, SERVER, WISP = "92.255.57.95", "91.92.240.238", "199.19.95.66"
LAST_DAY = date(2027, 2, 11)


@pytest.fixture
def run(tmp_path, monkeypatch):
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-12-01', ?)", str(tmp_path))
    db.close()

    def go(assets, extra=(), today=date(2026, 12, 22)):
        monkeypatch.setattr(ai, "_today", lambda: today)
        db = DB(db_path)
        db.run("DELETE FROM assets")
        for host, ips, cdn in assets:
            db.run("INSERT INTO assets (scan_id, host, ips, cdn) VALUES ('s1', ?, ?, ?)", host, json.dumps(ips), cdn)
        db.close()

        def file(rel):
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            return p
        c = SimpleNamespace(scan_id="s1", run_dir=tmp_path, runner=rmod.Runner(db_path, "s1", tmp_path, []), db=lambda: DB(db_path), file=file,
                            options={"extra_ips": list(extra)})
        try:
            summary = asyncio.run(ai.st_attacker_ips(c))
        finally:
            db = DB(db_path)
            rows = [dict(r) for r in db.all("SELECT * FROM findings WHERE source_tool = 'attacker-ips' ORDER BY title")]
            hosts = fmod.hosts_by_finding(db, "s1")
            db.close()
        return summary, [{**r, "hosts": hosts[r["id"]]} for r in rows]
    return go


def test_the_shipped_lists_are_public_addresses_with_a_source_and_date():
    lists = ai.load_lists()
    assert [x["published"] for x in lists] == ["2026-11-13", "2026-11-13"] and all(x["url"].startswith("https://") for x in lists)
    addresses = [ip for x in lists for ips in x["addresses"].values() for ip in ips]
    assert len(addresses) > 2500 and all(ipaddress.ip_address(ip).is_global for ip in addresses)
    # the FBI calls these three transient VPN addresses, relevant for two days in October
    assert not {"187.15.88.186", "187.15.90.217", "187.15.89.186"} & set(addresses)


def test_a_match_is_one_high_unconfirmed_finding_with_every_host(run):
    summary, rows = run([("a.acme.com", [TALOS, "93.184.216.10"], 0), ("b.acme.com", [TALOS], 0), ("c.acme.com", ["93.184.216.11"], 0)])
    assert summary == {"ips_checked": 3, "listed": 1, "lists_expire": "2027-02-11"}
    [f] = rows
    assert f["hosts"] == ["a.acme.com", "b.acme.com"] and (f["severity"], f["confidence"]) == ("high", "unconfirmed")
    assert f["title"] == f"IP address on a published attacker list (ARTEX server): {TALOS}"
    assert TALOS in f["evidence_ref"] and "Cisco Talos" in f["evidence_ref"] and "2026-11-13" in f["evidence_ref"]


def test_the_fbi_context_is_used_where_there_is_one_and_a_rerun_replaces(run):
    hosts = [("a.acme.com", [WISP], 0), ("b.acme.com", [SERVER], 0)]
    _, first = run(hosts)
    _, again = run(hosts)
    assert len(first) == len(again) == 2 and [f["fingerprint"] for f in first] == [f["fingerprint"] for f in again]
    assert any("WISP" in f["title"] and "FBI" in f["evidence_ref"] for f in first)
    assert run([("a.acme.com", ["93.184.216.10"], 0)])[1] == []


def test_pasted_addresses_are_checked_and_cdn_edges_are_not(run):
    summary, rows = run([("cdn.acme.com", [TALOS], 1), ("a.acme.com", ["10.0.0.1", "93.184.216.10"], 0)], extra=[SERVER])
    assert summary["ips_checked"] == 2 and rows[0]["hosts"] == [SERVER] and len(rows) == 1


def test_an_ipv6_or_odd_address_is_not_an_error(run):
    assert run([("a.acme.com", ["2606:4700::1111", "nonsense", "93.184.216.10"], 0)])[0]["listed"] == 0


def test_the_lists_stop_being_used_after_ninety_days(run, tmp_path):
    assert len(run([("a.acme.com", [TALOS], 0)], today=LAST_DAY)[1]) == 1
    with pytest.raises(StageSkip, match="expired on 2027-02-11"):
        run([("a.acme.com", [TALOS], 0)], today=date(2027, 2, 12))
    db = DB(tmp_path / "asm.db")            # a re-run after expiry looked at nothing, so it must not close what was found
    assert db.one("SELECT COUNT(*) AS n FROM findings WHERE source_tool = 'attacker-ips'")["n"] == 1
    db.close()


def test_a_verdict_on_one_address_never_covers_another(run):
    """A false positive carries to the next scan by its keys: a host that moves to a different listed address must not match."""
    [old] = run([("a.acme.com", [TALOS], 0)])[1]
    [new] = run([("a.acme.com", [SERVER], 0)])[1]
    assert not set(finding_keys(old)) & set(finding_keys(new))


def test_a_match_has_the_tag_its_rating_reason_counts():
    f = {"source_tool": "attacker-ips", "severity": "high", "area": "intel", "title": "x", "kev": 0, "epss": None}
    assert tags_for(f) == ["attacker_list"]


def test_no_addresses_is_a_skip_not_an_all_clear(run):
    with pytest.raises(StageSkip, match="no public IPs"):
        run([("cdn.acme.com", [TALOS], 1)])


def test_the_coverage_card_says_the_lists_expired():
    row = lambda reason: {"attacker_ips": {"status": "skipped", "summary": json.dumps({"reason": reason})}}
    assert coverage_gaps(row("the published lists expired on 2027-02-11")) == ["published attacker addresses (the lists shipped with this version have expired)"]
    assert coverage_gaps(row("no public IPs known yet")) == [] == coverage_gaps(row("turned off in options"))


def test_the_stage_sends_nothing_and_is_on_by_default():
    s = next(x for x in STAGES if x.key == "attacker_ips")
    assert (s.traffic, s.default, s.active_switch) == ("none", True, "")


@pytest.mark.parametrize("criticality", ["standard", "low"])
def test_a_match_scores_at_least_high_and_never_critical_by_itself(criticality):
    f = {"severity": "high", "source_tool": "attacker-ips", "confidence": "unconfirmed", "cves": []}
    ep, er = exposure_points(is_live=True, risky_ports=False, is_agent=False, takeover=False, no_tls=False)
    out = score_finding(severity="high", exploit=fmod.exploit_tag(f), exposure_pts=ep, exposure_reasons=er, criticality=criticality,
                        age_days=0, floor=fmod.p0_floor(f))
    assert (out["score"], out["band"]) == (45, "high")                  # 30 + 5 = 35 without the floor
    assert fmod.p0_floor({**f, "status": "false_positive"}) is None


def test_the_finding_has_its_own_guidance_and_technique():
    g = report_refs.guidance_for("IP address on a published attacker list (ARTEX server)", "intel", "attacker-ips")
    assert g["attack"] == ["T1584.004"] and "reassigned" in g["what"] and report_refs.ATTACK["T1584.004"][0] == "Compromise Infrastructure: Server"


@pytest.mark.parametrize("order", [(1, 0), (0, 1)])
def test_an_ip_shared_with_a_cdn_host_stays_shared_in_the_graph(tmp_path, order):
    """#296: the host read last used to decide."""
    migrate(tmp_path / "asm.db")
    db = DB(tmp_path / "asm.db")
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'completed', '2026-12-01', '')")
    for i, cdn in enumerate(order):
        db.run("INSERT INTO assets (scan_id, host, ips, cdn) VALUES ('s1', ?, '[\"93.184.216.10\"]', ?)", f"h{i}.acme.com", cdn)
    g = build_graph(db, "s1")
    db.close()
    assert g.nodes["ip:93.184.216.10"].attrs["shared"] is True and co_hosting(g) == []
