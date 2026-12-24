"""#324: BBOT's Microsoft tenant lookup asks mta-sts.<domain> for a file, so it runs in the scan, never in discovery."""
import asyncio
import json

import pytest

from asm.runner import StageCancelled, StageFailed
from asm.scan_run.stages import bbot_light as bl
from asm.tenants import entra_tenants
from test_late_hosts import FAILED, OWN, SAAS, make  # noqa: F401


def run_stage(c, monkeypatch, tenant=None):
    passes = {}

    async def bbot(c, name, hosts, modules, **kw):
        passes[name] = (hosts, modules)
        if name == "tenant" and tenant:
            raise tenant
        return c.run_dir / "bbot" / name / "output.json"
    monkeypatch.setattr(bl, "_bbot_pass", bbot)
    asyncio.run(bl.st_bbot_light(c))
    return passes


def test_the_scan_looks_up_each_root_domain_in_its_own_pass(make, monkeypatch):  # noqa: F811
    c = make({"mta-sts.acme.com": OWN, "mta-sts.acme.co.uk": None, "mta-sts.nsw.gov.au": OWN})
    c.roots = ["acme.com", "acme.co.uk", "nsw.gov.au"]
    passes = run_stage(c, monkeypatch)
    assert passes["tenant"] == (["acme.com", "acme.co.uk", "nsw.gov.au"], ["azure_tenant"])
    assert all("azure_tenant" not in mods for name, (_, mods) in passes.items() if name != "tenant")


@pytest.mark.parametrize("answer", [SAAS, FAILED, ValueError("x"), {"cname": [], "ips": ["8.8.4.4", "10.0.0.5"]}])
def test_a_policy_host_that_isnt_known_to_be_yours_is_left_alone(make, monkeypatch, answer):  # noqa: F811
    c = make({"mta-sts.acme.com": answer})
    assert "tenant" not in run_stage(c, monkeypatch)
    db = c.db()
    try:
        assert any("Microsoft tenant lookup skipped for acme.com" in r["message"] for r in db.all("SELECT message FROM events"))
        assert not db.all("SELECT host FROM assets")        # a guessed name is not a discovery
    finally:
        db.close()


@pytest.mark.parametrize("field", ["exclusions", "dns_hosts"])
def test_an_excluded_or_dns_only_policy_host_is_never_asked(make, monkeypatch, field):  # noqa: F811
    c = make({})
    getattr(c, field).append("mta-sts.acme.com")
    assert "tenant" not in run_stage(c, monkeypatch) and c.asked == []


@pytest.mark.parametrize("root", ["shop.acme.com", "acme.sch.uk", "vic.gov.au", "nsw.edu.au"])     # e.g. mta-sts.acme.com, mta-sts.sch.uk
def test_a_root_whose_parent_bbot_would_ask_is_skipped(make, monkeypatch, root):  # noqa: F811
    c = make({})
    c.roots = [root]
    assert "tenant" not in run_stage(c, monkeypatch) and c.asked == []


def test_a_listed_policy_host_with_a_private_address_is_left_alone(make, monkeypatch):  # noqa: F811
    c = make({"mta-sts.acme.com": {"cname": [], "ips": ["10.0.0.5"]}})
    c.light_hosts.append("mta-sts.acme.com")
    assert "tenant" not in run_stage(c, monkeypatch)


def test_re_reading_saved_output_sends_nothing(make, monkeypatch):  # noqa: F811
    c = make({})
    c.reuse_output = True
    assert "tenant" not in run_stage(c, monkeypatch) and c.asked == []


def test_a_failed_lookup_never_fails_the_stage_but_a_cancel_stops_it(make, monkeypatch):  # noqa: F811
    c = make({"mta-sts.acme.com": OWN})
    assert "tenant" in run_stage(c, monkeypatch, StageFailed("no"))
    with pytest.raises(StageCancelled):
        run_stage(c, monkeypatch, StageCancelled())


def test_the_card_reads_the_scan_pass_and_older_discovery_output(tmp_path):
    for folder, name in (("tenant", "new"), ("discovery_1", "old"), ("light", "other")):
        d = tmp_path / "bbot" / folder
        d.mkdir(parents=True)
        (d / "output.json").write_text(json.dumps({"type": "AZURE_TENANT", "data_json": {"tenant-names": [name], "domains": []}}))
    assert {t["names"][0] for t in entra_tenants(tmp_path)} == {"new", "old"}
