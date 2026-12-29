"""An IP Shodan now names after someone else is not looked at, so what was found on it before is not fixed."""
import asyncio
import json

import pytest

from asm.scan_run.stages import intel, port_check, ports
from test_intel_gaps import CVE, IP, run
from test_not_targeted import earlier, now, reads_resolved, web_ctx


@pytest.mark.parametrize("shared,resolved", [(False, True), (True, False)])
def test_address_cves_are_not_resolved_while_the_address_is_judged_shared(tmp_path, monkeypatch, shared, resolved):
    if shared:
        monkeypatch.setattr(intel, "shared_ips", lambda c: {IP})
        monkeypatch.setattr(intel, "_own_ips", lambda c: {"93.184.216.35": []})
    _, f, summary, _ = run(tmp_path, monkeypatch, ("open", f"{IP}: {CVE}", None), lambda u: {})
    assert reads_resolved(f, "intel", summary) is resolved


@pytest.mark.parametrize("name,resolved", [("www.acme.com", True), ("li1.members.linode.com", False)])
def test_port_findings_are_not_resolved_while_the_address_is_judged_shared(tmp_path, monkeypatch, name, resolved):
    async def smap(c, stage, ips, tag):
        c.results[f"smap_names_{tag}"] = {IP: name}
        return {IP: [443]}

    async def censys(c, ips):
        return {}, {"censys_unasked": []}
    monkeypatch.setattr(ports, "_smap", smap)
    monkeypatch.setattr(ports._censys, "lookup", censys)
    c = web_ctx(tmp_path)
    now(c, "www.acme.com", ips=[IP])
    f = earlier(c, "internetdb", f"{IP}:3389", "www.acme.com", ips=[IP])
    summary = asyncio.run(ports.st_ports(c))
    assert reads_resolved(f, "ports", summary) is resolved


@pytest.mark.parametrize("ref,shared,resolved", [(f"{IP}:3389", False, True), (f"{IP}:3389", True, False), (f"{IP}: 22, 3389", True, False)])
def test_confirmed_port_findings_are_not_resolved_on_a_shared_address(tmp_path, ref, shared, resolved):
    c = web_ctx(tmp_path)
    f = earlier(c, "naabu", ref, "www.acme.com", ips=[IP])
    summary = {"not_targeted": [f"ip:{IP}"]} if shared else {}
    assert reads_resolved(f, "port_check", summary) is resolved


def test_the_port_check_lists_shared_addresses_as_not_looked_at(tmp_path, monkeypatch):
    async def run(*a, **k):
        return 0
    monkeypatch.setattr(port_check, "_own_ips", lambda c: {"93.184.216.35": ["www.acme.com"]})
    c = web_ctx(tmp_path)
    c.runner.run = run
    c.file("services/shared_ips.json").write_text(json.dumps([IP]))
    assert asyncio.run(port_check.st_port_check(c))["not_targeted"] == [f"ip:{IP}"]
