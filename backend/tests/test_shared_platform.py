"""#511: Shodan can name one address after you in one scan and after your hosting provider in the next."""
import asyncio
import json

import pytest

from asm.scan_run.stages import intel, ports
from asm.scan_view.age import checked, unvisited
from test_not_targeted import earlier, web_ctx as base_ctx

IP = "93.184.216.34"
HOST = "www.acme.com"
YOURS, THEIRS = "acme.com", "93-184-216-34.ip.example-cloud.net"


def web_ctx(tmp_path):
    c = base_ctx(tmp_path)
    db = c.db()
    db.run("UPDATE assets SET ips = ?", json.dumps([IP]))      # the fixture's address isn't a public one
    db.close()
    return c


def scan(c, monkeypatch, name):
    async def smap(c, stage, ips, tag):
        c.results[f"smap_names_{tag}"] = {IP: name}
        return {IP: [6379]}
    monkeypatch.setattr(ports, "_smap", smap)
    return asyncio.run(ports.st_ports(c))


def read(f, stage, summary):
    return checked(f, {stage: "done", "ports": "done"}, unvisited({stage: {"summary": json.dumps(summary)}}))


@pytest.mark.parametrize("named_before", [True, False])
def test_an_address_once_named_yours_stays_yours(tmp_path, monkeypatch, named_before):
    c = web_ctx(tmp_path)
    earlier(c, "internetdb", f"{IP}:6379", HOST, ips=[IP])
    if named_before:
        db = c.db()
        db.run("INSERT INTO stages (scan_id, stage_key, status, summary) VALUES ('s0', 'ports', 'done', ?)",
               json.dumps({"yours_by_name": [IP]}))
        db.close()
    summary = scan(c, monkeypatch, THEIRS)
    assert summary["risky_services"] == int(named_before)
    assert summary["shared_platform_ips"] == int(not named_before)
    assert summary.get("yours_by_name", []) == ([IP] if named_before else [])


def test_your_name_is_recorded(tmp_path, monkeypatch):
    assert scan(web_ctx(tmp_path), monkeypatch, YOURS)["yours_by_name"] == [IP]


def test_a_shared_address_leaves_its_earlier_ports_unchecked(tmp_path, monkeypatch):
    c = web_ctx(tmp_path)
    f = earlier(c, "internetdb", f"{IP}:6379", HOST, ips=[IP])
    assert not read(f, "ports", scan(c, monkeypatch, THEIRS))
    assert read(f, "ports", scan(c, monkeypatch, YOURS))


def test_a_shared_address_leaves_its_earlier_cves_unchecked(tmp_path, monkeypatch):
    c = web_ctx(tmp_path)
    c.state.cfg.data_dir = tmp_path
    f = earlier(c, "intel-cve", IP, HOST, ips=[IP])
    c.file("services/shared_ips.json").write_text(json.dumps([IP]))
    c.file("tech/cpes.json").write_text("{}")      # so the stage runs with no address of yours
    summary = asyncio.run(intel.st_intel(c))
    assert not read(f, "intel", summary)
