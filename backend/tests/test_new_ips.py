"""New public addresses and management ports between two scans (#329), and what the webhook says about them."""
import json

import pytest

from asm import notifier
from asm.db import DB, migrate
from asm.scan_view import ScanView


@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    yield d
    d.close()


AWS, AZURE = ({"cloud": c, "cloud_all": c} for c in ("aws", "azure"))


def scan(db, sid, assets):
    """assets: (host, ips, ports, extra columns)."""
    day = {"a": "01", "b": "02"}[sid]
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
           sid, f"2026-{day}-01T00:00:00+00:00", f"2026-{day}-01T01:00:00+00:00")
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    for host, ips, ports, *more in assets:
        x = more[0] if more else {}
        db.run("INSERT INTO assets (scan_id, host, ips, ports, cdn, third_party, edge) VALUES (?,?,?,?,?,?,?)", sid, host,
               json.dumps(ips), json.dumps(ports), x.get("cdn", 0), x.get("third_party", 0), json.dumps({k: x[k] for k in ("cloud", "cloud_all") if k in x}))


def changes(db, old, new):
    scan(db, "a", old)
    scan(db, "b", new)
    return ScanView.load(db, "b").changes(ScanView.load(db, "a"))


def test_a_new_address_is_listed_with_its_hosts_and_sends_the_webhook(db):
    ch = changes(db, [("www.acme.com", ["198.51.100.1"], [])],
                 [("www.acme.com", ["198.51.100.1"], []), ("198.51.100.9", ["198.51.100.9"], [])])
    assert ch["ips"] == {"added": [{"ip": "198.51.100.9", "hosts": ["198.51.100.9"], "moved": False}], "removed": []}
    assert "1 new public IP address, 0 no longer seen." in ch["headline"]
    s = notifier._summary(db, "b")
    assert s["new_ips"] == ["198.51.100.9"] and "New public IP address(es): 198.51.100.9" in notifier._text(s)


def test_a_host_moving_within_one_cloud_is_listed_but_sends_nothing(db):
    """A load balancer changes address all the time."""
    ch = changes(db, [("app.acme.com", ["198.51.100.1"], [], AWS)], [("app.acme.com", ["198.51.100.2"], [], AWS)])
    assert ch["ips"] == {"added": [{"ip": "198.51.100.2", "hosts": ["app.acme.com"], "moved": True}], "removed": ["198.51.100.1"]}
    assert notifier._summary(db, "b") is None


@pytest.mark.parametrize("before,after", [(AWS, AZURE), ({}, {}), (AWS, {})])
def test_a_move_to_another_provider_or_an_unknown_one_does_send(db, before, after):
    changes(db, [("app.acme.com", ["198.51.100.1"], [], before)], [("app.acme.com", ["198.51.100.2"], [], after)])
    assert notifier._summary(db, "b")["new_ips"] == ["198.51.100.2"]


@pytest.mark.parametrize("flag", ["cdn", "third_party"])
def test_a_providers_address_is_never_yours(db, flag):
    """Not even when one of your own hosts is on it too, or when it was a provider's in the older scan."""
    ch = changes(db, [("www.acme.com", ["198.51.100.1"], []), ("old.acme.com", ["198.51.100.3"], [], {flag: 1})],
                 [("www.acme.com", ["198.51.100.1", "198.51.100.2"], []), ("shop.acme.com", ["198.51.100.2"], [], {flag: 1}),
                  ("old.acme.com", ["198.51.100.3"], [])])
    assert ch["ips"] == {"added": [], "removed": []}


def test_the_first_address_outside_a_cdn_is_new(db):
    """The older scan had only CDN addresses: an origin server that shows up now is exactly what to report."""
    ch = changes(db, [("www.acme.com", ["104.16.0.1"], [], {"cdn": 1})],
                 [("www.acme.com", ["104.16.0.1"], [], {"cdn": 1}), ("dev.acme.com", ["198.51.100.7"], [])])
    assert [x["ip"] for x in ch["ips"]["added"]] == ["198.51.100.7"] and notifier._summary(db, "b")["new_ips"] == ["198.51.100.7"]


@pytest.mark.parametrize("after", [(["198.51.100.1", "203.0.113.5"], {"cloud": "aws"}),    # one address in the cloud, the new one not
                                   (["198.51.100.1", "198.51.100.2"], AWS)])               # added next to the old one: nothing moved
def test_an_address_added_to_a_cloud_host_sends(db, after):
    ips, edge = after
    changes(db, [("app.acme.com", ["198.51.100.1"], [], AWS)], [("app.acme.com", ips, [], edge)])
    assert notifier._summary(db, "b")["new_ips"] == ips[1:]


def test_an_older_scan_with_no_addresses_makes_nothing_new(db):
    """It didn't resolve anything (a failed or unselected stage), so every address would look new."""
    assert changes(db, [("www.acme.com", [], [])], [("www.acme.com", ["198.51.100.1"], [])])["ips"] == {"added": [], "removed": []}


def test_a_newer_scan_with_no_addresses_makes_nothing_gone(db):
    assert changes(db, [("www.acme.com", ["198.51.100.1"], [])], [("www.acme.com", [], [])])["ips"] == {"added": [], "removed": []}


def test_management_ports_are_named(db):
    ch = changes(db, [("www.acme.com", ["198.51.100.1"], [443])], [("www.acme.com", ["198.51.100.1"], [443, 3389, 8080])])
    assert ch["ports"]["management"] == [{"host": "www.acme.com", "port": 3389, "service": "RDP"}]
    assert "2 ports newly open, 0 closed. Management ports among them: RDP." in ch["headline"]
    text = notifier._text(notifier._summary(db, "b"))
    assert "Management port(s) newly open: www.acme.com:3389 (RDP)" in text and "2 newly opened port(s)." in text
