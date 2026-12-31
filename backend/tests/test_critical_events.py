"""Issue #36 (webhook half): one well-formed event per new critical finding, to an opt-in events webhook."""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from asm import findings, notifier


def _seed(authed, tools):  # noqa: F811
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    db = state.db()
    try:
        ids = {
            "crit": findings.record(db, sid, "vulns", "critical", "PAN-OS RCE: CVE-2024-3400", "vpn.acme.com", "intel-cve",
                                    kev=True, epss=0.95, cvss=10.0),
            "crit_fp": findings.record(db, sid, "vulns", "critical", "Looks bad, isn't", "www.acme.com", "test-tool"),
            "high": findings.record(db, sid, "vulns", "high", "Old TLS", "www.acme.com", "test-tool"),
        }
    finally:
        db.close()
    client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [ids["crit_fp"]], "status": "false_positive", "reason": "version"}, headers=h)
    return client, h, sid, ids


def _db():
    from asm.app import state
    return state.db()


def test_first_scan_emits_every_open_critical(authed, tools):  # noqa: F811
    client, h, sid, ids = _seed(authed, tools)
    db = _db()
    try:
        events = notifier.critical_events(db, sid)
    finally:
        db.close()
    assert [e["finding"]["id"] for e in events] == [ids["crit"]]      # not the false positive, not the high
    e = events[0]
    assert (e["type"], e["version"], e["id"]) == ("finding.critical.new", 1, f"{sid}:{ids['crit']}")
    assert e["scan"] == {"id": sid, "root_domain": "acme.com"}
    f = e["finding"]
    assert f["cves"] == ["CVE-2024-3400"] and f["kev"] is True and f["cvss"] == 10.0 and f["exploit"] == "act_now"
    assert f["hosts"] == ["vpn.acme.com"] and f["area"] == "vulns" and e["occurred_at"]
    json.dumps(e)   # serialisable as-is


class _View:
    def __init__(self, open_, new):
        self.scan = {"id": "cur", "root_domain": "acme.com", "finished_at": "2026-12-10T00:00:00+00:00"}
        self.open = open_
        self._new = new

    def changes(self, prev):
        return {"findings": {"new": self._new}}


def _f(i, sev, title, host):
    return {"id": i, "severity": sev, "title": title, "area": "vulns", "host": host, "source_tool": "t", "cves": [], "kev": False}


def test_a_rescan_emits_only_criticals_the_previous_scan_lacked(monkeypatch):
    old = _f(1, "critical", "Known critical", "a.acme.com")
    new = _f(2, "critical", "Fresh critical", "b.acme.com")
    cur = _View([old, new, _f(3, "high", "Fresh high", "c.acme.com")],
                new=[{"area": "vulns", "severity": "critical", "title": "Fresh critical", "host": "b.acme.com"},
                     {"area": "vulns", "severity": "high", "title": "Fresh high", "host": "c.acme.com"}])
    monkeypatch.setattr(notifier, "previous_scan", lambda db, scan: "prev")
    monkeypatch.setattr(notifier.ScanView, "load", lambda db, sid: cur if sid == "cur" else _View([], []))
    assert [e["finding"]["id"] for e in notifier.critical_events(None, "cur")] == [2]


def test_events_are_capped_and_say_so(monkeypatch):
    sent = []
    monkeypatch.setattr(notifier, "critical_events", lambda db, sid: [
        {"finding": {"host": f"h{i}", "title": "t"}, "scan": {"root_domain": "acme.com"}} for i in range(notifier.MAX_EVENTS + 5)])
    monkeypatch.setattr(notifier, "_post", lambda url, payload: sent.append(payload))
    status = notifier.notify_critical_events(None, "cur", "https://hooks.example/x")
    assert len(sent) == notifier.MAX_EVENTS and "5 more not sent" in status
    assert sent[0]["text"].startswith("*Outsider ASM* — new critical on `h0`")


def test_no_criticals_sends_nothing(monkeypatch):
    monkeypatch.setattr(notifier, "critical_events", lambda db, sid: [])
    monkeypatch.setattr(notifier, "_post", lambda url, payload: pytest.fail("posted"))
    assert notifier.notify_critical_events(None, "cur", "https://hooks.example/x") is None


@pytest.fixture
def receiver():
    """A local webhook receiver on 127.0.0.1 that records each JSON body."""
    got = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(204)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", got
    srv.shutdown()
    srv.server_close()


class _Runner:
    def __init__(self):
        self.events = []

    def event(self, stage, msg, level="info"):
        self.events.append(msg)


def test_scan_completion_sends_events_only_when_the_secret_is_set(authed, tools, receiver):  # noqa: F811
    from asm.app import state
    from asm.scan_run.run import _maybe_notify
    client, h, sid, ids = _seed(authed, tools)
    url, got = receiver
    runner = _Runner()
    asyncio.run(_maybe_notify(state, sid, runner))
    assert got == []                                            # nothing configured: nothing sent
    client.put("/api/secrets/notify_events_webhook", json={"value": url + "/events"}, headers=h)
    asyncio.run(_maybe_notify(state, sid, runner))
    assert [p for p, _ in got] == ["/events"] and got[0][1]["event"]["finding"]["id"] == ids["crit"]
    assert any("1 new-critical event" in m for m in runner.events)


def test_a_failing_summary_webhook_does_not_stop_the_events(authed, tools, receiver):  # noqa: F811
    from asm.app import state
    from asm.scan_run.run import _maybe_notify
    client, h, sid, ids = _seed(authed, tools)
    url, got = receiver
    client.put("/api/secrets/notify_webhook", json={"value": "http://127.0.0.1:9/summary"}, headers=h)   # nothing listens
    client.put("/api/secrets/notify_events_webhook", json={"value": url + "/events"}, headers=h)
    runner = _Runner()
    asyncio.run(_maybe_notify(state, sid, runner))
    assert [p for p, _ in got] == ["/events"]
    assert any(m.startswith("Notification skipped") for m in runner.events)
