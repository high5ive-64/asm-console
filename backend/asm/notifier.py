"""Best-effort outbound notification when a scan completes: a summary of new exposure POSTed to a
configured webhook (Slack / Teams / generic JSON). The webhook URL is an operator-set secret
(notify_webhook); nothing is sent unless it's configured and something material changed: a worse overall
status, new high/critical findings, new live hosts, new public IP addresses, a certificate from an issuer not used before or newly opened ports. Improvements are silent, and a
first scan is sent only when its status is worse than GREEN or it has high/critical findings.

Separately, an events webhook (notify_events_webhook, opt-in) gets one machine-readable event per *new*
critical finding (#36): `finding.critical.new`, schema version 1, documented in the README. "New" means not
in the target's previous scan (every open critical, on a first scan). At most MAX_EVENTS per scan."""
from __future__ import annotations

import json
import urllib.request
from html import escape

from .db import DB, now
from .findings import exploit_tag
from .scan_view import ScanView, look_back, previous_scan

EVENT_TYPE = "finding.critical.new"
EVENT_VERSION = 1
MAX_EVENTS = 20       # a first scan of a large estate shouldn't flood the receiver; the summary still counts them all

_RANK = {"green": 0, "amber": 1, "red": 2}   # same order scan_view derives the headline status in


def _summary(db: DB, sid: str) -> dict | None:
    """A change summary for a completed scan, or None when there's nothing worth sending."""
    cur = ScanView.load(db, sid)
    if cur is None:
        return None
    root = cur.scan.get("root_domain") or sid
    ov = cur.overview
    new_hosts = len(db.all("SELECT 1 FROM new_hosts WHERE scan_id = ? AND decision IS NULL", sid))
    prev_id = previous_scan(db, cur.scan)
    if prev_id:
        prev = ScanView.load(db, prev_id)
        if prev is None:
            return None
        ch = cur.changes(prev, past=look_back(db, cur.scan, prev.scan))
        new_f = ch["findings"]["new"]
        hi = [f for f in new_f if f["severity"] in ("critical", "high")]
        new_live = ch["live"]["added"]
        opened = ch["ports"]["opened"]
        new_ips = [x["ip"] for x in ch["ips"]["added"] if not x["moved"]]
        new_issuers = [{"issuer": x["issuer"], "domain": x["domain"], "names": x["names"]} for x in ch["certs"] if x["new_issuer"]]
        rag = ch["rag"]
        worse = _RANK.get(rag["after"], 0) > _RANK.get(rag["before"], 0)
        if not (hi or new_live or new_ips or new_issuers or new_hosts or opened or worse):
            return None
        return {"root": root, "rag": ov["rag"], "first": False, "new_high": len(hi),
                "new_findings": len(new_f), "new_live": new_live, "opened_ports": opened,
                "new_ips": new_ips, "new_issuers": new_issuers, "new_hosts": new_hosts, "management_ports": ch["ports"]["management"],
                "lines": ch.get("headline") or []}
    sev = ov.get("severity", {})
    new_high = sev.get("critical", 0) + sev.get("high", 0)
    if _RANK.get(ov["rag"], 0) == 0 and not new_high and not new_hosts:
        return None   # a clean first scan is silent
    return {"root": root, "rag": ov["rag"], "first": True,
            "new_high": new_high,
            "new_findings": sum(sev.values()), "new_live": [], "opened_ports": [],
            "new_ips": [], "new_issuers": [], "new_hosts": new_hosts, "management_ports": [], "lines": []}


def _text(s: dict) -> str:
    head = f"*Outsider ASM* — scan of `{s['root']}` complete · status {s['rag'].upper()}"
    waiting = [f"{s['new_hosts']} new host{'s' if s['new_hosts'] != 1 else ''} waiting for your decision."] if s["new_hosts"] else []
    if s["first"]:
        return "\n".join([head, f"{s['new_findings']} findings ({s['new_high']} high/critical) on the first scan.", *waiting])
    parts = [head, f"{s['new_high']} new high/critical finding(s), {s['new_findings']} new total."]
    if s["new_live"]:
        extra = " …" if len(s["new_live"]) > 10 else ""
        parts.append("New live host(s): " + ", ".join(s["new_live"][:10]) + extra)
    parts.extend(waiting)
    if s["new_ips"]:
        parts.append("New public IP address(es): " + ", ".join(s["new_ips"][:10]) + (" …" if len(s["new_ips"]) > 10 else ""))
    if s["new_issuers"]:
        parts.append("Certificate from an issuer not seen before: " + ", ".join(f"{x['names'][0]} ({escape(x['issuer'], quote=False)})" for x in s["new_issuers"][:10])
                     + (" …" if len(s["new_issuers"]) > 10 else ""))
    if s["management_ports"]:
        parts.append("Management port(s) newly open: " + ", ".join(f"{m['host']}:{m['port']} ({m['service']})" for m in s["management_ports"][:10])
                     + (" …" if len(s["management_ports"]) > 10 else ""))
    if s["opened_ports"]:
        parts.append(f"{len(s['opened_ports'])} newly opened port(s).")
    for line in s["lines"][:4]:
        parts.append("• " + line)
    return "\n".join(parts)


def _post(url: str, payload: dict, timeout: int = 10) -> None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json", "User-Agent": "outsider-asm"})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # operator-configured endpoint, POST only
        r.read(2048)


def notify_scan_complete(db: DB, sid: str, webhook: str) -> str | None:
    """POST a completion summary to the webhook. Returns a short status, or None if nothing was sent.
    Raises on transport errors so the caller can log them."""
    s = _summary(db, sid)
    if s is None:
        return None
    _post(webhook, {"text": _text(s), "summary": s})
    return f"{s['new_high']} high/critical " + ("(first scan)" if s["first"] else "new")


def _event(scan: dict, f: dict) -> dict:
    return {
        "type": EVENT_TYPE, "version": EVENT_VERSION, "id": f"{scan['id']}:{f['id']}",
        "occurred_at": scan.get("finished_at") or now(),
        "scan": {"id": scan["id"], "root_domain": scan.get("root_domain")},
        "finding": {"id": f["id"], "title": f["title"], "severity": f["severity"], "area": f["area"], "host": f["host"],
                    "hosts": f.get("hosts") or ([f["host"]] if f["host"] else []), "source_tool": f["source_tool"],
                    "cves": f.get("cves") or [], "kev": bool(f.get("kev")), "epss": f.get("epss"), "cvss": f.get("cvss"),
                    "exploit": exploit_tag(f), "first_seen": f.get("first_seen")},
    }


def critical_events(db: DB, sid: str) -> list[dict]:
    """One event per open critical finding that the target's previous scan didn't have (all of them, on a first scan)."""
    cur = ScanView.load(db, sid)
    if cur is None:
        return []
    crit = [f for f in cur.open if f["severity"] == "critical"]
    prev_id = previous_scan(db, cur.scan)
    if prev_id:
        prev = ScanView.load(db, prev_id)
        if prev is None:
            return []
        new = {(r["area"], r["title"], r["host"]) for r in cur.changes(prev)["findings"]["new"] if r["severity"] == "critical"}
        crit = [f for f in crit if (f["area"], f["title"], f["host"]) in new]
    return [_event(cur.scan, f) for f in crit]


def notify_critical_events(db: DB, sid: str, webhook: str) -> str | None:
    """POST each new critical's event (up to MAX_EVENTS). Returns a short status, or None if there were none.
    Raises on a transport error, so the caller can log it; events after a failure are not sent."""
    events = critical_events(db, sid)
    for e in events[:MAX_EVENTS]:
        f = e["finding"]
        _post(webhook, {"text": f"*Outsider ASM* — new critical on `{f['host'] or e['scan']['root_domain']}`: {f['title']}", "event": e})
    if not events:
        return None
    more = f" ({len(events) - MAX_EVENTS} more not sent)" if len(events) > MAX_EVENTS else ""
    return f"{min(len(events), MAX_EVENTS)} new-critical event(s){more}"
