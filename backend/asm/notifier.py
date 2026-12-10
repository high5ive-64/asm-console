"""Best-effort outbound notification when a scan completes: a summary of new exposure POSTed to a
configured webhook (Slack / Teams / generic JSON). The webhook URL is an operator-set secret
(notify_webhook); nothing is sent unless it's configured and something material changed: a worse overall
status, new high/critical findings, new live hosts or newly opened ports. Improvements are silent, and a
first scan is sent only when its status is worse than GREEN or it has high/critical findings."""
from __future__ import annotations

import json
import urllib.request

from .db import DB
from .scan_view import ScanView, _previous_scan

_RANK = {"green": 0, "amber": 1, "red": 2}   # same order scan_view derives the headline status in


def _summary(db: DB, sid: str) -> dict | None:
    """A change summary for a completed scan, or None when there's nothing worth sending."""
    cur = ScanView.load(db, sid)
    if cur is None:
        return None
    root = cur.scan.get("root_domain") or sid
    ov = cur.overview
    prev_id = _previous_scan(db, cur.scan)
    if prev_id:
        prev = ScanView.load(db, prev_id)
        if prev is None:
            return None
        ch = cur.changes(prev)
        new_f = ch["findings"]["new"]
        hi = [f for f in new_f if f["severity"] in ("critical", "high")]
        new_live = ch["live"]["added"]
        opened = ch["ports"]["opened"]
        rag = ch["rag"]
        worse = _RANK.get(rag["after"], 0) > _RANK.get(rag["before"], 0)
        if not (hi or new_live or opened or worse):
            return None
        return {"root": root, "rag": ov["rag"], "first": False, "new_high": len(hi),
                "new_findings": len(new_f), "new_live": new_live, "opened_ports": opened,
                "lines": ch.get("headline") or []}
    sev = ov.get("severity", {})
    new_high = sev.get("critical", 0) + sev.get("high", 0)
    if _RANK.get(ov["rag"], 0) == 0 and not new_high:
        return None   # a clean first scan is silent
    return {"root": root, "rag": ov["rag"], "first": True,
            "new_high": new_high,
            "new_findings": sum(sev.values()), "new_live": [], "opened_ports": [], "lines": []}


def _text(s: dict) -> str:
    head = f"*Outsider ASM* — scan of `{s['root']}` complete · status {s['rag'].upper()}"
    if s["first"]:
        return f"{head}\n{s['new_findings']} findings ({s['new_high']} high/critical) on the first scan."
    parts = [head, f"{s['new_high']} new high/critical finding(s), {s['new_findings']} new total."]
    if s["new_live"]:
        extra = " …" if len(s["new_live"]) > 10 else ""
        parts.append("New live host(s): " + ", ".join(s["new_live"][:10]) + extra)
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
