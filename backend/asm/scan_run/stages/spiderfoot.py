"""SpiderFoot sidecar: passive use case unless the scan options choose another, which counts as active traffic."""
from __future__ import annotations

import asyncio
import json
import re
import time
import urllib.parse

from ...leaked_secrets import hide_all
from ..context import Ctx, StageSkip
from ...runner import StageFailed
from ..intake import _clear, _finding
from ._common import _under


SF_HOST_TYPES = {"INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "DOMAIN_NAME", "CO_HOSTED_SITE"}


SF_FINDING_TYPES = {
    "LEAKSITE_CONTENT": ("medium", "Content mentioning you on a leak/paste site"),
    "LEAKSITE_URL": ("medium", "Your data referenced on a leak/paste site"),
    "EMAILADDR_COMPROMISED": ("medium", "Compromised email address"),
    "PASSWORD_COMPROMISED": ("high", "Compromised password reported"),
    "MALICIOUS_INTERNET_NAME": ("high", "Host flagged as malicious by a threat feed"),
    "MALICIOUS_IPADDR": ("high", "IP flagged as malicious by a threat feed"),
    "BLACKLISTED_INTERNET_NAME": ("medium", "Host on a blocklist"),
    "BLACKLISTED_IPADDR": ("medium", "IP on a blocklist"),
    "CLOUD_STORAGE_BUCKET_OPEN": ("high", "Open cloud storage bucket"),
    "PUBLIC_CODE_REPO": ("info", "Public code repository"),
    "SIMILARDOMAIN": ("low", "Similar domain"),
}
SF_SECRET_TYPES = {"PASSWORD_COMPROMISED", "LEAKSITE_CONTENT"}      # the event's data is the leaked content itself
SF_PLACE_TYPES = {"EMAILADDR", "IP_ADDRESS", "IPV6_ADDRESS"}         # not used by the scan, but they say where a leak was seen
HOST_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
NOT_STORED = "[not stored]"
WITHHELD = "What leaked isn't stored; open the scan in SpiderFoot to see it."


def stored_events(events: list) -> list[dict]:
    """The version of SpiderFoot's export that is written to disk. Only types that can't hold a secret keep their data:
    SpiderFoot has about 170 types and several (raw API replies, page content, cookies, hashes) can hold a secret (#294).
    source_data repeats another event's data, so it stays only if it is the scan target or matches an event that keeps its own."""
    events = [e for e in events if isinstance(e, dict)]
    kept_types = (SF_HOST_TYPES | SF_PLACE_TYPES | set(SF_FINDING_TYPES)) - SF_SECRET_TYPES
    kind = lambda e: str(e.get("event_type") or e.get("type") or "")      # noqa: E731
    known = {str(e.get("data")) for e in events if kind(e) in kept_types} | {str(e.get("scan_target")) for e in events}
    out = []
    for e in events:
        e = {k: e[k] for k in ("event_type", "type", "module", "data", "source_data", "false_positive", "last_seen", "scan_target") if k in e}
        if kind(e) not in kept_types:
            e["data"] = NOT_STORED
        if str(e.get("source_data")) not in known:
            e["source_data"] = NOT_STORED
        out.append(hide_all(e))
    return out


def _secret_evidence(stored: dict) -> str:
    about = str(stored.get("source_data") or "")[:200]
    return f"Reported by {stored.get('module') or 'SpiderFoot'}{f' for {about}' if about and about != NOT_STORED else ''}. {WITHHELD}"


async def st_spiderfoot(c: Ctx) -> dict:
    base = c.settings.spiderfoot_url.rstrip("/")
    hdr = {"Accept": "application/json"}
    try:
        await c.providers.http_json(f"{base}/ping", headers=hdr, timeout=10)
    except Exception as exc:
        raise StageSkip(f"SpiderFoot sidecar not reachable at {base} ({type(exc).__name__}). "
                        "Start it with: docker compose --profile spiderfoot up -d") from exc
    usecase = c.options.get("spiderfoot_usecase", "passive")
    if usecase not in ("passive", "footprint", "investigate", "all"):
        usecase = "passive"
    if usecase != "passive":
        c.runner.event("spiderfoot", f"SpiderFoot use case is '{usecase}', not passive: some modules will contact your hosts "
                                     "directly (and 'all' includes port scanning and brute-force modules).", "warn")
    ids = []
    for d in c.roots:
        form = urllib.parse.urlencode({"scanname": f"outsider-{c.scan_id}-{d}", "scantarget": d, "usecase": usecase,
                                       "modulelist": "", "typelist": ""}).encode()
        res = await c.providers.http_json(f"{base}/startscan", data=form,
                                          headers=hdr | {"Content-Type": "application/x-www-form-urlencoded"}, timeout=60)
        if not (isinstance(res, list) and len(res) > 1 and str(res[0]).upper() == "SUCCESS"):
            raise StageFailed(f"SpiderFoot refused the scan for {d}: {str(res)[:200]}")
        ids.append(str(res[1]))
        c.runner.event("spiderfoot", f"SpiderFoot {usecase} scan started for {d} (id {res[1]}).")
    deadline = time.monotonic() + c.timeout("spiderfoot", 120) - 120
    pending = set(ids)
    broke = 0
    while pending and time.monotonic() < deadline:
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            for sid in pending:
                try:
                    await c.providers.http_json(f"{base}/stopscan?id={sid}", headers=hdr, timeout=20)
                except Exception:
                    pass
            raise StageFailed("cancelled")
        for sid in list(pending):
            try:
                st = await c.providers.http_json(f"{base}/scanstatus?id={sid}", headers=hdr, timeout=20)
                status = str(st[5]).upper() if isinstance(st, list) and len(st) > 5 else ""
            except Exception:
                status = ""
            if status in ("FINISHED", "ABORTED", "ERROR-FAILED"):
                pending.discard(sid)
                broke += status != "FINISHED"
        if pending:
            await asyncio.sleep(30)
    if pending:
        c.runner.event("spiderfoot", f"{len(pending)} SpiderFoot scan(s) still running at the time limit; importing what's there.", "warn")
    events = await c.providers.http_json(f"{base}/scanexportjsonmulti?ids={','.join(ids)}", headers=hdr, timeout=120) or []
    events = [e for e in events if isinstance(e, dict)]
    stored = stored_events(events)
    c.file("spiderfoot/events.json").write_text(json.dumps(stored, indent=1)[:50_000_000])
    new_hosts, counts = set(), {"events": len(events), "new_hosts": 0, "findings": 0, "unanswered": broke + len(pending)}
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "spiderfoot")
            done = set()
            for e, kept in zip(events, stored, strict=True):
                et, data = str(e.get("event_type") or e.get("type") or ""), str(e.get("data") or "")
                if e.get("false_positive"):
                    continue
                if et in SF_HOST_TYPES:
                    h = data.lower().rstrip(".")
                    if _under(h, c.roots) and h not in c.all_hosts:
                        new_hosts.add(h)
                elif et in SF_FINDING_TYPES and (et, data) not in done and len(done) < 500:
                    done.add((et, data))
                    sev, title = SF_FINDING_TYPES[et]
                    src = str(kept.get("source_data") or "").lower()
                    host = src if HOST_RE.fullmatch(src) and _under(src, c.roots) else None
                    _finding(db, c.scan_id, "intel", sev, f"SpiderFoot: {title}", host, "spiderfoot",
                             _secret_evidence(kept) if et in SF_SECRET_TYPES else data[:300], efile="spiderfoot/events.json")
                    counts["findings"] += 1
            for h in sorted(new_hosts)[:300]:
                _finding(db, c.scan_id, "surface", "low", "Host found by SpiderFoot but not in scan scope", h, "spiderfoot", efile="spiderfoot/events.json")
    finally:
        db.close()
    counts["new_hosts"] = len(new_hosts)
    return counts
