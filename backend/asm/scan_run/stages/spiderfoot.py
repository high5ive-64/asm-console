"""SpiderFoot sidecar: passive use case unless the scan options choose another, which counts as active traffic."""
from __future__ import annotations

import asyncio
import json
import time
import urllib.parse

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


async def st_spiderfoot(c: Ctx) -> dict:
    base = c.settings.spiderfoot_url.rstrip("/")
    hdr = {"Accept": "application/json"}
    try:
        await c.providers.http_json(f"{base}/ping", headers=hdr, timeout=10)
    except Exception as exc:
        raise StageSkip(f"SpiderFoot sidecar not reachable at {base} ({type(exc).__name__}). "
                        "Start it with: docker compose --profile spiderfoot up -d")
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
        if pending:
            await asyncio.sleep(30)
    if pending:
        c.runner.event("spiderfoot", f"{len(pending)} SpiderFoot scan(s) still running at the time limit; importing what's there.", "warn")
    events = await c.providers.http_json(f"{base}/scanexportjsonmulti?ids={','.join(ids)}", headers=hdr, timeout=120) or []
    c.file("spiderfoot/events.json").write_text(json.dumps(events, indent=1)[:50_000_000])
    new_hosts, counts = set(), {"events": len(events), "new_hosts": 0, "findings": 0}
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "spiderfoot")
            done = set()
            for e in events:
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
                    host = str(e.get("source_data") or "")[:200] if _under(str(e.get("source_data") or "x.invalid"), c.roots) else None
                    _finding(db, c.scan_id, "intel", sev, f"SpiderFoot: {title}", host, "spiderfoot", data[:300], efile="spiderfoot/events.json")
                    counts["findings"] += 1
            for h in sorted(new_hosts)[:300]:
                _finding(db, c.scan_id, "surface", "low", "Host found by SpiderFoot but not in scan scope", h, "spiderfoot", efile="spiderfoot/events.json")
    finally:
        db.close()
    counts["new_hosts"] = len(new_hosts)
    return counts
