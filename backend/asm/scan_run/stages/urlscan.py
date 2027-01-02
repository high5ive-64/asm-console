"""urlscan.io: pages already seen in the wild (search only)."""
from __future__ import annotations

import asyncio
import json
import re
import urllib.parse

from ..context import Ctx
from ..intake import _clear, _finding
from ._common import _http_code, _under


async def st_urlscan(c: Ctx) -> dict:
    counts = {"searches": 0, "pages_on_your_domains": 0, "hosts_not_in_scope": 0, "live_lookalikes": 0, "unanswered": 0}
    seen_hosts: set[str] = set()
    raw = {}

    async def search(q: str, size: int = 100) -> list[dict]:
        if counts["searches"] >= 60:
            c.left_out("urlscan", "searches past the urlscan.io request limit")
            return []
        key = c.secrets.get("urlscan")
        try:
            data = await c.providers.http_json(f"https://urlscan.io/api/v1/search/?q={urllib.parse.quote(q)}&size={size}",
                                               headers={"API-Key": key} if key else {}, timeout=60) or {}
        except Exception as exc:
            code = _http_code(exc)
            counts["unanswered"] += 1
            c.runner.event("urlscan", f"urlscan search '{q}': {exc}" + (" (rate limit; a free key raises it)" if code == 429 else ""),
                           "warn")
            return []
        finally:
            counts["searches"] += 1
            await asyncio.sleep(1.0 if key else 2.5)
        raw[q] = data
        return data.get("results") or []

    for d in c.roots:
        for r in await search(f"page.domain:{d}"):
            h = str((r.get("page") or {}).get("domain") or "").lower()
            counts["pages_on_your_domains"] += 1
            if h and _under(h, c.roots):
                seen_hosts.add(h)
    db = c.db()
    try:
        look = []
        for r in db.all("SELECT title, host, source_tool FROM findings WHERE scan_id = ? AND area = 'brand'", c.scan_id):
            m = re.search(r": (\S+)$", r["title"])
            if m and m.group(1) not in look:
                look.append(m.group(1))
    finally:
        db.close()
    hits = []
    for dom in c.first("urlscan", look, 40, "lookalike domains in the urlscan.io lookup"):
        res = await search(f"page.domain:{dom}", size=5)
        if res:
            r0 = res[0]
            hits.append((dom, str((r0.get("task") or {}).get("time") or "")[:10], r0.get("result") or "",
                         str((r0.get("page") or {}).get("title") or "")[:80]))
    outside = sorted(seen_hosts - c.all_hosts)
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "urlscan")
            for h in outside[:300]:
                _finding(db, c.scan_id, "surface", "low", "Host seen on urlscan.io but not in scan scope", h, "urlscan", efile="urlscan/search.json")
            for dom, when, link, title in hits:
                counts["live_lookalikes"] += 1
                _finding(db, c.scan_id, "brand", "medium", f"Lookalike domain has pages on urlscan.io: {dom}", dom, "urlscan",
                         f"last seen {when}" + (f" · '{title}'" if title else "") + (f" · {link.replace('/api/v1/result/', '/result/')}"
                                                                                       if link else ""), efile="urlscan/search.json")
    finally:
        db.close()
    counts["hosts_not_in_scope"] = len(outside)
    c.file("urlscan/search.json").write_text(json.dumps(raw, indent=1)[:10_000_000])
    return counts
