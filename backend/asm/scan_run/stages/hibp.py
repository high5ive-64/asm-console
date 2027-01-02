"""HIBP / XposedOrNot: breach exposure for your domains."""
from __future__ import annotations

import asyncio
import json
import urllib.parse

from ..context import Ctx
from ..intake import _finding
from ._common import _http_code


def _xon_breaches(obj) -> list:
    """Defensively pull the breach list out of an XposedOrNot response, whatever key it lands under."""
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for k in ("exposedBreaches", "breaches", "Breaches_Details", "data"):
            if isinstance(obj.get(k), list):
                return obj[k]
        m = obj.get("metrics")
        if isinstance(m, dict):
            for k in ("Breaches_Details", "breaches", "exposedBreaches"):
                if isinstance(m.get(k), list):
                    return m[k]
    return []


def _xon_name(b) -> str:
    if isinstance(b, dict):
        for k in ("breach", "breachID", "Name", "name", "title", "domain"):
            if b.get(k):
                return str(b[k])
    return "?"


async def st_hibp(c: Ctx) -> dict:
    """Breach exposure. Free by default via XposedOrNot (known breaches per domain, no key); richer
    per-domain account exposure with a free XposedOrNot domain key or a paid HIBP key. Best-effort —
    an unreachable provider warns and the scan carries on."""
    had_hibp, asked_hibp = bool(c.secrets.get("hibp")), False
    per: dict[str, dict] = {}
    catalog_total = 0
    exposed_total = 0
    unanswered = 0                   # a lookup that failed says nothing about breaches (#597)
    db = c.db()
    try:
        # (1) XposedOrNot breach catalogue per root domain — free, no key
        for d in c.roots:
            try:
                cat = await c.providers.http_json(
                    f"https://api.xposedornot.com/v1/breaches?domain={urllib.parse.quote(d)}", timeout=30)
            except Exception as exc:
                c.runner.event("hibp", f"XposedOrNot catalogue lookup failed for {d}: {exc}", "warn")
                cat = None
                unanswered += _http_code(exc) != 404         # 404: it knows of none
            bl = _xon_breaches(cat)
            per.setdefault(d, {})["known_breaches"] = len(bl)
            if bl:
                catalog_total += len(bl)
                names = ", ".join(_xon_name(b) for b in bl[:8])
                _finding(db, c.scan_id, "people", "info",
                         f"{len(bl)} known data breach{'es' if len(bl) != 1 else ''} associated with {d}"
                         + (f": {names}" if names else ""),
                         d, "xposedornot", "https://xposedornot.com/", efile="hibp/xposedornot.json")
            await asyncio.sleep(1)       # keep under the 2/sec cap
        # (2) XposedOrNot domain-breaches — the free, per-domain verified key (the domain comes from the key)
        if xon_key := c.secrets.get("xposedornot"):
            try:
                dom = await c.providers.http_json(
                    "https://api.xposedornot.com/v1/domain-breaches/",
                    headers={"x-api-key": xon_key, "Content-Length": "0"}, data=b"", timeout=60)
            except Exception as exc:
                c.runner.event("hibp", f"XposedOrNot domain-breaches failed: {exc} "
                                       "(key invalid, or the domain isn't verified yet?)", "warn")
                dom = None
                unanswered += 1
            bl = _xon_breaches(dom)
            m = dom.get("metrics") if isinstance(dom, dict) else {}
            summ = m.get("Domain_Summary") if isinstance(m, dict) else {}
            exposed = 0
            if isinstance(summ, dict):
                for k in ("total_breaches", "breaches", "exposed", "count"):
                    if isinstance(summ.get(k), int):
                        exposed = summ[k]
                        break
            exposed = exposed or len(bl)
            if exposed:
                exposed_total += exposed
                _finding(db, c.scan_id, "people", "medium",
                         f"{exposed} breach exposure{'s' if exposed != 1 else ''} reported for your verified domain (XposedOrNot)",
                         (c.roots[0] if c.roots else None), "xposedornot", "https://xposedornot.com/",
                         efile="hibp/xposedornot_domain.json")
            try:
                c.file("hibp/xposedornot_domain.json").write_text(json.dumps(dom, indent=2))
            except Exception:
                pass
        # (3) HIBP (paid) — kept unchanged for those who have it
        for d in c.roots:
            if not (hibp_key := c.secrets.get("hibp")):
                if had_hibp:
                    c.left_out("hibp", "root domains in the HIBP lookup (the key was removed)")
                break
            asked_hibp = True
            try:
                data = await c.providers.http_json(
                    f"https://haveibeenpwned.com/api/v3/breacheddomain/{urllib.parse.quote(d)}",
                    headers={"hibp-api-key": hibp_key}, timeout=60)
            except Exception as exc:
                msg = str(exc)
                if "404" in msg:
                    data = {}
                else:
                    unanswered += 1
                    c.runner.event("hibp", f"{d}: {msg} (domain not verified on your HIBP dashboard, or tier too small?)", "warn")
                    continue
            n = len(data or {})
            per.setdefault(d, {})["hibp_accounts"] = n
            exposed_total += n
            if n:
                _finding(db, c.scan_id, "people", "medium",
                         f"{n} staff email address{'es' if n != 1 else ''} appear in known breaches (HIBP)",
                         d, "hibp", efile="hibp/summary.json")
            await asyncio.sleep(2)
    finally:
        db.close()
    try:
        c.file("hibp/summary.json").write_text(json.dumps(per, indent=2))
    except Exception:
        pass
    sources = ["XposedOrNot"] + (["XposedOrNot domain key"] if xon_key else []) + (["HIBP"] if asked_hibp else [])
    return {"known_breaches": catalog_total, "exposed_accounts": exposed_total,
            "domains": len(per), "sources": sources, "unanswered": unanswered}
