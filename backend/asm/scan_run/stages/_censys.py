"""Censys host lookups with a personal access token (#406): what Censys already saw on your own public IPs.

BBOT's Censys modules can't do this: they need the API ID and secret Censys no longer issues, and call its retired API.
Only ports and software names are kept. Banners are not: they can hold a secret.
"""
from __future__ import annotations

import asyncio
import urllib.parse

from ...runner import StageCancelled
from ..context import Ctx
from ..intake import RISKY_PORTS
from . import registration

URL = "https://api.platform.censys.io/v3/global/asset/host/"
MAX_LOOKUPS = 5                   # a free account has 5 free actions a day, then 100 credits a month at one per lookup
MAX_BYTES = 16 * 1024 * 1024
TIMEOUT_S = 30
DEADLINE_S = 60
MAX_PORTS = 100                   # more than this is a host that answers on every port: the active port check mustn't inherit them all
REFUSED = {401: "it rejected the access token", 403: "the access token isn't allowed to look up hosts",
           429: "the account is out of credits or asking too fast"}


def _fetch(ip: str, token: str, ua: str) -> tuple[int | None, str]:
    return registration.get(URL + urllib.parse.quote(ip, safe=""), ua, MAX_BYTES, TIMEOUT_S, DEADLINE_S,
                            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.censys.api.v3.host.v1+json"})


def _dicts(value: object) -> list[dict]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def read(body: str) -> dict | None:
    """The open TCP ports and software names in a host reply; None if it isn't one, which must not pass for "nothing open"."""
    result = registration._object(body).get("result")
    host = result.get("resource") if isinstance(result, dict) else None
    if not isinstance(host, dict) or not isinstance(host.get("services"), list | None):
        return None
    ports, products = set(), set()
    for s in _dicts(host.get("services")):
        port = s.get("port")
        if type(port) is int and 0 < port < 65536 and str(s.get("transport_protocol")).lower() == "tcp":
            ports.add(port)
        for sw in _dicts(s.get("software")):
            words = [sw[k] for k in ("product", "version") if isinstance(sw.get(k), str)] if isinstance(sw.get("product"), str) else []
            products.add("".join(ch for ch in " ".join(words) if ch.isprintable()).strip()[:80])
    return {"ports": sorted(sorted(ports, key=lambda p: (p not in RISKY_PORTS, p))[:MAX_PORTS]), "products": sorted(products - {""})[:10]}


async def lookup(c: Ctx, ips: list[str]) -> tuple[dict[str, dict], dict]:
    """What Censys knows about each of your IPs, and the counts for the stage summary. `censys_unasked` lists the IPs it gave no
    answer about, so a comparison doesn't call what it reported there earlier fixed."""
    token = c.secrets.get("censys")
    if token and ":" in token:
        c.runner.event("ports", "Censys skipped: the saved key is an old API ID and secret. Save a personal access token in Settings.", "warn")
        token = None
    if not token:
        return {}, {"no_key": ["Censys"], "censys_unasked": ips}
    found: dict[str, dict] = {}
    asked: set[str] = set()
    # shortcut: with more IPs than lookups the same ones are asked about on every scan; rotate them if that matters
    todo = c.first("ports", ips, MAX_LOOKUPS, "public IPs in the Censys lookup")
    for i, ip in enumerate(todo):
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        token = c.secrets.get("censys") or ""
        if not token or ":" in token:       # removed or replaced since the last lookup (#464)
            c.left_out("ports", f"{len(todo) - i} public IPs in the Censys lookup (no usable token is saved any more)")
            break
        status, body = await asyncio.to_thread(_fetch, ip, token, c.settings.user_agent)     # one at a time: a free account's limit
        host = read(body) if status == 200 else None
        if host is None and status != 404:
            why = "it sent a reply this version can't read" if status == 200 else REFUSED.get(status or 0, f"HTTP {status}" if status else "no answer")
            c.runner.event("ports", f"Censys lookups stopped: {why}.", "warn")
            c.left_out("ports", f"{len(todo) - i} public IPs in the Censys lookup ({why})")
            break
        asked.add(ip)
        if host is not None:
            found[ip] = host
    return found, {"censys_lookups": len(asked), "censys_unasked": [ip for ip in ips if ip not in asked]}
