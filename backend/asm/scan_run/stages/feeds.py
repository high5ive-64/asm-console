"""Exposure feeds: LeakIX and Netlas (free keys)."""
from __future__ import annotations

import asyncio
import json
import urllib.parse
from typing import Any

from ..context import Ctx, StageSkip
from ..intake import _clear, _finding
from ._common import _http_code, _under


LEAK_SEV = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}


def leakix_evidence(address: str) -> str:
    return f"{address} (what leaked isn't stored; look it up on LeakIX)".strip()


def _d(x) -> dict:
    return x if isinstance(x, dict) else {}


def _stored_leakix(ev: dict) -> dict:
    """What's kept of a LeakIX event: where, what kind and how bad. Its summary, headers, credentials and samples are the
    leaked content itself, so only named fields survive (#294)."""
    out = {k: ev[k] for k in ("event_type", "event_source", "ip", "host", "port", "protocol", "transport", "time") if k in ev}
    leak, software = _d(ev.get("leak")), _d(_d(ev.get("service")).get("software"))
    if leak:
        out["leak"] = {k: leak[k] for k in ("type", "severity", "stage") if k in leak}
        out["leak"]["dataset"] = {k: v for k, v in _d(leak.get("dataset")).items() if isinstance(v, (int, float))}
    if software:
        out["service"] = {"software": {k: software[k] for k in ("name", "version") if k in software}}
    return out


def _stored_netlas(item: dict) -> dict:
    """Netlas returns the whole page or banner, which can hold a password or key: keep where it was and its CVEs (#303)."""
    x = _d(item.get("data"))
    out = {k: x[k] for k in ("host", "ip", "port", "protocol") if isinstance(x.get(k), (str, int))}
    cves = x.get("cve")
    names = [cv.get("name") if isinstance(cv, dict) else cv for cv in cves] if isinstance(cves, list) else []
    return {"data": {**out, "cve": [{"name": n} for n in names if isinstance(n, str)]}}


def stored_feeds(raw: dict) -> dict:
    """The version of the feeds' replies that is written to disk."""
    out: dict = {}
    for key, data in raw.items():
        if not key.startswith("leakix:"):
            items = _d(data).get("items")
            out[key] = {"items": [_stored_netlas(it) for it in items if isinstance(it, dict)] if isinstance(items, list) else []}
            continue
        out[key] = {k: [_stored_leakix(ev) for ev in _d(data).get(k) or _d(data).get(k.lower()) or [] if isinstance(ev, dict)] for k in ("Services", "Leaks")}
    return out


async def st_feeds(c: Ctx) -> dict:
    leakix, netlas = c.secrets.get("leakix"), c.secrets.get("netlas")
    if not leakix and not netlas:
        raise StageSkip("no LeakIX or Netlas key saved (both have free tiers)")
    counts: dict[str, Any] = {"leakix_leaks": 0, "leakix_services": 0, "netlas_records": 0, "netlas_requests": 0, "hosts_not_in_scope": 0, "unanswered": 0}
    unknown: dict[str, set[str]] = {}
    db = c.db()
    try:
        _clear(db, c.scan_id, "leakix")
        _clear(db, c.scan_id, "netlas")
    finally:
        db.close()
    raw: dict[str, object] = {}
    if leakix:
        for d in c.roots:
            if not (leakix := c.secrets.get("leakix")):       # removed since the last request (#464)
                c.left_out("feeds", "root domains in the LeakIX lookup (the key was removed)")
                break
            try:
                data = await c.providers.http_json(f"https://leakix.net/domain/{urllib.parse.quote(d)}",
                                                   headers={"api-key": leakix, "Accept": "application/json"}, timeout=60) or {}
            except Exception as exc:
                code = _http_code(exc)
                if code == 404:
                    data = {}
                else:
                    counts["unanswered"] += 1      # LeakIX alone reports leaks, so only its silence hides one
                    c.runner.event("feeds", f"LeakIX {d}: {exc}" + (" (daily free quota used up?)" if code == 429 else ""), "warn")
                    continue
            raw[f"leakix:{d}"] = data
            services = (data.get("Services") or data.get("services") or []) if isinstance(data, dict) else []
            leaks = (data.get("Leaks") or data.get("leaks") or []) if isinstance(data, dict) else []
            counts["leakix_services"] += len(services)
            db = c.db()
            try:
                with db.tx():
                    for ev in services + leaks:
                        host = str(ev.get("host") or "").lower().rstrip(".")
                        if host and _under(host, c.roots) and host not in c.all_hosts:
                            unknown.setdefault(host, set()).add("LeakIX")
                    for ev in leaks:
                        host = str(ev.get("host") or ev.get("ip") or d).lower()
                        if host not in c.all_hosts and not _under(host, c.roots) and host != str(ev.get("ip")):
                            continue
                        leak = ev.get("leak") or {}
                        sev = LEAK_SEV.get(str(leak.get("severity") or "").lower(), "medium")
                        counts["leakix_leaks"] += 1
                        _finding(db, c.scan_id, "exposure", sev,
                                 f"LeakIX reports an exposed {ev.get('event_source') or 'service'} ({leak.get('type') or 'leak'})",
                                 host, "leakix", leakix_evidence(f"{ev.get('ip', '')}:{ev.get('port', '')}"), efile="intel/feeds_raw.json")
            finally:
                db.close()
            await asyncio.sleep(1.5)
    netlas_cves: dict[str, list[str]] = {}
    removed = "Netlas lookups (the key was removed)"
    had_netlas, netlas = netlas, c.secrets.get("netlas")      # LeakIX above takes a while (#464)
    if had_netlas and not netlas:
        c.left_out("feeds", removed)
    if netlas:
        budget = int(c.options.get("netlas_max_requests", 5))
        more = False
        for d in c.roots:
            for page in range(budget):
                if counts["netlas_requests"] >= budget:
                    more = True
                    break
                if not (netlas := c.secrets.get("netlas")):
                    c.left_out("feeds", removed)
                    break
                q = urllib.parse.quote(f"host:*.{d} OR host:{d}")
                try:
                    data = await c.providers.http_json(f"https://app.netlas.io/api/responses/?q={q}&start={page * 20}",
                                                       headers={"X-API-Key": netlas}, timeout=60) or {}
                except Exception as exc:
                    code = _http_code(exc)
                    counts["netlas_unanswered"] = counts.get("netlas_unanswered", 0) + 1
                    c.runner.event("feeds", f"Netlas: {exc}" + (" (daily free quota used up?)" if code in (402, 429) else ""), "warn")
                    break
                counts["netlas_requests"] += 1
                items = data.get("items") or []
                raw[f"netlas:{d}:{page}"] = data
                for it in items:
                    x = it.get("data") or {}
                    counts["netlas_records"] += 1
                    host, ip = str(x.get("host") or "").lower(), str(x.get("ip") or "")
                    if host and _under(host, c.roots) and host not in c.all_hosts:
                        unknown.setdefault(host, set()).add("Netlas")
                    for cv in x.get("cve") or []:
                        name = cv.get("name") if isinstance(cv, dict) else cv
                        if ip and name:
                            netlas_cves.setdefault(ip, []).append(str(name))
                if len(items) < 20:
                    break
                await asyncio.sleep(1.0)
            else:                       # the last page allowed was a full one
                more = True
        if more:
            c.left_out("feeds", "Netlas results that may be past its request limit")
    c.file("intel/netlas_cves.json").write_text(json.dumps({k: sorted(set(v)) for k, v in netlas_cves.items()}, indent=2))
    c.file("intel/feeds_raw.json").write_text(json.dumps(stored_feeds(raw), indent=1, default=str)[:20_000_000])
    db = c.db()
    try:
        with db.tx():
            for h, srcs in sorted(unknown.items())[:300]:
                _finding(db, c.scan_id, "surface", "low", "Host seen by exposure feeds but not in scan scope", h,
                         "leakix" if "LeakIX" in srcs else "netlas", ", ".join(sorted(srcs)), efile="intel/feeds_raw.json")
    finally:
        db.close()
    counts["hosts_not_in_scope"] = len(unknown)
    if not (leakix and netlas):
        counts["no_key"] = [n for n, k in (("LeakIX", leakix), ("Netlas", netlas)) if not k]
    return counts
