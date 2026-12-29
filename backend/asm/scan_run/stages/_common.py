"""Shared stage utilities: the small host/JSON/HTTP/IP helpers several stages use.

Canonical home for `_under`, `_http_code`, `_load_json_any`, `_own_ips` and `_extra_ips`,
moved out of the old `extras.py` module, which the scan_run extraction deleted.
"""
from __future__ import annotations

import asyncio
import json
import re
import urllib.error
import urllib.parse
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import NamedTuple

from ..context import Ctx
from ..intake import _upsert_asset, _valid_web_url
from ...domains import is_third_party
from ...runner import StageCancelled, StageFailed
from ...scope import in_scope, is_public_ip


def _under(host: str, roots: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == r or host.endswith("." + r) for r in roots)


def plain_name(host: str) -> bool:
    """Only the characters a DNS name uses. Resolvers drop or convert others, such as a soft hyphen, so another spelling of an
    excluded host would pass in_scope() and still reach it."""
    return bool(re.fullmatch(r"[a-z0-9_.-]+", host)) and ".." not in host


def redirects_from(c: Ctx, url: str) -> Callable[[str], bool]:
    """The hosts a fetch of `url` may be redirected to, for http_page(follow=…): its own, and any in-scope host that isn't
    excluded or DNS-only."""
    own = urllib.parse.urlsplit(url).hostname

    def follow(h: str) -> bool:
        h = h.rstrip(".")
        return h == own or (plain_name(h) and bool(in_scope([h], c.roots, c.exclusions))
                            and h not in c.dns_hosts and c.late_hosts.get(h, {}) is not None)    # None: its lookup failed
    return follow


async def settle_late_hosts(c: Ctx, found: Iterable[str] = ()) -> None:
    """Discovery decides which hosts run on someone else's servers, so a host found since (in `found`, or already an asset)
    never got that check. Look each one up in DNS once per run: one hosted by a third party joins the DNS-only hosts, and so
    does an asset whose lookup fails, for this run. run_scan calls this before every stage that sends requests to hosts.

    The hosts in the confirmed scope are looked up again too, since one can have moved to someone else's servers since (#395). A failed
    lookup changes nothing for them: discovery already judged them. A root is a domain you named yourself, so it stays."""
    async with c.late_lock:         # stages run side by side: none may read the list half done
        db = c.db()
        try:
            assets = {r["host"]: r["third_party"] for r in db.all("SELECT host, third_party FROM assets WHERE scan_id = ?", c.scan_id)}
        finally:
            db.close()
        late = set(in_scope({*assets, *found}, c.roots, c.exclusions)) - {*c.light_hosts, *c.dns_hosts, *c.roots, *c.late_hosts}
        confirmed = set() if c.scope_rechecked else set(c.light_hosts) - set(c.roots)
        sem = asyncio.Semaphore(8)
        answers: dict[str, dict] = {}

        async def look_up(host: str) -> None:
            async with sem:
                await c.runner.wait_while_paused()
                if c.runner.cancelled:
                    raise StageCancelled()
                try:
                    got = await c.providers.resolve(host) or {"cname": [], "ips": []}       # None: no such name
                except Exception:  # noqa: BLE001 - a name DNS can't even ask about, such as one with an empty label
                    got = {"cname": [], "ips": [], "error": "lookup failed"}
            answers[host] = got

        await asyncio.gather(*(look_up(h) for h in sorted(late | confirmed)))
        moved: list[str] = []
        dns_only: list[str] = []
        settled: dict[str, dict | None] = {}
        db = c.db()
        try:
            with db.tx():
                for h, got in sorted(answers.items()):
                    hosted = bool(assets.get(h)) or any(is_third_party(t, c.settings.third_party_providers) for t in got["cname"])
                    if h in confirmed and not hosted:
                        continue
                    if hosted:
                        _upsert_asset(db, c.scan_id, h, third_party=True, ips=[ip for ip in got["ips"] if is_public_ip(ip)])
                    if hosted or (h in assets and not got["ips"]):
                        dns_only.append(h)
                    if h in confirmed:
                        moved.append(h)
                        continue
                    settled[h] = None if got.get("error") else got
        finally:
            db.close()
        c.dns_hosts += dns_only             # only once the assets are saved: a stage that fails before this leaves the next one to look again
        c.late_hosts.update(settled)
        c.moved_hosts += moved
        if moved:
            c.light_hosts[:] = [h for h in c.light_hosts if h not in moved]
            c.runner.event(None, f"On someone else's servers, so this run gives them only DNS and takeover checks: {', '.join(moved[:50])}"
                           + (f" and {len(moved) - 50} more" if len(moved) > 50 else ""), "warn")
        c.scope_rechecked = True
        kept = sum(1 for h, got in answers.items() if h in confirmed and got.get("error"))
        if kept:
            c.runner.event(None, f"{kept} host{'s' if kept != 1 else ''} in the scope couldn't be looked up in DNS, so this run can't tell "
                           "whether they moved to someone else's servers. It treats them as before", "warn")
        failed = sum(1 for h, got in answers.items() if h in late and got.get("error"))
        if failed:
            c.runner.event(None, f"{failed} host{'s' if failed != 1 else ''} found during the scan couldn't be looked up in DNS, "
                           "so this run treats them as DNS-only", "warn")


def own_address(host: str, web_url: str) -> str:
    """The host's own origin: the stored address gives the scheme and port only, never the name (#312)."""
    if not _valid_web_url(web_url):
        return f"https://{host}"
    p = urllib.parse.urlsplit(web_url)
    try:
        port = p.port if p.hostname == host else None
    except ValueError:
        port = None
    return f"{p.scheme}://{host}" + (f":{port}" if port else "")


class OwnWeb(NamedTuple):
    live: list[tuple[str, str]]       # (host, its own address), by name
    hosted: set[str]                  # on someone else's server
    unresolved: set[str]              # found mid-scan, and their DNS lookup gave nothing
    cnames: list[tuple[str, str]]     # every alias known, for the caller's own use

    def left_out(self) -> str:
        return f" ({len(self.hosted)} hosted by a third party, {len(self.unresolved)} not resolving)" if self.hosted or self.unresolved else ""


def own_web_hosts(c: Ctx) -> OwnWeb:
    """The live in-scope web hosts on your own servers: the only ones a stage may send more than an ordinary visit."""
    db = c.db()
    try:
        rows = db.all("SELECT host, web_url FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL", c.scan_id)
        cnames = [(r["host"], str(r["value"]).lower().rstrip(".")) for r in
                  db.all("SELECT host, value FROM dns_records WHERE scan_id = ? AND rtype = 'CNAME' ORDER BY host", c.scan_id)]
    finally:
        db.close()
    for host, got in c.late_hosts.items():       # the DNS stage only covers the hosts the scan started with
        cnames.extend((host, target) for target in (got or {"cname": []})["cname"])
    names = set(in_scope([r["host"] for r in rows], c.roots, c.exclusions))
    unresolved = {h for h in names & set(c.dns_hosts) if h in c.late_hosts and not (c.late_hosts[h] or {}).get("ips")}
    third = c.settings.third_party_providers
    hosted = (names & set(c.dns_hosts)) - unresolved       # a host's DNS can also have changed since discovery
    hosted |= {h for h, target in cnames if h in names and is_third_party(target, third) and not is_third_party(h, third)}
    live = sorted((r["host"], own_address(r["host"], r["web_url"])) for r in rows if r["host"] in names - hosted - unresolved)
    return OwnWeb(live, hosted, unresolved, cnames)


def _http_code(exc: Exception) -> int | None:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code
    m = re.search(r"HTTP Error (\d{3})", str(exc))
    return int(m.group(1)) if m else None


def _load_json_any(path: Path):
    """JSON document or JSON lines. Raises StageFailed if the tool wrote something and none of it can be read: that is not a clean result (#340)."""
    if not path.exists():
        return []
    text = path.read_text(errors="replace").strip()
    if not text:
        return []
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        out = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith(("{", "[")):
                try:
                    out.append(json.loads(line))
                except (ValueError, RecursionError):
                    pass
        if not out:
            raise StageFailed(f"{path.name} could not be read") from None
        return out


def _shared_ips(c: Ctx) -> set[str]:
    """What the ports stage classed as shared third-party platforms."""
    f = c.run_dir / "services" / "shared_ips.json"
    return set(json.loads(f.read_text() or "[]")) if f.exists() else set()


def _own_ips(c: Ctx) -> dict[str, list[str]]:
    """Public IPs that are yours: not CDN edges, not shared third-party platforms."""
    db = c.db()
    try:
        rows = db.all("SELECT host, ips, cdn, third_party FROM assets WHERE scan_id = ?", c.scan_id)
    finally:
        db.close()
    shared = _shared_ips(c)
    out: dict[str, list[str]] = {}
    for r in rows:
        if r["cdn"] or r["third_party"] or r["host"] in c.dns_hosts:
            continue
        for ip in json.loads(r["ips"]):
            if is_public_ip(ip) and ip not in shared:
                out.setdefault(ip, []).append(r["host"])
    for ip in _extra_ips(c):
        out.setdefault(ip, [])
    return out


def _extra_ips(c: Ctx) -> list[str]:
    ips = [ip for ip in c.options.get("extra_ips", []) if is_public_ip(ip)]
    f = c.run_dir / "cloud" / "cloudlist_ips.txt"
    if f.exists():
        ips += [ip for ip in f.read_text().split() if is_public_ip(ip)]
    return sorted(set(ips))


def _earlier(c: Ctx, tool: str) -> list:
    """One row per finding and host for what `tool` has reported on this target, in this scan or an earlier one (#467)."""
    db = c.db()
    try:
        return db.all("SELECT f.id, f.scan_id, f.evidence_ref, f.title, f.cpe, fh.host, a.web_url FROM findings f JOIN scans s ON s.id = f.scan_id "
                      "JOIN finding_hosts fh ON fh.finding_id = f.id LEFT JOIN assets a ON a.scan_id = s.id AND a.host = fh.host "
                      "JOIN scans now ON now.id = ? AND s.root_domain = now.root_domain AND s.rowid <= now.rowid WHERE f.source_tool = ?",
                      c.scan_id, tool)
    finally:
        db.close()


def _addresses(c: Ctx) -> dict[str, list[str]]:
    """host -> its addresses, for every host this scan has."""
    db = c.db()
    try:
        return {r["host"]: json.loads(r["ips"]) for r in db.all("SELECT host, ips FROM assets WHERE scan_id = ?", c.scan_id)}
    finally:
        db.close()
