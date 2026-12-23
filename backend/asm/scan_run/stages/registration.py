"""When does each root domain's own registration run out, and is it locked against transfer? (#387)

Asked over RDAP (RFC 9083): one request to IANA for its list of registries (RFC 9224), then one per root domain to the
registry itself, never to the domain's servers. Many country registries aren't on that list or leave out the expiry date;
those domains are listed as not checked, never as fine. Only a clear answer replaces an earlier finding.
"""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta

from ...runner import StageCancelled, StageFailed
from ...safe_http import pinned_opener, public_ip
from ...scope import in_scope
from ..context import Ctx, StageSkip
from ..intake import _clear, _finding
from ._common import plain_name

TOOL = "rdap"
IANA = "https://data.iana.org/rdap/dns.json"
MAX_DOMAINS = 50
MAX_BYTES = 1024 * 1024
TIMEOUT_S = 15
LAPSED = {"redemption period", "pending delete"}         # past expiry: only the last owner can still get it back, then nobody
LOCKS = {"client transfer prohibited", "server transfer prohibited", "transfer prohibited"}

_pause = 1.0                      # seconds between requests: registries limit how fast you may ask


def _now() -> datetime:
    return datetime.now(UTC)


def _fetch(url: str, ua: str) -> tuple[int | None, str]:
    """One GET at a pinned public address, no redirects: (status, body); (None, "") if there was no answer."""
    ip = public_ip(urllib.parse.urlsplit(url).hostname or "")
    if ip is None:
        return None, ""
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "application/rdap+json, application/json"})
    try:
        with pinned_opener(ip).open(req, timeout=TIMEOUT_S) as r:
            return r.getcode(), r.read(MAX_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, ""
    except Exception:  # noqa: BLE001 - any network failure just means "no answer"
        return None, ""


def _object(body: str) -> dict:
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _items(value: object) -> list:
    return value if isinstance(value, list) else []


def registries(body: str) -> dict[str, str]:
    """IANA's list as {suffix: base URL}, https only."""
    out: dict[str, str] = {}
    for service in _items(_object(body).get("services")):
        if not isinstance(service, list) or len(service) != 2:
            continue
        base = next((u for u in _items(service[1]) if isinstance(u, str) and u.startswith("https://")), None)
        if base:
            out.update({s.lower(): base.rstrip("/") + "/" for s in _items(service[0]) if isinstance(s, str)})
    return out


def registry_for(domain: str, known: dict[str, str]) -> str | None:
    labels = domain.split(".")
    return next((known[s] for s in (".".join(labels[i:]) for i in range(1, len(labels))) if s in known), None)     # longest match first


def _registrar(entities: object) -> str:
    for e in _items(entities):
        if isinstance(e, dict) and "registrar" in _items(e.get("roles")):
            for field in _items((_items(e.get("vcardArray")) + [None, None])[1]):
                if isinstance(field, list) and len(field) > 3 and field[0] == "fn" and isinstance(field[3], str):
                    return "".join(ch for ch in field[3] if ch.isprintable())[:80]
    return ""


def read(domain: str, body: str) -> dict | None:
    """The registry's record for exactly this domain: expiry (None if it isn't given), registrar and status. None if it isn't one."""
    data = _object(body)
    if str(data.get("ldhName", "")).lower().rstrip(".") != domain:
        return None
    expires = None
    for e in _items(data.get("events")):
        if isinstance(e, dict) and e.get("eventAction") == "expiration":
            try:
                expires = datetime.fromisoformat(str(e.get("eventDate")))
            except ValueError:
                continue
            expires = expires if expires.tzinfo else expires.replace(tzinfo=UTC)
    return {"expires": expires, "registrar": _registrar(data.get("entities")),
            "status": [s.lower()[:60] for s in _items(data.get("status")) if isinstance(s, str) and s.isprintable()][:20]}


def _problems(domain: str, r: dict) -> list[tuple[str, str, str, str]]:
    """(summary key, severity, title, evidence) for each thing wrong with one record."""
    out = []
    day = f"{r['expires']:%Y-%m-%d}"
    by = f" Registrar: {r['registrar']}." if r["registrar"] else ""
    if r["expires"] < _now() or LAPSED & set(r["status"]):
        state = ", ".join(sorted(LAPSED & set(r["status"])))
        out.append(("expired", "high", "Domain registration has expired", f"The registry gives an expiry date of {day}" + (f" and the status {state}" if state else "") + f".{by}"))
    elif r["expires"] <= _now() + timedelta(days=30):
        out.append(("expiring_30d", "medium", "Domain registration expires within 30 days",
                    f"The registry gives an expiry date of {day}.{by} It can't be seen from outside whether it will renew by itself."))
    # generic domains only: country registries have their own transfer rules and often no such status
    if r["status"] and not LOCKS & set(r["status"]) and len(domain.rsplit(".", 1)[-1]) > 2:
        out.append(("no_transfer_lock", "low", "Domain has no transfer lock", f"The registry lists its status as: {', '.join(r['status'])}.{by}"))
    return out


async def st_registration(c: Ctx) -> dict:
    roots = c.first("registration", [r for r in in_scope(c.roots, c.roots, c.exclusions) if plain_name(r)], MAX_DOMAINS, "domain registrations")
    if not roots:
        raise StageSkip("no root domain to look up")

    async def ask(url: str) -> tuple[int | None, str]:
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        return await asyncio.to_thread(_fetch, url, c.settings.user_agent)

    status, body = await ask(IANA)
    known = registries(body) if status == 200 else {}
    if not known:
        raise StageFailed("couldn't read IANA's list of domain registries, so no registration was checked")
    records: dict[str, dict] = {}
    missed: dict[str, list[str]] = {}
    for root in roots:
        base = registry_for(root, known)
        if base is None:
            missed.setdefault("their registry isn't on IANA's list", []).append(root)
            continue
        await asyncio.sleep(_pause)
        status, body = await ask(f"{base}domain/{root}")
        rec = read(root, body) if status == 200 else None
        if rec and rec["expires"]:
            records[root] = rec
        else:
            why = ("the registry gives no expiry date" if rec else
                   "the registry has no record of that name (a subdomain, or no longer registered)" if status == 404 else "the registry didn't answer clearly")
            missed.setdefault(why, []).append(root)
    gaps = [f"the registration of {', '.join(names)}: {why}" for why, names in missed.items()]
    c.file("registration/domains.json").write_text(json.dumps(
        {"domains": {d: {**r, "expires": r["expires"].isoformat()} for d, r in records.items()}, "not_checked": missed}, indent=2))
    if not records:
        if "the registry didn't answer clearly" in missed:
            raise StageFailed("no registry gave a clear answer, so no registration was checked")
        raise StageSkip("; ".join(gaps))
    for g in gaps:
        c.left_out("registration", g)
    counts = {"domains": len(roots), "checked": len(records), "expired": 0, "expiring_30d": 0, "no_transfer_lock": 0}
    db = c.db()
    try:
        with db.tx():
            for root, rec in records.items():
                _clear(db, c.scan_id, TOOL, root)
                for key, severity, title, evidence in _problems(root, rec):
                    counts[key] += 1
                    _finding(db, c.scan_id, "dns", severity, title, root, TOOL, evidence, efile="registration/domains.json", confidence="confirmed")
    finally:
        db.close()
    return counts
