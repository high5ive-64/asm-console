"""When does each root domain's own registration run out, and is it locked against transfer? (#387)

Asked over RDAP (RFC 9083): one request to IANA for its list of registries (RFC 9224), then one per root domain to the
registry itself, never to the domain's servers. Many country registries aren't on that list or leave out the expiry date;
those domains are listed as not checked, never as fine. If a registry doesn't answer clearly the stage fails, keeping what the
others said, so that a later comparison doesn't call that domain's findings fixed.
"""
from __future__ import annotations

import asyncio
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta

from ...domains import MULTI_LABEL_SUFFIXES, registrable_domain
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
TIMEOUT_S = 15                    # for each read
DEADLINE_S = 40                   # for the whole answer: a server that drips bytes never hits TIMEOUT_S
# some registries leave the spaces out of a status, so both sets are compared without them
LAPSED = {"redemptionperiod": "redemption period", "pendingdelete": "pending delete"}         # past expiry: only the last owner can still get it back, then nobody
LOCKS = {"clienttransferprohibited", "servertransferprohibited", "transferprohibited"}
NO_LOCK = "Domain has no transfer lock"
NOT_THIS_REGISTRY = (".ac.uk", ".gov.uk", ".nhs.uk")     # listed under .uk but run by others, so a 404 there means nothing
NONE_GIVEN = "no registry gave an expiry date for these domains"

_pause = 1.0                      # seconds between requests: registries limit how fast you may ask


def _now() -> datetime:
    return datetime.now(UTC)


def _fetch(url: str, ua: str) -> tuple[int | None, str]:
    return get(url, ua, MAX_BYTES, TIMEOUT_S, DEADLINE_S)


def get(url: str, ua: str, max_bytes: int, timeout: float, deadline: float, headers: dict[str, str] | None = None) -> tuple[int | None, str]:
    """One GET at a pinned public address, no redirects: (status, body); (None, "") if there was no answer."""
    end = time.monotonic() + deadline
    try:
        ip = public_ip(urllib.parse.urlsplit(url).hostname or "")
        if ip is None:
            return None, ""
        req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "application/rdap+json, application/json", **(headers or {})})
        with pinned_opener(ip, deadline=deadline).open(req, timeout=timeout) as r:
            body = bytearray()
            while chunk := r.read1(65536):
                body += chunk
                if len(body) > max_bytes or time.monotonic() > end:
                    return None, ""
            return r.getcode(), body.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, ""
    except Exception:  # noqa: BLE001 - a network failure or an address that makes no sense is "no answer"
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


RELEASED = ("expired", "high", "Domain registration has expired", "The registry has no record of this domain, so it may have been released and anyone could "
            "register it. Check with your registrar today.")


def _problems(domain: str, r: dict) -> list[tuple[str, str, str, str]]:
    """(summary key, severity, title, evidence) for each thing wrong with one record."""
    out = []
    status = {s.replace(" ", "") for s in r["status"]}
    lapsed = ", ".join(name for key, name in LAPSED.items() if key in status)
    day = f"{r['expires']:%Y-%m-%d}" if r["expires"] else ""
    by = f" Registrar: {r['registrar']}." if r["registrar"] else ""
    if lapsed or r["expires"] < _now():
        said = " and ".join(filter(None, [f"an expiry date of {day}" if day else "", f"the status {lapsed}" if lapsed else ""]))
        out.append(("expired", "high", "Domain registration has expired", f"The registry gives {said}.{by}"))
    elif r["expires"] <= _now() + timedelta(days=30):
        out.append(("expiring_30d", "medium", "Domain registration expires within 30 days",
                    f"The registry gives an expiry date of {day}.{by} It can't be seen from outside whether it will renew by itself."))
    # generic domains only: country registries have their own transfer rules and often no such status
    suffix = domain.rsplit(".", 1)[-1]
    if r["status"] and not LOCKS & status and len(suffix) > 2 and not suffix.startswith("xn--"):
        out.append(("no_transfer_lock", "low", NO_LOCK, f"The registry lists its status as: {', '.join(r['status'])}.{by}"))
    return out


async def st_registration(c: Ctx) -> dict:
    roots = c.first("registration", [r for r in in_scope(c.roots, c.roots, c.exclusions) if plain_name(r)], MAX_DOMAINS, "domain registrations")
    if not roots:
        raise StageSkip("no root domain to look up")

    async def ask(url: str) -> tuple[int | None, str]:
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        try:
            return await asyncio.wait_for(asyncio.to_thread(_fetch, url, c.settings.user_agent), DEADLINE_S)
        except TimeoutError:                                 # slow headers: its thread is left to finish by itself
            return None, ""

    status, body = await ask(IANA)
    known = registries(body) if status == 200 else {}
    if not known:
        raise StageFailed("couldn't read IANA's list of domain registries, so no registration was checked")
    records: dict[str, dict] = {}
    released: list[str] = []
    unclear: list[str] = []
    unpublished: list[str] = []
    unknown: list[str] = []
    for root in roots:
        base = registry_for(root, known)
        if base is None:
            unpublished.append(root)
            continue
        await asyncio.sleep(_pause)
        status, body = await ask(f"{base}domain/{root}")
        rec = read(root, body) if status == 200 else None
        if rec and (rec["expires"] or LAPSED.keys() & {s.replace(" ", "") for s in rec["status"]}):
            records[root] = rec
        elif rec:
            unpublished.append(root)
        elif status == 404:
            own = registrable_domain(root) == root and root not in MULTI_LABEL_SUFFIXES and not root.endswith(NOT_THIS_REGISTRY)
            (released if own else unknown).append(root)
        else:
            unclear.append(root)
    for names, why in ((unpublished, "the registry isn't on IANA's list or gives no expiry date"), (unknown, "the registry has no record of the name, so it is probably a subdomain"),
                       (unclear, "the registry didn't answer clearly")):
        if names:
            c.runner.event("registration", f"Not checked, because {why}: {', '.join(names)}.", "warn")
    c.file("registration/domains.json").write_text(json.dumps(
        {"domains": {d: {**r, "expires": r["expires"].isoformat() if r["expires"] else None} for d, r in records.items()}, "no_record": released + unknown,
         "not_published": unpublished, "no_clear_answer": unclear}, indent=2))
    counts = {"domains": len(roots), "checked": len(records) + len(released), "expired": 0, "expiring_30d": 0, "no_transfer_lock": 0,
              "not_checked": len(unpublished) + len(unknown)}
    db = c.db()
    try:
        with db.tx():
            for root in [*records, *released]:
                rec = records.get(root)
                if rec and not rec["status"]:                # says nothing about a lock, so an earlier finding about one stands
                    db.run("DELETE FROM findings WHERE scan_id = ? AND source_tool = ? AND host = ? AND title != ?", c.scan_id, TOOL, root, NO_LOCK)
                else:
                    _clear(db, c.scan_id, TOOL, root)
                for key, severity, title, evidence in _problems(root, rec) if rec else [RELEASED]:
                    counts[key] += 1
                    _finding(db, c.scan_id, "dns", severity, title, root, TOOL, evidence, efile="registration/domains.json", confidence="confirmed" if rec else "probable")
    finally:
        db.close()
    if unclear:
        raise StageFailed(f"no clear answer from the registry for {len(unclear)} of {len(roots)} domains; what the others said is kept")
    if not counts["checked"]:
        raise StageSkip(NONE_GIVEN)
    return counts
