"""Which certificates were issued lately for your domains, and by whom? (#390)

Asks crt.sh, a public search of the certificate logs, twice per root domain: for the name itself and for everything under it.
Its answer goes back years, so one scan is enough to tell when each issuer was first used. The newest certificates go in the
stage's summary, where Changes compares them with an earlier scan. Never findings: renewals happen all the time, and a finding
would start the host's deadline clock. crt.sh often doesn't answer; that is said, never taken as "nothing new".
"""
from __future__ import annotations

import asyncio
import json
import re
import urllib.parse
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from ...runner import StageCancelled
from ...scope import in_scope
from ..context import Ctx, StageSkip
from . import registration
from ._common import plain_name

MAX_DOMAINS = 50
MAX_BYTES = 32 * 1024 * 1024
TIMEOUT_S = 90                    # crt.sh can think for a minute before its first byte
DEADLINE_S = 120
TRIES = 2
GIVE_UP_AFTER = 3                 # domains in a row without an answer: it's down, so stop asking
RECENT_DAYS = 90
MAX_RECENT = 100                  # shortcut: a comparison reaching further back than this lists only the newest; store them in a table if that matters
MAX_NAMES = 5
NO_ANSWER = "crt.sh didn't answer"

_pause = 5.0                      # seconds between requests: crt.sh answers 429 when asked quickly


def _now() -> datetime:
    return datetime.now(UTC)


def _fetch(url: str, ua: str) -> tuple[int | None, str]:
    return registration.get(url, ua, MAX_BYTES, TIMEOUT_S, DEADLINE_S)


def _issuer(name: object) -> str:
    """The organisation in an issuer such as `C=US, O=Let's Encrypt, CN=R11`, or its common name."""
    text = name if isinstance(name, str) else ""
    for key in ("O", "CN"):
        if m := re.search(rf'(?:^|, ?){key}=(?:"([^"]+)"|([^,]+))', text):
            return "".join(ch for ch in m[1] or m[2] if ch.isprintable()).strip()[:80] or "unknown"
    return "unknown"


def _time(value: object) -> str | None:
    """crt.sh's times are UTC without saying so. To the second, so that they compare as text."""
    try:
        t = datetime.fromisoformat(value if isinstance(value, str) else "")
        return (t.astimezone(UTC) if t.tzinfo else t).strftime("%Y-%m-%dT%H:%M:%S") if t.year > 1990 else None
    except (ValueError, OverflowError):
        return None


def read(root: str, rows: Iterable[object], exclusions: list[str]) -> dict[tuple[str, str], dict]:
    """(issuer, serial) -> the certificate, with only the names that are yours. A precertificate and its certificate share a serial."""
    out: dict[tuple[str, str], dict] = {}
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("name_value"), str) or not re.fullmatch(r"[0-9a-fA-F]{1,64}", str(r.get("serial_number"))):
            continue
        logged = _time(r.get("entry_timestamp")) or _time(r.get("not_before"))
        names = {n for n in r["name_value"].lower().split() if plain_name(n.removeprefix("*.")) and in_scope([n.removeprefix("*.")], [root], exclusions)}
        if not logged or not names:
            continue
        issuer, serial = _issuer(r.get("issuer_name")), str(r["serial_number"]).lower()
        c = out.setdefault((issuer, serial), {"domain": root, "serial": serial, "issuer": issuer, "logged": logged, "names": []})
        c["logged"] = min(c["logged"], logged)
        c["names"] = sorted({*c["names"], *names})
    return out


async def st_new_certs(c: Ctx) -> dict:
    roots = c.first("new_certs", [r for r in in_scope(c.roots, c.roots, c.exclusions) if plain_name(r)], MAX_DOMAINS, "root domains' new certificates")
    if not roots:
        raise StageSkip("no root domain to look up")

    async def ask(query: str) -> list | None:
        for _ in range(TRIES):
            await asyncio.sleep(_pause)
            await c.runner.wait_while_paused()
            if c.runner.cancelled:
                raise StageCancelled()
            url = f"https://crt.sh/?q={urllib.parse.quote(query)}&output=json"
            try:
                status, body = await asyncio.wait_for(asyncio.to_thread(_fetch, url, c.settings.user_agent), DEADLINE_S + 10)
                data = json.loads(body) if status == 200 else None
            except (TimeoutError, ValueError, RecursionError):
                continue
            if isinstance(data, list):
                return data
        return None

    since = (_now() - timedelta(days=RECENT_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    recent: list[dict] = []
    checked = total = silent = 0
    for root in roots:
        if silent == GIVE_UP_AFTER:
            break
        own = await ask(root)
        under = await ask(f"%.{root}") if own is not None else None
        if own is None or under is None:                     # half an answer could make an old issuer look new
            silent += 1
            continue
        silent, checked = 0, checked + 1
        certs = read(root, [*own, *under], c.exclusions).values()
        total += len(certs)
        first: dict[str, str] = {}
        for x in certs:
            first[x["issuer"]] = min(first.get(x["issuer"], x["logged"]), x["logged"])
        recent += [{**x, "issuer_since": first[x["issuer"]][:10], "names": x["names"][:MAX_NAMES]} for x in certs if x["logged"] >= since]
    if not checked:
        raise StageSkip(NO_ANSWER)
    if checked < len(roots):
        c.runner.event("new_certs", f"crt.sh didn't answer for {len(roots) - checked} of {len(roots)} domains, so their new certificates aren't known.", "warn")
    recent.sort(key=lambda x: x["logged"], reverse=True)
    return {"domains": len(roots), "checked": checked, "certificates": total, "last_90_days": len(recent), "not_checked": len(roots) - checked, "recent": recent[:MAX_RECENT]}
