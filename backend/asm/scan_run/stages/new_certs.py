"""Which certificates were issued lately for your domains, and by whom? (#390)

Asks crt.sh, a public search of the certificate logs, twice per root domain: for the name itself and for everything under it.
Its answer goes back years, so it also tells when each issuer was first used. The newest certificates go in the stage's summary
as `recent`, each with `seen`: when a scan of this target first saw it. Changes compares that with the earlier scan's start, so
a scan crt.sh didn't answer, or a certificate it was slow to show, hides nothing from the next one. Never findings: renewals
happen all the time, and a finding would start the host's deadline clock.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
import urllib.parse
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from ...db import DB
from ...runner import Runner, StageCancelled
from ...scope import in_scope
from ..context import Ctx, StageSkip
from . import registration
from ._common import plain_name

MAX_DOMAINS = 50
MAX_BYTES = 32 * 1024 * 1024
TIMEOUT_S = 90                    # crt.sh can think for a minute before its first byte
DEADLINE_S = 120
STAGE_MINUTES = 30
TRIES = 2
GIVE_UP_AFTER = 3                 # domains in a row without an answer: it's down, so stop asking
RECENT_DAYS = 90
MAX_PER_DOMAIN = 40               # shortcut: a busier domain keeps those from new issuers, then the newest; store them in a table if that matters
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
        c = out.setdefault((issuer, serial), {"domain": root, "serial": serial, "issuer": issuer, "logged": logged, "names": set()})
        c["logged"] = min(c["logged"], logged)
        c["names"] |= names
    return out


def _lookup(root: str, query: str, exclusions: list[str], ua: str) -> dict[tuple[str, str], dict] | None:
    """crt.sh's answer to one query, or None if it gave none. Its answers can be megabytes, so all of this runs in a thread."""
    status, body = _fetch(f"https://crt.sh/?q={urllib.parse.quote(query)}&output=json", ua)
    try:
        rows = json.loads(body) if status == 200 else None
    except (ValueError, RecursionError):
        return None
    return read(root, rows, exclusions) if isinstance(rows, list) else None


async def _wait(runner: Runner, seconds: float, work: asyncio.Future) -> bool:
    """True once `work` is done, False if `seconds` ran out. Its thread can't be stopped, but neither can it hold up a cancel."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if (await asyncio.wait({work}, timeout=0.5))[0]:
            return True
        if runner.cancelled:
            raise StageCancelled()
    return False


def _earlier(db: DB, scan_id: str) -> tuple[dict[str, tuple | None], dict[tuple[str, str, str], str]]:
    """From earlier scans of this target: domain -> where the last one that checked it had to cut its list (None: it didn't), and
    (domain, issuer, serial) -> `seen`, from any of them, because one short answer shouldn't make everything new again."""
    cut: dict[str, tuple | None] = {}
    seen: dict[tuple[str, str, str], str] = {}
    for r in db.all("SELECT st.summary FROM scans s JOIN stages st ON st.scan_id = s.id AND st.stage_key = 'new_certs' AND st.status = 'done' "
                    "WHERE s.root_domain = (SELECT root_domain FROM scans WHERE id = ?) AND s.rowid < (SELECT rowid FROM scans WHERE id = ?) "
                    "ORDER BY s.rowid DESC LIMIT 50", scan_id, scan_id):
        summary = json.loads(r["summary"] or "{}")
        for domain, at in summary.get("left_out", {}).items():
            cut.setdefault(domain, tuple(at) if at else None)
        seen.update({(x["domain"], x["issuer"], x["serial"]): x["seen"] for x in summary.get("recent", [])})        # ends with the oldest
    return cut, seen


def _dated(root: str, certs: dict[tuple[str, str], dict], since: str, began: str, cut: dict[str, tuple | None],
           before: dict[tuple[str, str, str], str]) -> list[dict]:
    """The certificates logged after `since`, those from new issuers first, then the newest, each with when it and its issuer were
    first seen by a scan of this target."""
    first: dict[str, tuple[str, str]] = {}              # issuer -> (logged, serial) of its first certificate for this domain
    for (issuer, serial), x in certs.items():
        first[issuer] = min(first.get(issuer, (x["logged"], serial)), (x["logged"], serial))

    def rank(issuer: str, logged: str) -> tuple[bool, str]:
        return first[issuer][0] >= since, logged

    def seen(issuer: str, serial: str, logged: str) -> str:
        if (root, issuer, serial) in before:
            return before[root, issuer, serial]
        # a first look, or one the last scan may have had no room for: go by the log's own date, but never later than this scan
        by_log = root not in cut or ((at := cut[root]) is not None and rank(issuer, logged) <= at)
        return min(logged, began) if by_log else began
    out = [{**x, "names": sorted(x["names"])[:MAX_NAMES], "seen": seen(issuer, serial, x["logged"]), "issuer_since": first[issuer][0],
            "issuer_seen": first[issuer][0] if first[issuer][0] < since else seen(issuer, first[issuer][1], first[issuer][0])}
           for (issuer, serial), x in certs.items() if x["logged"] >= since]
    return sorted(out, key=lambda x: rank(x["issuer"], x["logged"]), reverse=True)


async def st_new_certs(c: Ctx) -> dict:
    roots = c.first("new_certs", [r for r in in_scope(c.roots, c.roots, c.exclusions) if plain_name(r)], MAX_DOMAINS, "root domains' new certificates")
    if not roots:
        raise StageSkip("no root domain to look up")
    end = time.monotonic() + c.timeout("new_certs", STAGE_MINUTES)

    async def ask(root: str, query: str) -> dict[tuple[str, str], dict] | None:
        for _ in range(TRIES):
            await asyncio.sleep(_pause)
            await c.runner.wait_while_paused()
            if c.runner.cancelled:
                raise StageCancelled()
            if time.monotonic() >= end:
                return None
            work = asyncio.ensure_future(asyncio.to_thread(_lookup, root, query, c.exclusions, c.settings.user_agent))
            if not await _wait(c.runner, DEADLINE_S + 10, work):
                return None                                  # its thread is still busy, so don't ask the same again
            if (certs := work.result()) is not None:
                return certs
        return None

    db = c.db()
    try:
        cut, before = _earlier(db, c.scan_id)
        began = db.one("SELECT created_at FROM scans WHERE id = ?", c.scan_id)["created_at"][:19]      # type: ignore[index]
    finally:
        db.close()
    since = (_now() - timedelta(days=RECENT_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    recent: list[dict] = []
    left_out: dict[str, tuple[bool, str] | None] = {}        # every domain that was checked -> the first certificate there was no room for
    total = silent = dropped = 0
    for root in roots:
        if silent == GIVE_UP_AFTER:
            break
        own = await ask(root, root)
        under = await ask(root, f"%.{root}") if own is not None else None
        if own is None or under is None:                     # half an answer could make an old issuer look new
            silent += 1
            continue
        silent = 0
        for key, x in own.items():
            y = under.setdefault(key, x)
            y["names"], y["logged"] = y["names"] | x["names"], min(y["logged"], x["logged"])
        found = _dated(root, under, since, began, cut, before)
        total += len(under)
        rest = found[MAX_PER_DOMAIN:]
        left_out[root] = (rest[0]["issuer_since"] >= since, rest[0]["logged"]) if rest else None
        dropped += len(rest)
        recent += found[:MAX_PER_DOMAIN]
    if not left_out:
        raise StageSkip(NO_ANSWER)
    if missed := len(roots) - len(left_out):
        c.runner.event("new_certs", f"crt.sh didn't answer in time for {missed} of {len(roots)} domains, so their new certificates aren't known.", "warn")
    recent.sort(key=lambda x: x["logged"], reverse=True)
    return {"domains": len(roots), "checked": len(left_out), "certificates": total, "last_90_days": len(recent) + dropped,
            "not_listed": dropped, "not_checked": len(roots) - len(left_out), "recent": recent, "left_out": left_out}
