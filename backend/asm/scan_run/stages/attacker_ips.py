"""A target's own addresses against the ARTEX lists the FBI and Cisco Talos published (#326). Offline: the lists ship with
the app in asm/attacker_ips.json, and nothing is sent anywhere.

A match is a lead, not proof. The FBI warns that cloud addresses get reassigned, so a list is dropped VALID_DAYS after it
was published."""
from __future__ import annotations

import ipaddress
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from ..context import Ctx, StageSkip
from ...scope import is_public_ip
from ..intake import _clear, _finding
from ._common import _extra_ips

LISTS = Path(__file__).parents[2] / "attacker_ips.json"
VALID_DAYS = 90


def _today() -> date:
    return datetime.now(UTC).date()


def load_lists() -> list[dict]:
    """The shipped lists, each with the last day it is used."""
    return [{**x, "expires": date.fromisoformat(x["published"]) + timedelta(days=VALID_DAYS)} for x in json.loads(LISTS.read_text())]


async def st_attacker_ips(c: Ctx) -> dict:
    lists = load_lists()
    expires = max(x["expires"] for x in lists)
    lists = [x for x in lists if _today() <= x["expires"]]
    if not lists:                                    # before anything is cleared: not looking must not close an earlier match
        raise StageSkip(f"the published lists expired on {expires}")
    db = c.db()
    try:
        rows = db.all("SELECT host, ips FROM assets WHERE scan_id = ? AND cdn = 0", c.scan_id)
    finally:
        db.close()
    # shared platforms count here, unlike in _own_ips: a record left pointing at a server someone else now has is a match worth seeing
    ours: dict[str, set[str]] = {ip: {ip} for ip in _extra_ips(c)}
    for r in rows:
        for ip in json.loads(r["ips"]):
            if is_public_ip(ip):
                ours.setdefault(ip, set()).add(r["host"])
    if not ours:
        raise StageSkip("no public IPs known yet")
    known: dict[str, tuple[str, dict]] = {}
    for x in lists:                                  # the first list to name an address wins: the FBI's says what it was used for
        for label, ips in x["addresses"].items():
            for ip in ips:
                known.setdefault(ip, (label, x))
    hits = sorted(set(ours) & set(known), key=ipaddress.ip_address)
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "attacker-ips")
            for ip in hits:                          # the address is in the title, so a verdict on one never carries to another
                label, x = known[ip]
                _finding(db, c.scan_id, "intel", "high", f"IP address on a published attacker list ({label}): {ip}", sorted(ours[ip]),
                         "attacker-ips", f"{ip} is on the list {x['name']}, published {x['published']}",
                         efile="intel/attacker_ips.json", confidence="unconfirmed")
    finally:
        db.close()
    c.file("intel/attacker_ips.json").write_text(json.dumps(
        {"lists": [{k: str(x[k]) for k in ("name", "url", "published", "expires")} for x in lists], "checked": sorted(ours), "listed": hits}, indent=2))
    return {"ips_checked": len(ours), "listed": len(hits), "lists_expire": str(expires)}
