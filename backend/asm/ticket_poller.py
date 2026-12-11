"""Background ticket poller (#87): closing a linked ticket resolves the host's findings even if nobody opens Triage.

Every few minutes (config.ticket_poll_minutes) it re-checks each linked ticket on the latest completed scan of every
target, through the same path as the Triage badge: the provider's issue_status, then findings.apply_ticket_state,
which only acts on a change. Read-only towards the provider. Nothing runs for a provider with no credentials saved,
and at most MAX_PER_PROVIDER tickets per provider are checked in one pass.
"""
from __future__ import annotations

import asyncio
import logging
from collections import Counter

from . import findings, tickets
from .db import DB
from .secrets_store import SecretStore

log = logging.getLogger("asm.tickets.poll")
MAX_PER_PROVIDER = 50   # shortcut: a fixed per-pass cap; make it per-provider config if a team links hundreds of tickets

LATEST_TICKETS = (
    "SELECT t.scan_id, t.host, t.ticket FROM triage t JOIN scans s ON s.id = t.scan_id "
    "WHERE t.ticket LIKE 'http%' AND s.rowid IN (SELECT MAX(rowid) FROM scans WHERE status = 'completed' GROUP BY root_domain) "
    "ORDER BY t.scan_id, t.host"
)


def poll_once(db: DB, store: SecretStore) -> dict:
    """One pass. Returns counts: checked, resolved, reopened, skipped (no provider, no credentials, or over the cap)."""
    out = {"checked": 0, "resolved": 0, "reopened": 0, "skipped": 0}
    creds = tickets.load_creds(store)
    if not any(creds.get(k) for p in tickets.PROVIDERS for k in p.cred_keys):
        return out                                    # ticketing isn't set up: nothing to ask anyone
    per_provider: Counter = Counter()
    for r in db.all(LATEST_TICKETS):
        p = tickets.get_provider(url=r["ticket"])
        if p is None or not any(creds.get(k) for k in p.cred_keys) or per_provider[p.key] >= MAX_PER_PROVIDER:
            out["skipped"] += 1
            continue
        per_provider[p.key] += 1
        st = p.issue_status(creds, r["ticket"])   # never raises; can be slow, so the host may be re-linked meanwhile
        moved = findings.apply_ticket_state(db, r["scan_id"], r["host"], st, expect_ticket=r["ticket"])
        out["checked"] += 1
        out["resolved"] += moved["resolved"]
        out["reopened"] += moved["reopened"]
    return out


def _pass(state) -> dict:
    db = state.db()
    try:
        return poll_once(db, SecretStore(db, state.master_key))
    finally:
        db.close()


async def ticket_poll_loop(state, minutes: float) -> None:
    """Background task from app startup. A failed pass is logged and the loop carries on."""
    while True:
        await asyncio.sleep(minutes * 60)
        try:
            out = await asyncio.to_thread(_pass, state)
            if out["checked"]:
                log.info("ticket poll: %(checked)d checked, %(resolved)d findings resolved, %(reopened)d reopened, %(skipped)d skipped", out)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("ticket poll failed")
