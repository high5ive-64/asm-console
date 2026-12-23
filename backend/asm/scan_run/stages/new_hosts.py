"""Look again for hosts under the approved root domains (#297).

The same passive sources as discovery: BBOT's third-party datasets and certificate transparency, then a DNS lookup of each new name.
A new host goes on the target's list for a person to decide on; it isn't added to this scan or the next one.
"""
from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from ... import new_hosts
from ...discovery import Collector, _cert_transparency, _group_subdomains, bbot_names
from ...runner import StageCancelled, StageFailed
from ...scope import in_scope
from ..context import Ctx, StageSkip

STAGE = "new_hosts"
MAX_ROOTS = 20
MAX_NEW = 500


async def st_new_hosts(c: Ctx) -> dict:
    db = c.db()
    try:
        target = db.all("SELECT root_domain FROM scans WHERE id = ?", c.scan_id)[0]["root_domain"]
        looked = db.one("SELECT finished_at FROM stages WHERE scan_id = ? AND stage_key = 'discovery' AND status = 'done'", c.scan_id)
        known = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ?", c.scan_id)}
    finally:
        db.close()
    if looked and looked["finished_at"] and datetime.fromisoformat(looked["finished_at"]) > datetime.now(UTC) - timedelta(days=1):
        raise StageSkip("discovery looked less than a day ago")
    deadline = time.monotonic() + c.timeout(STAGE, 90)
    third = c.settings.third_party_providers
    found: dict[str, tuple[str, list[str]]] = {}
    totals = {"no_dns": 0, "wildcard": 0}
    roots = c.first(STAGE, c.roots, MAX_ROOTS, "root domains in the search for new hosts")
    silent = []
    for n, root in enumerate(roots):
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        left = deadline - time.monotonic()
        if left < 60:
            c.left_out(STAGE, f"{len(roots) - n} of {len(roots)} root domains in the search for new hosts (out of time)")
            break
        col = Collector(root, c.roots, third)
        by_bbot = c.use_bbot and await bbot_names(c.runner, STAGE, c.run_dir, col, root, int(left))
        by_ct = await _cert_transparency(c.runner, c.providers, col, root, related=False, stage=STAGE)
        if not (by_bbot or by_ct):
            silent.append(root)
            continue
        allowed = set(in_scope([v for v, x in col.c.items() if x.kind == "subdomain"], c.roots, c.exclusions)) - known
        col.c = {v: x for v, x in col.c.items() if v in allowed}
        await _group_subdomains(c.runner, c.providers, col, root, third, stage=STAGE)
        for host, x in col.c.items():
            if host not in allowed:                 # the root itself, which grouping adds
                continue
            if x.grp in totals:
                totals[x.grp] += 1
            else:
                found[host] = (x.grp or "resolves", x.reasons)
    if silent and len(silent) == len(roots):
        raise StageFailed("neither BBOT nor crt.sh answered, so nobody looked for new hosts")
    if silent:
        c.runner.event(STAGE, f"No source answered for {', '.join(silent)}, so new hosts there weren't looked for.", "warn")
    kept = dict(c.first(STAGE, sorted(found.items()), MAX_NEW, "new hosts"))
    db = c.db()
    try:
        new = new_hosts.record(db, target, c.scan_id, kept)
        waiting = sum(1 for r in new_hosts.listed(db, target) if not r["decision"])
    finally:
        db.close()
    return {"new": new, "waiting": waiting, "not_in_dns": totals["no_dns"], "wildcard": totals["wildcard"], "not_checked": len(silent)}
