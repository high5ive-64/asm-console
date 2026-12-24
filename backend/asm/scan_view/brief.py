"""The remediation brief for one host (#194): everything a person needs to prioritise and fix it, in one payload.

It is the ticket context (issues with exploitability, evidence and the fix, the ATT&CK kill chain, the attack paths
through the host, the hosts sharing its servers) plus the host's priority score, worked out the way the Assets list
works it out, so the two always agree. Read-only: nothing is stored.
"""
from __future__ import annotations

import json

from .. import risk
from ..db import DB
from ..findings import exploit_tag, open_hosts, p0_floor
from .context import build_context
from .model import ScanView
from .serialise import _age_days, _exposure, _risk_weights, host_work, suggest_triage
from . import work as wk
from .ticket import build_ticket_context


def build_brief(db: DB, sid: str, host: str) -> dict:
    """One host's brief. Raises LookupError when the scan is missing."""
    out = build_ticket_context(db, sid, host)
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    crit = {r["host"]: r["criticality"] for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
    weights = _risk_weights(db)
    abh = {a["host"]: a for a in view.assets}
    risky, takeover = view.risky_ports_by_host(), view.hosts_tagged("takeover")
    ep, er = _exposure(abh, risky, takeover, host, weights)

    def score_for(criticality: str | None) -> dict:
        worst = max((risk.score_finding(severity=f["severity"], exploit=exploit_tag(f), exposure_pts=ep, exposure_reasons=er,
                                        criticality=criticality, age_days=_age_days(f["first_seen"]), w=weights, floor=p0_floor(f))["score"]
                     for f in view.open if host in open_hosts(f)), default=0)
        return risk.score_asset(exposure_pts=ep, exposure_reasons=er, criticality=criticality, worst_finding_score=worst, w=weights)

    out["risk"] = score_for(crit.get(host))
    w = host_work(db, sid, view, [host])[host]                   # the same stage, priority and clock the Work list shows
    tri = out["triage"]
    owners = {r["host"]: {"owner": r["owner"], "team": r["team"]}
              for r in db.all("SELECT host, owner, team FROM triage WHERE scan_id = ?", sid) if r["host"] != host}
    tk = db.one("SELECT ticket, ticket_state FROM triage WHERE scan_id = ? AND host = ?", sid, host)
    out["ticket"] = {"url": tk["ticket"] if tk and tk["ticket"] else None, "state": tk["ticket_state"] if tk else None}   # the card's Create / Manage ticket button
    due = (w["sla"] or {}).get("due")
    a = abh.get(host)
    ips = json.loads(a["ips"] or "[]") if a else []
    cmdb = db.one(f"SELECT owner, team, criticality FROM cmdb_entries WHERE value IN ({','.join('?' * (len(ips) + 1))}) "
                  "AND (owner IS NOT NULL OR team IS NOT NULL OR criticality IS NOT NULL) ORDER BY value = ? DESC LIMIT 1", host, *ips, host)
    crown = set(w["crown_links"])
    suggested_owners = wk.owner_suggestions(host, owners, [c["host"] for c in out["co_hosted"]])
    out["work"] = {**w, "suggested_owners": suggested_owners,
                   "actions": wk.apply_choices(wk.owner_actions(out["issues"], decision=tri["decision"], due=due), tri["actions"])}
    # What the scan suggests for each open question, with the reasons; a person's own value always wins. `cmdb` is what the
    # CMDB lists for the host, so the page can mark a value that came from it. `risk_if` is the host's score at each criticality.
    undecided = tri["decision"] is None and not (a and a["in_cmdb"])
    out["suggestions"] = {
        "decision": suggest_triage(a, host in takeover) if undecided else None,
        "criticality": ({"value": "crown_jewel", "reasons": [f"shares a server or an attack path with {c}" for c in w["crown_links"][:2]]}
                        if tri["criticality"] is None and crown else None),
        "owners": suggested_owners,
        "cmdb": dict(cmdb) if cmdb else None,
        "risk_if": {c: score_for(c)["score"] for c in risk.CRITICALITIES},
    }
    out["context"] = build_context(db, sid, host, view, co_hosted=out["co_hosted"], paths=out["paths"], crown=crown)
    return out

