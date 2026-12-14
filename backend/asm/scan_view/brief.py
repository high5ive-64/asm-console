"""The remediation brief for one host (#194): everything a person needs to prioritise and fix it, in one payload.

It is the ticket context (issues with exploitability, evidence and the fix, the ATT&CK kill chain, the attack paths
through the host, the hosts sharing its servers) plus the host's priority score, worked out the way the Assets list
works it out, so the two always agree. Read-only: nothing is stored.
"""
from __future__ import annotations

from .. import risk
from ..db import DB
from ..findings import exploit_tag
from .model import ScanView
from .serialise import _age_days, _exposure, _risk_weights, host_work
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
    worst = max((risk.score_finding(severity=f["severity"], exploit=exploit_tag(f), exposure_pts=ep, exposure_reasons=er,
                                    criticality=crit.get(host), age_days=_age_days(f["first_seen"]), w=weights)["score"]
                 for f in view.open if host in f["hosts"]), default=0)
    out["risk"] = risk.score_asset(exposure_pts=ep, exposure_reasons=er, criticality=crit.get(host),
                                   worst_finding_score=worst, w=weights)
    w = host_work(db, sid, view, [host])[host]                   # the same stage, priority and clock the Work list shows
    tri = out["triage"]
    owners = {r["host"]: {"owner": r["owner"], "team": r["team"]}
              for r in db.all("SELECT host, owner, team FROM triage WHERE scan_id = ?", sid) if r["host"] != host}
    tk = db.one("SELECT ticket, ticket_state FROM triage WHERE scan_id = ? AND host = ?", sid, host)
    out["ticket"] = {"url": tk["ticket"] if tk and tk["ticket"] else None, "state": tk["ticket_state"] if tk else None}   # the card's Create / Manage ticket button
    due = (w["sla"] or {}).get("due")
    out["work"] = {**w,
                   "suggested_owners": wk.owner_suggestions(host, owners, [c["host"] for c in out["co_hosted"]]),
                   "actions": wk.owner_actions(out["issues"], decision=tri["decision"], due=due)}
    return out

