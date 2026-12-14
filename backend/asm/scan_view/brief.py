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
from .serialise import _age_days, _exposure, _risk_weights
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
    return out

