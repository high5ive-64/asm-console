"""Unified business-risk score (CTEM Prioritize).

One 0-100 score + band per finding and per asset, blending three axes:
  - exploitability  -- from the act-now / verify / defer tag
  - exposure        -- asset facts (internet-facing, risky port, agent/MCP surface, takeover-prone, no TLS)
  - business criticality -- an operator-set per-host tag (crown_jewel / standard / low), default standard
Age (days since first seen, still open) nudges it up. The contributing reasons are returned alongside so the
UI can show "why this score", like the RAG reasons. Pure functions, no I/O.
"""
from __future__ import annotations

SEV_BASE = {"critical": 40, "high": 30, "medium": 18, "low": 8, "info": 2}
EXPLOIT_BONUS = {"act_now": 30, "verify": 12, "defer": 0}
CRIT_FACTOR = {"crown_jewel": 1.3, "standard": 1.0, "low": 0.6}
CRIT_LABEL = {"crown_jewel": "crown-jewel asset", "low": "low-value asset"}
CRITICALITIES = ("crown_jewel", "standard", "low")
_EXPOSURE_CAP = 22


def exposure_points(*, is_live: bool, risky_ports: bool, is_agent: bool, takeover: bool, no_tls: bool) -> tuple[int, list[str]]:
    pts, reasons = 0, []
    if takeover:
        pts += 10; reasons.append("takeover-prone")
    if risky_ports:
        pts += 8; reasons.append("risky open port")
    if is_agent:
        pts += 6; reasons.append("agent/MCP surface")
    if is_live:
        # every host in an external scan is internet-facing, so naming it as a reason says nothing about
        # why one score is higher than another; the points still count, the label is just not listed
        pts += 5
    if no_tls:
        pts += 4; reasons.append("no TLS")
    return min(pts, _EXPOSURE_CAP), reasons


def _band(score: int) -> str:
    return "critical" if score >= 70 else "high" if score >= 45 else "medium" if score >= 25 else "low"


def score_finding(*, severity: str, exploit: str | None, exposure_pts: int, exposure_reasons: list[str],
                  criticality: str | None, age_days: int | None) -> dict:
    crit = criticality if criticality in CRIT_FACTOR else "standard"
    base = SEV_BASE.get(severity, 2) + EXPLOIT_BONUS.get(exploit or "defer", 0) + exposure_pts
    reasons: list[str] = []
    severity_label = {"critical": "critical severity", "high": "high severity",
                      "medium": "medium severity", "low": "low severity",
                      "info": "informational"}.get(severity)
    if severity_label:
        reasons.append(severity_label)
    if exploit == "act_now":
        reasons.append("act-now exploitability")
    elif exploit == "verify":
        reasons.append("exploitability to verify")
    reasons += exposure_reasons
    if age_days is not None and age_days >= 30:
        base += 5
        reasons.append(f"open {age_days}d")
    if crit in CRIT_LABEL:
        reasons.append(CRIT_LABEL[crit])
    score = max(0, min(100, round(base * CRIT_FACTOR[crit])))
    return {"score": score, "band": _band(score), "reasons": reasons}


def score_asset(*, exposure_pts: int, exposure_reasons: list[str], criticality: str | None,
                worst_finding_score: int) -> dict:
    """An asset is at least as risky as its worst finding, with a floor from its own exposure x criticality."""
    crit = criticality if criticality in CRIT_FACTOR else "standard"
    own = round(exposure_pts * CRIT_FACTOR[crit])
    score = max(0, min(100, max(own, worst_finding_score)))
    reasons = list(exposure_reasons)
    if crit in CRIT_LABEL:
        reasons.append(CRIT_LABEL[crit])
    if worst_finding_score > own:
        reasons.append(f"worst finding scores {worst_finding_score}")
    return {"score": score, "band": _band(score), "reasons": reasons}
