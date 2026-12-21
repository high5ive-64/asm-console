"""Unified business-risk score (CTEM Prioritize).

One 0-100 score + band per finding and per asset, blending three axes:
  - exploitability  -- from the act-now / verify / defer tag
  - exposure        -- asset facts (internet-facing, risky port, agent/MCP surface, takeover-prone, no TLS)
  - business criticality -- an operator-set per-host tag (crown_jewel / standard / low), default standard
Age (days since first seen, still open) nudges it up. The contributing reasons are returned alongside so the
UI can show "why this score", like the RAG reasons. Pure functions, no I/O.

Every table value is tunable in Settings (#30); DEFAULT_WEIGHTS is the documented default. The baselines stay
fixed: a standard asset counts x1.0 and a defer verdict adds nothing. The band cut-offs are fixed too, so a band
means the same thing on every install.
"""
from __future__ import annotations

SEV_BASE = {"critical": 40, "high": 30, "medium": 18, "low": 8, "info": 2}
EXPLOIT_BONUS = {"act_now": 30, "verify": 12, "defer": 0}
CRIT_FACTOR = {"crown_jewel": 1.3, "standard": 1.0, "low": 0.6}
CRIT_LABEL = {"crown_jewel": "crown-jewel asset", "low": "low-value asset"}
CRITICALITIES = ("crown_jewel", "standard", "low")
EXPOSURE_POINTS = {"takeover": 10, "risky_port": 8, "agent": 6, "live": 5, "no_tls": 4}
_EXPOSURE_CAP = 22
AGE_DAYS, AGE_POINTS = 30, 5
UNKNOWN_SEVERITY_POINTS = 2
CUSTOM_REASON = "custom weights"

DEFAULT_WEIGHTS: dict[str, dict] = {
    "severity": dict(SEV_BASE),
    "exploit": {"act_now": EXPLOIT_BONUS["act_now"], "verify": EXPLOIT_BONUS["verify"]},
    "exposure": {**EXPOSURE_POINTS, "cap": _EXPOSURE_CAP},
    "criticality": {"crown_jewel": CRIT_FACTOR["crown_jewel"], "low": CRIT_FACTOR["low"]},
    "age": {"days": AGE_DAYS, "points": AGE_POINTS},
}


def _crit(criticality: str | None, w: dict) -> tuple[float, str | None]:
    """The criticality multiplier and its reason (None when it doesn't move the score)."""
    crit = criticality if criticality in CRIT_FACTOR else "standard"
    factor = 1.0 if crit == "standard" else w["criticality"][crit]
    return factor, (CRIT_LABEL[crit] if factor != 1.0 else None)


def exposure_points(*, is_live: bool, risky_ports: bool, is_agent: bool, takeover: bool, no_tls: bool,
                    w: dict = DEFAULT_WEIGHTS) -> tuple[int, list[str]]:
    e = w["exposure"]
    pts, reasons = 0, []
    for present, key, label in ((takeover, "takeover", "takeover-prone"), (risky_ports, "risky_port", "risky open port"),
                                (is_agent, "agent", "agent/MCP surface"), (no_tls, "no_tls", "no TLS")):
        if present and e[key] > 0:
            pts += e[key]; reasons.append(label)
    if is_live:
        # every host in an external scan is internet-facing, so naming it as a reason says nothing about
        # why one score is higher than another; the points still count, the label is just not listed
        pts += e["live"]
    return min(pts, e["cap"]), reasons


def _band(score: int) -> str:
    return "critical" if score >= 70 else "high" if score >= 45 else "medium" if score >= 25 else "low"


def score_finding(*, severity: str, exploit: str | None, exposure_pts: int, exposure_reasons: list[str],
                  criticality: str | None, age_days: int | None, w: dict = DEFAULT_WEIGHTS,
                  floor: tuple[int, str] | None = None) -> dict:
    """floor: (minimum score, reason) for a P0 case (findings.p0_floor); applied after criticality, so no tag
    or weight can rank it lower."""
    sev_pts = w["severity"].get(severity, UNKNOWN_SEVERITY_POINTS)
    bonus = w["exploit"].get(exploit, 0) if exploit in ("act_now", "verify") else 0
    base = sev_pts + bonus + exposure_pts
    reasons: list[str] = []
    severity_label = {"critical": "critical severity", "high": "high severity",
                      "medium": "medium severity", "low": "low severity",
                      "info": "informational"}.get(severity)
    if severity_label and sev_pts > 0:
        reasons.append(severity_label)
    if bonus > 0:
        reasons.append("act-now exploitability" if exploit == "act_now" else "exploitability to verify")
    reasons += exposure_reasons
    if age_days is not None and age_days >= w["age"]["days"] and w["age"]["points"] > 0:
        base += w["age"]["points"]
        reasons.append(f"open {age_days}d")
    factor, crit_reason = _crit(criticality, w)
    if crit_reason:
        reasons.append(crit_reason)
    if w != DEFAULT_WEIGHTS:
        reasons.append(CUSTOM_REASON)
    score = max(0, min(100, round(base * factor)))
    if floor and score < floor[0]:
        score = floor[0]
        reasons.insert(0, floor[1])
    return {"score": score, "band": _band(score), "reasons": reasons}


def score_asset(*, exposure_pts: int, exposure_reasons: list[str], criticality: str | None,
                worst_finding_score: int, w: dict = DEFAULT_WEIGHTS) -> dict:
    """An asset is at least as risky as its worst finding, with a floor from its own exposure x criticality."""
    factor, crit_reason = _crit(criticality, w)
    own = round(exposure_pts * factor)
    score = max(0, min(100, max(own, worst_finding_score)))
    reasons = list(exposure_reasons)
    if crit_reason:
        reasons.append(crit_reason)
    if worst_finding_score > own:
        reasons.append(f"worst finding scores {worst_finding_score}")
    if w != DEFAULT_WEIGHTS:
        reasons.append(CUSTOM_REASON)
    return {"score": score, "band": _band(score), "reasons": reasons}
