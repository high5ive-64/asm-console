import copy

import pytest

from asm.risk import DEFAULT_WEIGHTS, exposure_points, score_asset, score_finding


def weights(**changes: float) -> dict:
    """DEFAULT_WEIGHTS with some values changed: weights(criticality__crown_jewel=2.0)."""
    w = copy.deepcopy(DEFAULT_WEIGHTS)
    for path, value in changes.items():
        table, key = path.split("__")
        w[table][key] = value
    return w


ALL_EXPOSED = {"is_live": True, "risky_ports": True, "is_agent": True, "takeover": True, "no_tls": True}


def test_score_finding_severity_reasons_preserve_numeric_score():
    shared = {
        "exploit": None,
        "exposure_pts": 8,
        "exposure_reasons": [],
        "criticality": "standard",
        "age_days": 0,
    }
    critical = score_finding(severity="critical", **shared)
    low = score_finding(severity="low", **shared)
    unknown = score_finding(severity="unmapped", **shared)

    assert critical["reasons"][0] == "critical severity"
    assert critical["score"] == 48
    assert "low severity" in low["reasons"]
    assert low["score"] == 16
    assert unknown["reasons"] == []
    assert unknown["score"] == 10


# ---- #30: tunable weights. The defaults must reproduce the documented scores exactly -----------------------------

def test_default_weights_reproduce_documented_scores():
    pts, reasons = exposure_points(**ALL_EXPOSED)
    assert pts == 22 and reasons == ["takeover-prone", "risky open port", "agent/MCP surface", "no TLS"]   # capped
    crown = score_finding(severity="high", exploit="verify", exposure_pts=10, exposure_reasons=["takeover-prone"],
                          criticality="crown_jewel", age_days=40)
    assert crown["score"] == 74      # (30 + 12 + 10 + 5) x 1.3 = 74.1
    assert crown["reasons"] == ["high severity", "exploitability to verify", "takeover-prone", "open 40d", "crown-jewel asset"]
    low = score_finding(severity="medium", exploit=None, exposure_pts=0, exposure_reasons=[], criticality="low", age_days=29)
    assert low["score"] == 11 and low["reasons"] == ["medium severity", "low-value asset"]   # 18 x 0.6; 29d is under 30
    act = score_finding(severity="critical", exploit="act_now", exposure_pts=22, exposure_reasons=[], criticality=None, age_days=None)
    assert act["score"] == 92 and "custom weights" not in act["reasons"]
    asset = score_asset(exposure_pts=22, exposure_reasons=[], criticality="crown_jewel", worst_finding_score=0)
    assert asset["score"] == 29 and asset["reasons"] == ["crown-jewel asset"]   # 22 x 1.3 = 28.6


@pytest.mark.parametrize("change,kwargs,score", [
    ({"severity__critical": 60}, {"severity": "critical"}, 60),
    ({"exploit__act_now": 50}, {"severity": "info", "exploit": "act_now"}, 52),
    ({"criticality__crown_jewel": 2.0}, {"severity": "medium", "criticality": "crown_jewel"}, 36),
    ({"criticality__low": 0.5}, {"severity": "medium", "criticality": "low"}, 9),
    ({"age__days": 10, "age__points": 20}, {"severity": "low", "age_days": 15}, 28),
])
def test_each_table_changes_the_score(change, kwargs, score):
    args = {"exploit": None, "exposure_pts": 0, "exposure_reasons": [], "criticality": None, "age_days": None, **kwargs}
    out = score_finding(**args, w=weights(**change))
    assert out["score"] == score, out
    assert out["reasons"][-1] == "custom weights"


def test_exposure_points_and_cap_are_weighted():
    pts, reasons = exposure_points(**ALL_EXPOSED, w=weights(exposure__takeover=30, exposure__cap=100))
    assert pts == 30 + 8 + 6 + 5 + 4 and reasons[0] == "takeover-prone"


def test_a_zero_weight_drops_its_reason():
    w = weights(exposure__takeover=0, exploit__verify=0, age__points=0, criticality__crown_jewel=1.0,
                severity__low=0, severity__info=0)
    pts, reasons = exposure_points(**{**ALL_EXPOSED, "risky_ports": False, "is_agent": False, "no_tls": False}, w=w)
    assert pts == 5 and reasons == []          # only the unlisted internet-facing points remain
    out = score_finding(severity="low", exploit="verify", exposure_pts=pts, exposure_reasons=reasons,
                        criticality="crown_jewel", age_days=400, w=w)
    assert out["score"] == 5 and out["reasons"] == ["custom weights"]


def test_custom_marker_only_when_a_value_differs():
    same = score_finding(severity="high", exploit=None, exposure_pts=0, exposure_reasons=[], criticality=None,
                         age_days=None, w=copy.deepcopy(DEFAULT_WEIGHTS))
    assert "custom weights" not in same["reasons"]
    asset = score_asset(exposure_pts=10, exposure_reasons=[], criticality="low", worst_finding_score=0,
                        w=weights(criticality__low=0.2))
    assert asset["score"] == 2 and asset["reasons"] == ["low-value asset", "custom weights"]
