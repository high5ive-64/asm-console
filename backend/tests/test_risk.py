from asm.risk import score_finding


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
