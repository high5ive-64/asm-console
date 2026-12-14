"""Golden master for the read model: every results endpoint the UI uses, on the seeded synthetic acme.com, must
answer exactly as recorded in golden/acme_snapshot.json.

It guards refactors that should change nothing (#105, #39). The clock is frozen, so finding ages, SLA and risk
scores don't drift. When a change *should* alter what the app serves, re-record and review the JSON diff in the PR:

    ASM_UPDATE_GOLDEN=1 python -m pytest tests/test_golden_snapshot.py
"""
import json
import os
import runpy
import sys
from pathlib import Path

import time_machine

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).parent / "golden" / "acme_snapshot.json"
FROZEN = "2026-12-12T12:00:00+00:00"


def _export(tmp_path, monkeypatch) -> dict:
    data_dir, secrets_dir, static_dir, out = tmp_path / "data", tmp_path / "secrets", tmp_path / "static", tmp_path / "snap.json"
    secrets_dir.mkdir()
    static_dir.mkdir()
    monkeypatch.setenv("ASM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ASM_SECRETS_DIR", str(secrets_dir))
    monkeypatch.setenv("ASM_STATIC_DIR", str(static_dir))
    with time_machine.travel(FROZEN, tick=False):
        seed = runpy.run_path(str(ROOT / "tools" / "seed_demo_db.py"))["main"]
        monkeypatch.setattr(sys, "argv", ["seed_demo_db.py", "--out", str(data_dir)])
        assert seed() == 0
        export = runpy.run_path(str(ROOT / "tools" / "export_demo_snapshot.py"))["main"]
        monkeypatch.setattr(sys, "argv", ["export_demo_snapshot.py", "--out", str(out)])
        assert export() == 0
    return json.loads(out.read_text(encoding="utf-8"))


def test_read_model_matches_golden(tmp_path, monkeypatch):
    snap = _export(tmp_path, monkeypatch)
    if os.environ.get("ASM_UPDATE_GOLDEN") == "1":
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(snap, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert snap.keys() == golden.keys()
    assert sorted(snap["endpoints"]) == sorted(golden["endpoints"]), "the set of exported endpoints changed"
    for ep in golden["endpoints"]:
        # one endpoint at a time, so a failure names the endpoint that moved
        assert snap["endpoints"][ep] == golden["endpoints"][ep], f"{ep} differs from golden/acme_snapshot.json"
    assert snap == golden


def test_brief_score_matches_the_assets_list(tmp_path, monkeypatch):
    """The Work tab's brief (#194) and the Assets list score a host the same way, so they must agree."""
    eps = _export(tmp_path, monkeypatch)["endpoints"]
    assets = eps["/assets"]["assets"]
    assert assets
    for a in assets:
        brief = eps[f"/triage/brief?host={a['host']}"]
        assert (brief["risk"]["score"], brief["risk"]["band"]) == (a["risk"], a["risk_band"]), a["host"]
