"""Where a scan actually runs: the per-scan context, row intake and (over time) its stages.

Phase 1 of the scan_run extraction holds the two things every stage needs but none of them owns —
`context` (the `Ctx` the pipeline passes around) and `intake` (how a stage records a finding or an
asset). The stage bodies themselves still live in `pipeline.py` and `extras.py`, which re-export
everything here so existing imports keep working. `__init__` stays empty on purpose: importing this
package must stay free of side effects and cycles.

Still to come: `run.py` (`run_scan()`), `bbot.py`, and `stages/` holding the stage bodies.
"""
