"""Where a scan actually runs: the per-scan context, row intake, the stage bodies and the scheduler.

`context` (`Ctx`) and `intake` (how a stage records a finding or an asset) are the two things every
stage needs but none of them owns; `stages/` holds one module per stage body and the registry that
maps a stage key to its function; `run.py` is `run_scan()`, the parallel scheduler that runs them.
`__init__` stays empty on purpose: importing this package must stay free of side effects and cycles.
"""
