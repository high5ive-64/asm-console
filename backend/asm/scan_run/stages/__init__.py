"""One module per stage, as the stage bodies move out of `pipeline.py` / `extras.py`.

The registry itself is not duplicated here: `asm/stages.py` stays the single source of truth for
`STAGES` / `STAGE_DEPS` / `StageDef`, and this package only consumes it.
"""
