"""The context a scan passes to every stage, and the exception a stage raises to skip itself.

`Ctx` is built once per scan by the pipeline and handed to every stage, so it lives here rather than
in any one stage module: it is the seam between the runner (which executes tools), the database (which
holds the rows) and the settings (which cap time).
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..db import DB
from ..runner import Runner
from ..settings_model import Settings


class StageSkip(Exception):
    pass


@dataclass
class Ctx:
    state: Any
    scan_id: str
    run_dir: Path
    runner: Runner
    providers: Any
    settings: Settings
    options: dict
    roots: list[str]
    light_hosts: list[str]
    dns_hosts: list[str]
    exclusions: list[str]
    secrets: dict[str, str]
    use_bbot: bool = True
    reuse_output: bool = False
    results: dict = field(default_factory=dict)
    late_hosts: dict[str, dict | None] = field(default_factory=dict)     # hosts found since discovery -> their DNS answer, None if it failed
    moved_hosts: list[str] = field(default_factory=list)       # confirmed hosts now on someone else's servers, so no longer in light_hosts
    scope_rechecked: bool = False       # the confirmed hosts have been looked up again in this run
    late_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    dropped_modules: dict[str, set[str]] = field(default_factory=dict)   # stage -> BBOT modules it asked for that didn't load
    partial_passes: dict[str, set[str]] = field(default_factory=dict)   # stage -> BBOT passes that broke off: their silence about a finding says nothing
    not_reached: dict[str, dict[str, list[str]]] = field(default_factory=dict)  # stage -> hosts its broken-off pass didn't show as "web" or give an "ip"
    reached: dict[str, dict[str, list[str]]] = field(default_factory=dict)      # likewise, what a later pass showed to be "web" or gave an "ip"
    over_limit: dict[str, dict[str, None]] = field(default_factory=dict)  # stage -> what its caps left out, in our own words (it goes in reports)

    @property
    def all_hosts(self) -> set[str]:
        return set(self.light_hosts) | set(self.dns_hosts)

    def left_out(self, stage: str, what: str) -> None:
        if what not in self.over_limit.setdefault(stage, {}):
            self.over_limit[stage][what] = None
            self.runner.event(stage, f"Limit reached, not checked: {what}.", "warn")

    def first(self, stage: str, items: list, limit: int, what: str) -> list:
        """The first `limit` items; the rest are noted for the log and the coverage card."""
        if len(items) > limit:
            self.left_out(stage, f"{len(items) - limit} of {len(items)} {what}")
        return items[:limit]

    def db(self) -> DB:
        return self.state.db()

    def timeout(self, stage: str, default: int) -> int:
        return int(self.settings.stage_timeout_minutes.get(stage, default)) * 60

    def file(self, rel: str) -> Path:
        p = self.run_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
