"""The light-touch scan pipeline (stages 1-10), run after scope and authorisation are confirmed.

Each stage reads only the scope snapshot written when the scan starts, runs allowlisted tools
through the Runner, parses their output into assets/findings rows, and returns a summary.
Third-party-hosted names (CNAME to a SaaS/CDN) and names with no DNS get DNS-level takeover
checks only; nothing else touches them.
"""
from __future__ import annotations

import ast
import asyncio
import json
import re
import shutil
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

import yaml

from .allowlist import ACTIVE_BBOT_FLAGS, ACTIVE_BBOT_MODULES, FORBIDDEN_BBOT_MODULES, NEVER_BBOT_MODULES
from .stages import STAGE_DEPS, STAGES, STAGE_KEYS, StageDef  # noqa: F401  (re-exported)
from .db import DB, now
from .discovery import BBOT_EXCLUDE_FLAGS, Providers, _write_bbot_config, parse_bbot_events
from .runner import ZAP_GATES, ZAP_PROGRESS, ACTIVE, Runner, StageCancelled, StageFailed
from .scope import host_of, is_public_ip, snapshot_scope
from .secrets_store import SecretStore
from .settings_model import Settings
from .scan_run.context import Ctx, StageSkip  # noqa: F401  (re-exported; canonical home scan_run.context)
from .scan_run.intake import (  # noqa: F401  (re-exported; canonical home scan_run.intake)
    RISKY_PORTS, _clear, _finding, _rotate, _sev, _upsert_asset, _valid_web_url, status_rank,
)
from .scan_run.stages.lookalikes import lookalike_severity, st_lookalikes  # noqa: F401  (re-exported; the lookalikes stage's own helper)
from .scan_run.events import ev_data, ev_url  # noqa: F401  (re-exported; canonical home scan_run.events)
from .scan_run.bbot import (  # noqa: F401  (re-exported; canonical home scan_run.bbot)
    DNS_ONLY_MODULES, _bbot_pass, _bbot_progress_line, run_baddns,
)

from .scan_run.stages.email import st_email  # noqa: F401  (re-exported; canonical home scan_run.stages.email)
from .scan_run.stages.zap import st_zap, zap_candidates, build_zap_plan, validate_zap_plan, zap_minutes  # noqa: F401  (re-exported; canonical home scan_run.stages.zap)
from .scan_run.stages.ports import st_ports, st_cloud, parse_nmap_normal, is_shared_infra  # noqa: F401  (re-exported; canonical home scan_run.stages.ports)
from .scan_run.stages.webfiles import st_webfiles  # noqa: F401  (re-exported; canonical home scan_run.stages.webfiles)
from .scan_run.stages.hibp import st_hibp  # noqa: F401  (re-exported; canonical home scan_run.stages.hibp)
from .scan_run.stages.gau import st_gau  # noqa: F401  (re-exported; canonical home scan_run.stages.gau)
from .scan_run.stages.consolidate import st_consolidate  # noqa: F401  (re-exported; canonical home scan_run.stages.consolidate)
from .scan_run.stages.tls import st_tls  # noqa: F401  (re-exported; canonical home scan_run.stages.tls)
from .scan_run.stages.bbot_light import st_bbot_light, st_screenshots, st_reenrich, asn_kind, ACTIVE_PASS_MODULES  # noqa: F401  (re-exported; canonical home scan_run.stages.bbot_light)


from .scan_run.stages import STAGE_FUNCS  # noqa: F401  (re-exported; canonical home scan_run.stages)


from .scan_run.run import (  # noqa: F401  (re-exported; canonical home scan_run.run)
    MAX_PARALLEL_STAGES, estimate_minutes, estimate_total, mark_interrupted, run_scan as run_pipeline,
)
