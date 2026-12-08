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


def _lazy(name: str) -> Callable[[Ctx], Awaitable[dict]]:
    """v0.6 stages live in extras.py, which imports helpers from this module; resolve them at call time."""
    async def run(c: Ctx) -> dict:
        from . import extras
        return await getattr(extras, name)(c)
    run.__name__ = name
    return run


def _stage_fn(key: str) -> Callable[[Ctx], Awaitable[dict]]:
    """A stage's function is st_<key>: defined in this module, else in extras (imported on first use)."""
    return globals().get(f"st_{key}") or _lazy(f"st_{key}")


STAGE_FUNCS: dict[str, Callable[[Ctx], Awaitable[dict]]] = {s.key: _stage_fn(s.key) for s in STAGES}


# ---- orchestration ----------------------------------------------------------------------

async def _maybe_notify(state, scan_id: str, runner) -> None:
    """Best-effort: if a notify_webhook secret is set, POST a scan-completion summary. Never raises."""
    try:
        from . import notifier
        from .secrets_store import SecretStore
    except Exception:
        return
    db = state.db()
    try:
        url = SecretStore(db, state.master_key).get("notify_webhook")
        if not url:
            return
        status = await asyncio.to_thread(notifier.notify_scan_complete, db, scan_id, url)
        if status:
            runner.event(None, f"Notification sent: {status}")
    except Exception as exc:  # noqa: BLE001
        try:
            runner.event(None, f"Notification skipped: {type(exc).__name__}: {exc}", "warn")
        except Exception:
            pass
    finally:
        db.close()


async def _maybe_autorun_ai(state, scan_id: str, runner) -> None:
    """After a scan completes, optionally draft AI summaries. Fully best-effort:
    off by default, and any failure is logged to the scan, never raised."""
    try:
        from . import ai
        from .secrets_store import SecretStore
    except Exception:
        return
    db = state.db()
    try:
        if not ai.get_autorun(db):
            return
        sec = SecretStore(db, state.master_key)
        runner.event(None, "Auto-generating AI summaries from this scan…")
        results = await asyncio.to_thread(ai.autorun_scan, db, scan_id, sec, state.cfg.data_dir)
        if not results:
            runner.event(None, "AI auto-run is on, but no model is configured (Settings - AI model).", "warn")
            return
        for feature, ok, msg in results:
            name = feature.replace("_", " ")
            runner.event(None, f"AI {name} ready" if ok else f"AI {name} skipped: {msg}",
                         "info" if ok else "warn")
    except Exception as exc:  # noqa: BLE001
        try:
            runner.event(None, f"AI auto-run skipped: {type(exc).__name__}: {exc}", "warn")
        except Exception:
            pass
    finally:
        db.close()


def _set_status(state, scan_id: str, status: str, **extra) -> None:
    db = state.db()
    try:
        db.run("UPDATE scans SET status = ? WHERE id = ?", status, scan_id)
        if "started_at" in extra:
            db.run("UPDATE scans SET started_at = COALESCE(started_at, ?) WHERE id = ?", extra["started_at"], scan_id)
        if "finished_at" in extra:
            db.run("UPDATE scans SET finished_at = ? WHERE id = ?", extra["finished_at"], scan_id)
    finally:
        db.close()


async def run_pipeline(state, scan_id: str, only: list[str] | None = None, providers=None, use_bbot: bool = True,
                       reuse_output: bool = False) -> None:
    db = state.db()
    try:
        scan = db.one("SELECT * FROM scans WHERE id = ?", scan_id)
        settings = Settings.model_validate(db.get_setting("app", {}))
        store = SecretStore(db, state.master_key)
        secrets = {r["name"]: store.get(r["name"]) for r in db.all("SELECT name FROM secrets")}
        if use_bbot:
            _write_bbot_config(store, settings.user_agent)
        done = {r["stage_key"] for r in db.all("SELECT stage_key FROM stages WHERE scan_id = ? AND status = 'done'", scan_id)}
    finally:
        db.close()
    run_dir = Path(scan["run_dir"])
    options = json.loads(scan["options"])
    snap = json.loads((run_dir / "scope" / "snapshot.json").read_text())
    runner = Runner(state.cfg.db_path, scan_id, run_dir, [v for v in secrets.values() if v])
    ACTIVE[scan_id] = runner
    c = Ctx(state=state, scan_id=scan_id, run_dir=run_dir, runner=runner, providers=providers or Providers(settings.user_agent),
            settings=settings, options=options, roots=snap["roots"], light_hosts=snap["light_hosts"],
            dns_hosts=snap["dns_hosts"], exclusions=snap["exclusions"], secrets=secrets, use_bbot=use_bbot,
            reuse_output=reuse_output)
    enabled = set(options.get("stages", [])) | {"consolidate"}
    _set_status(state, scan_id, "running", started_at=now())
    errors = {"any": False}

    async def run_one(key: str) -> None:
        runner.set_stage(key, "running")
        runner.event(key, f"Stage started: {next(s.title for s in STAGES if s.key == key)}")
        try:
            summary = await STAGE_FUNCS[key](c)
            runner.set_stage(key, "done", summary=json.dumps(summary))
            runner.event(key, "Stage complete: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in summary.items()))
        except StageSkip as exc:
            runner.set_stage(key, "skipped", summary=json.dumps({"reason": str(exc)}))
            runner.event(key, f"Skipped: {exc}", "warn")
        except StageCancelled:
            raise
        except Exception as exc:
            errors["any"] = True
            runner.set_stage(key, "failed", summary=json.dumps({"error": f"{type(exc).__name__}: {exc}"[:500]}))
            runner.event(key, f"Stage failed: {type(exc).__name__}: {exc}", "error")

    try:
        queue: list[str] = []
        for key in STAGE_KEYS:
            if only is not None and key not in only:
                continue
            if only is None and key in done:
                runner.event(key, "Already complete; skipping on resume.")
                continue
            if key not in enabled:
                runner.set_stage(key, "skipped", summary=json.dumps({"reason": "turned off in options"}))
                continue
            queue.append(key)
        # Run stages side by side where nothing they need is still waiting or running (see STAGE_DEPS)
        running: dict[asyncio.Task, str] = {}
        cancelled = False
        while queue or running:
            if runner.paused and not running:
                await runner.wait_while_paused()
            if not runner.cancelled and not runner.paused:
                busy = set(queue) | set(running.values())
                for key in list(queue):
                    if len(running) >= MAX_PARALLEL_STAGES:
                        break
                    if not (STAGE_DEPS.get(key, set()) & (busy - {key})):
                        queue.remove(key)
                        running[asyncio.create_task(run_one(key))] = key
                        busy = set(queue) | set(running.values())
            if not running:
                break
            finished, _ = await asyncio.wait(running, timeout=3, return_when=asyncio.FIRST_COMPLETED)
            for t in finished:
                running.pop(t)
                if isinstance(t.exception(), StageCancelled):
                    cancelled = True
            if cancelled or runner.cancelled:
                runner.cancel()
                if running:
                    await asyncio.wait(running)
                raise StageCancelled()
        errors = errors["any"]
        db = state.db()
        try:
            st = {r["stage_key"]: r["status"] for r in db.all("SELECT stage_key, status FROM stages WHERE scan_id = ?", scan_id)}
        finally:
            db.close()
        unfinished = [k for k in enabled if st.get(k) in ("pending", "cancelled", "running")]
        failed = [k for k, v in st.items() if v == "failed"]
        final = "cancelled" if unfinished else "completed_with_errors" if (errors or failed) else "completed"
        _set_status(state, scan_id, final, finished_at=now())
        if final in ("completed", "completed_with_errors"):
            db = state.db()
            try:
                from .scan_view import stamp_first_seen
                stamp_first_seen(db, scan_id)
            finally:
                db.close()
            await _maybe_autorun_ai(state, scan_id, runner)
            await _maybe_notify(state, scan_id, runner)
    except StageCancelled:
        db = state.db()
        try:
            db.run("UPDATE stages SET status = 'cancelled', finished_at = ? WHERE scan_id = ? AND status IN ('running', 'waiting')",
                   now(), scan_id)
        finally:
            db.close()
        runner.event(None, "Scan cancelled.", "warn")
        _set_status(state, scan_id, "cancelled", finished_at=now())
    except Exception as exc:
        runner.event(None, f"Pipeline error: {type(exc).__name__}: {exc}", "error")
        _set_status(state, scan_id, "failed", finished_at=now())
    finally:
        ACTIVE.pop(scan_id, None)


# What each stage needs finished first. Everything else can run alongside other stages.
MAX_PARALLEL_STAGES = 5


def estimate_minutes(options: dict, snap: dict) -> dict[str, float]:
    n_light, n_dns, n_roots = len(snap["light_hosts"]), len(snap["dns_hosts"]), len(snap["roots"])
    st = set(options.get("stages", []))
    zap_hosts = min(int(options.get("zap_max_hosts", 30)), max(1, int(n_light * 0.7)))
    per = {
        "bbot_light": 5 + (n_light + n_dns) * 0.08
                      + (min(int(options.get("bbot_active_max_hosts", 150)), n_light) * 0.4 if options.get("bbot_active") else 0),
        "zap": zap_hosts * (int(options.get("zap_spider_minutes", 3)) + int(options.get("zap_ajax_minutes", 3)) + 0.5) + 2,
        "tls": 1 + n_light / 150, "ports": 1 + n_light / 300, "email": 0.2 * n_roots, "gau": 3 * n_roots,
        "lookalikes": 2 * n_roots, "hibp": 0.2 * n_roots, "cloud": 1, "consolidate": 0.2,
        "cdn": 0.3, "cloudlist": 1, "feeds": 0.5 * n_roots + 0.5,
        "takeover": 1 + (n_light + n_dns) / 400 + (n_light / 60 if options.get("takeover_deep", True) else 0),
        "intel": 1 + n_light / 200, "squat": 2, "urlscan": 1 + 0.3 * n_roots, "spiderfoot": 45 * n_roots,
        "tech": 1 + n_light / 60, "port_check": 2 + n_light / 40,
        "dns": 1 + (n_light + n_dns) / 300 + (n_roots * 1.5 if options.get("dns_bruteforce") else 0),
        "tls_deep": int(options.get("testssl_max_hosts", 5)) * (9 if options.get("testssl_vuln_checks") else 4),
    }
    return {k: round(v, 1) for k, v in per.items() if k in st or k == "consolidate"}


def estimate_total(per: dict[str, float]) -> float:
    """Wall-clock minutes when stages run side by side: simulate the scheduler (deps + parallel cap)."""
    queue = [k for k in STAGE_KEYS if k in per]
    t, running, finish = 0.0, {}, {}
    while queue or running:
        busy = set(queue) | set(running)
        for k in list(queue):
            if len(running) >= MAX_PARALLEL_STAGES:
                break
            if not (STAGE_DEPS.get(k, set()) & (busy - {k})):
                queue.remove(k)
                running[k] = t + per[k]
                busy = set(queue) | set(running)
        if not running:
            break
        k = min(running, key=running.get)
        t = running.pop(k)
        finish[k] = t
    return t


def mark_interrupted(db: DB) -> int:
    """On startup: scans left running by a restart are marked interrupted (resumable)."""
    n = db.run("UPDATE scans SET status = 'interrupted' WHERE status = 'running'").rowcount
    db.run("UPDATE scans SET status = 'draft' WHERE status = 'discovering'")
    db.run("UPDATE stages SET status = 'cancelled' WHERE status IN ('running', 'waiting')")
    return n
