"""Where a scan runs: `run_scan`, and the whole-scan helpers around it.

`run_scan` is the app's one entry into a scan: it builds the `Ctx`, runs the stages from the registry
side by side wherever their dependencies allow (the dependency graph is `asm/stages.py` STAGE_DEPS),
records each stage's status and events, and decides the scan's final status. `mark_interrupted` and
the wall-clock estimate for the options screen live here too — they are about a whole scan, not a
stage, so they don't belong to any one stage module.
"""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
from collections.abc import Coroutine
from pathlib import Path

from ..db import DB, now
from ..discovery import Providers, _write_bbot_config
from ..leaked_secrets import scrub_tree
from ..runner import ACTIVE, TASKS, Runner, StageCancelled
from ..secrets_store import SecretStore
from ..settings_model import Settings
from ..stages import STAGE_DEPS, STAGE_KEYS, STAGES, UNSHOWN
from .context import Ctx, StageSkip
from .stages import STAGE_FUNCS
from .stages._common import settle_late_hosts
from .stages.zap import clean_reports, zap_home

log = logging.getLogger("asm.run")


# ---- orchestration ----------------------------------------------------------------------

async def _maybe_notify(state, scan_id: str, runner) -> None:
    """Best-effort: POST a scan-completion summary (notify_webhook) and new-critical events
    (notify_events_webhook), each only if its secret is set. Never raises."""
    try:
        from .. import notifier
        from ..secrets_store import SecretStore
    except Exception:
        return
    db = state.db()
    try:
        store = SecretStore(db, state.master_key)
        for secret, send in (("notify_webhook", notifier.notify_scan_complete), ("notify_events_webhook", notifier.notify_critical_events)):
            url = store.get(secret)
            if not url:
                continue
            try:
                status = await asyncio.to_thread(send, db, scan_id, url)
                if status:
                    runner.event(None, f"Notification sent: {status}")
            except Exception as exc:  # noqa: BLE001  (one endpoint failing doesn't stop the other)
                try:
                    runner.event(None, f"Notification skipped: {type(exc).__name__}: {exc}", "warn")
                except Exception:
                    pass
    except Exception:  # noqa: BLE001
        pass
    finally:
        db.close()


async def _maybe_autorun_ai(state, scan_id: str, runner) -> None:
    """After a scan completes, optionally draft AI summaries. Fully best-effort:
    off by default, and any failure is logged to the scan, never raised."""
    try:
        from .. import ai
        from ..secrets_store import SecretStore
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


def start_task(state, scan_id: str, pipeline: Coroutine) -> asyncio.Task:
    """Run a scan's pipeline in the background. The scan counts as running from here, not from the task's first step, so
    its options can't change between the caller's checks and the pipeline reading them (#298)."""
    db = state.db()
    try:
        was = db.one("SELECT status FROM scans WHERE id = ?", scan_id)["status"]
    finally:
        db.close()
    _set_status(state, scan_id, "running", started_at=now())
    task = TASKS[scan_id] = asyncio.create_task(pipeline)

    def ended(t: asyncio.Task) -> None:
        if t.cancelled() or TASKS.get(scan_id) is not t:      # the app is stopping (see mark_interrupted), or a newer run took over
            return
        exc = t.exception()
        if exc:                          # run_scan reports its own failures, except those before its first stage
            log.error("scan %s could not start", scan_id, exc_info=exc)
            ACTIVE.pop(scan_id, None)
        db = state.db()
        try:
            if exc:
                db.run("INSERT INTO events (scan_id, ts, stage_key, level, message) VALUES (?, ?, NULL, 'error', ?)", scan_id, now(),
                       f"The scan could not start: {type(exc).__name__}. The server log has the details.")
            db.run("UPDATE scans SET status = ?, finished_at = ? WHERE id = ? AND status = 'running'",
                   was if was in ("interrupted", "cancelled") else "failed", now(), scan_id)      # those can still be resumed
        finally:
            db.close()
    task.add_done_callback(ended)
    return task


async def run_scan(state, scan_id: str, only: list[str] | None = None, providers=None, use_bbot: bool = True,
                   reuse_output: bool = False) -> None:
    db = state.db()
    try:
        scan = db.one("SELECT * FROM scans WHERE id = ?", scan_id)
        settings = Settings.model_validate(db.get_setting("app", {}))
        store = SecretStore(db, state.master_key)
        secrets = {r["name"]: store.get(r["name"]) for r in db.all("SELECT name FROM secrets")}
        if use_bbot:
            _write_bbot_config(store, settings.user_agent)
        from ..scan_view import note_unreached
        note_unreached(db, scan_id)
        done = {r["stage_key"] for r in db.all("SELECT stage_key FROM stages WHERE scan_id = ? AND status = 'done'", scan_id)}
    finally:
        db.close()
    run_dir = Path(scan["run_dir"])
    options = json.loads(scan["options"])
    snap = json.loads((run_dir / "scope" / "snapshot.json").read_text())
    runner = Runner(state.cfg.db_path, scan_id, run_dir, [v for v in secrets.values() if v])
    runner.secrets = secrets
    ACTIVE[scan_id] = runner
    c = Ctx(state=state, scan_id=scan_id, run_dir=run_dir, runner=runner, providers=providers or Providers(settings.user_agent),
            settings=settings, options=options, roots=snap["roots"], light_hosts=snap["light_hosts"],
            dns_hosts=snap["dns_hosts"], exclusions=snap["exclusions"], secrets=secrets, use_bbot=use_bbot,
            reuse_output=reuse_output)
    enabled = set(options.get("stages", [])) | {"consolidate"}
    _set_status(state, scan_id, "running", started_at=now())
    errors = {"any": False}

    def stored(key: str, summary: dict) -> str:
        dropped = sorted(c.dropped_modules.get(key, ()))
        limited = list(c.over_limit.get(key, ()))
        partial = sorted(c.partial_passes.get(key, ()))      # a later comparison mustn't count what these didn't reach as checked (#434)
        lost, found = c.not_reached.get(key), c.reached.get(key)
        return json.dumps({**summary, **({"modules_dropped": dropped} if dropped else {}), **({"over_limit": limited} if limited else {}),
                           **({"partial_passes": partial} if partial else {}), **({"not_reached": lost} if lost is not None else {}),
                           **({"reached": found} if found else {})})

    async def run_one(key: str) -> None:
        runner.set_stage(key, "running")
        runner.event(key, f"Stage started: {next(s.title for s in STAGES if s.key == key)}")
        try:
            if next(s.traffic for s in STAGES if s.key == key) in ("light", "active"):
                await settle_late_hosts(c)
            summary = await STAGE_FUNCS[key](c)
            runner.set_stage(key, "done", summary=stored(key, summary))
            runner.event(key, "Stage complete: " + ", ".join(f"{k.replace('_', ' ')} {', '.join(v) if isinstance(v, list) else v}" for k, v in summary.items() if k not in UNSHOWN))
        except StageSkip as exc:
            runner.set_stage(key, "skipped", summary=stored(key, {"reason": str(exc)}))
            runner.event(key, f"Skipped: {exc}", "warn")
        except StageCancelled:
            raise
        except Exception as exc:
            errors["any"] = True
            runner.set_stage(key, "failed", summary=stored(key, {"error": f"{type(exc).__name__}: {exc}"[:500]}))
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
                from ..scan_view import stamp_first_seen
                from .. import cmdb
                stamp_first_seen(db, scan_id)
                cmdb.apply_to_triage(db, scan_id)      # after carry-forward, so a carried entry wins (#36)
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


# new_hosts is near zero because the estimate is for a scan about to start after discovery, when the stage skips itself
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
        "cdn": 0.3, "attacker_ips": 0.1, "registration": 0.1 * n_roots, "new_certs": 0.5 * n_roots, "new_hosts": 0.1, "cloudlist": 1, "feeds": 0.5 * n_roots + 0.5,
        "takeover": 1 + (n_light + n_dns) / 400 + (n_light / 60 if options.get("takeover_deep", True) else 0),
        "intel": 1 + n_light / 200, "squat": 2, "urlscan": 1 + 0.3 * n_roots, "spiderfoot": 45 * n_roots,
        "tech": 1 + n_light / 60, "port_check": 2 + n_light / 40, "agent_probe": 1, "service_auth": 1, "buckets": 1 + 0.4 * n_roots, "admin_pages": 1 + min(n_light, 150) / 40, "js_keys": 1 + min(n_light, 150) / 25, "api_docs": 1 + min(n_light, 150) / 45, "code_secrets": 15,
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
    """On startup: scans left running by a restart are marked interrupted (resumable). Their tools were
    killed with them, so what those left on disk is cleaned of secrets here (#294, #291, #302, #316)."""
    for r in db.all("SELECT run_dir FROM scans WHERE status IN ('running', 'discovering')"):
        clones = Path(r["run_dir"]) / "code_secrets" / "scan"      # that stage deletes it when it ends
        for clean, folder in ((scrub_tree, Path(r["run_dir"]) / "bbot"), (clean_reports, Path(r["run_dir"]) / "zap"),
                              (shutil.rmtree, zap_home(Path(r["run_dir"]))), (shutil.rmtree, clones)):
            try:
                if folder.exists():
                    clean(folder)
            except OSError as exc:
                log.warning("couldn't clean the %s files of an interrupted scan: %s", folder.parent.name if folder == clones else folder.name, type(exc).__name__)
    n = db.run("UPDATE scans SET status = 'interrupted' WHERE status = 'running'").rowcount
    db.run("UPDATE scans SET status = 'draft' WHERE status = 'discovering'")
    db.run("UPDATE stages SET status = 'cancelled' WHERE status IN ('running', 'waiting')")
    return n
