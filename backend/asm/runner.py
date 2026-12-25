"""Runs allowlisted tool commands as subprocesses, streaming output into the events table.

Every command goes through allowlist.validate() first. Child processes get a minimal
environment, their own process group (so cancel kills the whole tree), a timeout, and
secret values, ours and any a tool discovers, are masked out of every stored log line.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import signal
import time
from pathlib import Path
from collections.abc import Callable

from .allowlist import CommandRejected, Ctx, validate
from .db import DB, now
from .leaked_secrets import hide, scrub_tree
from .secrets_store import mask

import re

MAX_LINE = 2000
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
BASE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "JAVA_HOME", "_JAVA_OPTIONS", "TZ")


def reach_lists(summary: str | None) -> dict:
    """A stored summary's record of which hosts a BBOT stage did and didn't get to, which outlives an unfinished re-run (#465)."""
    return {k: v for k, v in json.loads(summary or "{}").items() if k in ("not_reached", "reached")}


def _carry_reach(stage: str, status: str, old: dict, new: dict) -> dict:
    """The summary to store at the end of a stage, given the lists kept from the runs before."""
    asked = new.pop("asked", ())    # the hosts a complete re-enrichment run asked: dead ones are settled too
    if stage != "reenrich":         # a run that finished, or lists its own misses, says it all
        return new if status == "done" else {**old, **new}
    # re-enrichment only asks hosts that aren't assets yet, so its new lists add to the old ones
    # shortcut: a host only another stage reaches later stays listed (shown as not checked), until that matters
    out, got = {**old, **new}, new.get("reached", {})
    for key, drop in (("reached", {}), ("not_reached", {n: {*got.get(n, ()), *asked} for n in old.get("not_reached", {})})):
        was, now_ = old.get(key, {}), new.get(key, {})
        if was or now_:
            out[key] = {need: sorted(set(was.get(need, ())) - set(drop.get(need, ())) | set(now_.get(need, ())))
                        for need in {*was, *now_}}
    return out


class StageCancelled(Exception):
    pass


LOW_DISK = "low disk space"
STOP_CHECK_S = 5      # after a refused signal, how long a tool has to turn out to have exited


class StageFailed(Exception):
    pass


class Runner:
    """One per scan run. Tracks every live process (stages can run in parallel) so cancel stops them all."""

    def __init__(self, db_path: Path, scan_id: str, run_dir: Path, secret_values: list[str]):
        self.db_path = db_path
        self.scan_id = scan_id
        self.run_dir = run_dir
        self.secret_values = secret_values
        self.secrets: dict[str, str] = {}      # the keys this run reads, by name; a change in Settings updates them (#464)
        self.procs: set[asyncio.subprocess.Process] = set()
        self.cancelled = False
        self.paused = False
        self.paused_since: float | None = None
        self.paused_total = 0.0          # seconds spent paused, so time limits don't count pauses

    # ---- events -----------------------------------------------------------
    def event(self, stage: str | None, message: str, level: str = "info") -> None:
        msg = hide(mask(message, self.secret_values))[:MAX_LINE]
        db = DB(self.db_path)
        try:
            db.run("INSERT INTO events (scan_id, stage_key, ts, level, message) VALUES (?, ?, ?, ?, ?)",
                   self.scan_id, stage, now(), level, msg)
        finally:
            db.close()

    def _reach(self, db: DB, stage: str) -> dict:
        row = db.one("SELECT summary FROM stages WHERE scan_id = ? AND stage_key = ?", self.scan_id, stage)
        return reach_lists(row["summary"] if row else None)

    def set_stage(self, stage: str, status: str, **fields) -> None:
        db = DB(self.db_path)
        try:
            db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, ?) "
                   "ON CONFLICT(scan_id, stage_key) DO UPDATE SET status = excluded.status",
                   self.scan_id, stage, status)
            if status == "running" and not fields.get("keep_started"):
                # a (re)started stage begins with a clean slate: no leftover summary or error from an earlier run
                db.run("UPDATE stages SET started_at = ?, finished_at = NULL, exit_code = NULL, summary = ? "
                       "WHERE scan_id = ? AND stage_key = ?", now(), json.dumps(self._reach(db, stage)), self.scan_id, stage)
            elif status in ("done", "failed", "cancelled", "skipped"):
                db.run("UPDATE stages SET finished_at = ? WHERE scan_id = ? AND stage_key = ?", now(), self.scan_id, stage)
            for k, v in fields.items():
                if k == "summary":
                    v = json.dumps(_carry_reach(stage, status, self._reach(db, stage), json.loads(v)))
                if k in ("exit_code", "summary", "log_path"):
                    db.run(f"UPDATE stages SET {k} = ? WHERE scan_id = ? AND stage_key = ?", v, self.scan_id, stage)
        finally:
            db.close()

    def scrub(self, stage: str, folder: Path) -> None:
        """Clean a tool's own files of the secrets it found (#294). Reports a failure instead of raising: callers are in a `finally`."""
        try:
            scrub_tree(folder)
        except OSError as exc:
            self.event(stage, f"Couldn't remove leaked secrets from the files in {folder.name} ({type(exc).__name__}). Delete the scan if they matter.", "error")

    # ---- processes --------------------------------------------------------
    async def run(self, stage: str, argv: list[str], timeout_s: int, env: dict[str, str] | None = None,
                  line_filter: Callable[[str], bool] | None = None, cwd: Path | None = None,
                  stdout_file: Path | None = None, allow_active: bool = False,
                  idle_timeout_s: int | None = None, is_progress: Callable[[str], bool] | None = None,
                  clean: Callable[[str], str] | None = None, min_free: int = 0) -> int:
        """Run argv. stdout_file: write the tool's stdout there (for JSON output) instead of the log.
        clean: turns each line into what may be stored, for a tool whose output holds secrets. "" stores nothing.
        min_free: stop the tool (StageFailed LOW_DISK) once the run folder's disk has fewer free bytes than this.

        allow_active=True permits BBOT's active-tier modules/flags for this one command: set only by the pipeline
        when the scan explicitly requested an authorised active pass.
        """
        if self.cancelled:
            raise StageCancelled()
        ctx = Ctx(allowed_dirs=[self.run_dir], allow_active=allow_active)
        try:
            validate(argv, ctx)
        except CommandRejected as exc:
            self.event(stage, f"Command blocked by allowlist: {exc}", "error")
            raise StageFailed(str(exc)) from exc
        binary = shutil.which(argv[0]) or argv[0]
        child_env = {k: os.environ[k] for k in BASE_ENV_KEYS if k in os.environ}
        child_env.update(env or {})
        self.event(stage, "$ " + " ".join(argv), "cmd")
        log_path = self.run_dir / "logs" / f"{stage}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        out_fh = open(stdout_file, "wb") if stdout_file else None
        proc = await asyncio.create_subprocess_exec(
            binary, *argv[1:], stdout=out_fh or asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE if out_fh else asyncio.subprocess.STDOUT,
            stdin=asyncio.subprocess.DEVNULL, env=child_env, cwd=str(cwd or self.run_dir),
            start_new_session=True, limit=2**22,      # the longest line it can read; the default 64 KB fails the stage
        )
        self.procs.add(proc)
        if self.paused:                      # started while the scan is paused: hold it straight away
            self._signal(proc, signal.SIGSTOP)
        activity = [time.monotonic()]        # last time the tool made forward progress (for idle_timeout_s)
        pump = asyncio.create_task(self._pump(proc, stage, log_path, line_filter, is_progress, activity, clean))
        try:
            start, paused_at_start = time.monotonic(), self.paused_seconds()
            while True:
                done, _ = await asyncio.wait({pump}, timeout=2)
                if done:
                    pump.result()
                    break
                now = time.monotonic()
                if self.paused:              # don't let idle (or the clock's intent) accrue while paused
                    activity[0] = now
                active = now - start - (self.paused_seconds() - paused_at_start)
                if active > timeout_s:
                    pump.cancel()
                    self._kill(proc)
                    self.event(stage, f"Timed out after {timeout_s // 60} min; stopped.", "error")
                    raise StageFailed("timeout")
                if min_free and shutil.disk_usage(self.run_dir).free < min_free:
                    pump.cancel()
                    self._force_kill(proc)          # at once: it could write gigabytes more while it shuts down
                    self.event(stage, f"Stopped: less than {min_free / 1e9:.0f} GB of disk space is left.", "error")
                    raise StageFailed(LOW_DISK)
                if idle_timeout_s and (now - activity[0]) > idle_timeout_s:
                    pump.cancel()
                    self._kill(proc)
                    self.event(stage, f"No new activity for {idle_timeout_s // 60} min {idle_timeout_s % 60}s; "
                                      f"stopped and kept results so far.", "warn")
                    raise StageFailed("timeout")
            rc = await proc.wait()
        finally:
            if out_fh:
                out_fh.close()
            self.procs.discard(proc)
            if proc.returncode is None:
                self._kill(proc)
                # the caller cleans the tool's files next, so it must have stopped writing. _kill forces it after 10 s
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(proc.wait(), 15)
        if self.cancelled:
            raise StageCancelled()
        return rc

    async def _pump(self, proc, stage: str, log_path: Path, line_filter,
                    is_progress: Callable[[str], bool] | None = None, activity: list | None = None,
                    clean: Callable[[str], str] | None = None) -> None:
        stream = proc.stdout or proc.stderr
        assert stream is not None
        with open(log_path, "a", encoding="utf-8", errors="replace") as fh:
            async for raw in stream:
                line = ANSI_RE.sub("", raw.decode("utf-8", errors="replace")).rstrip()
                if clean is not None and not (line := clean(line)):
                    continue
                line = hide(mask(line, self.secret_values))
                fh.write(line + "\n")
                fh.flush()
                if activity is not None and line and (is_progress is None or is_progress(line)):
                    activity[0] = time.monotonic()        # forward progress: reset the idle watchdog
                if line and (line_filter is None or line_filter(line)):
                    self.event(stage, line[:MAX_LINE], "log")

    def _kill(self, p: asyncio.subprocess.Process) -> None:
        if not p or p.returncode is not None:
            return
        if self._killpg(p, signal.SIGTERM):
            asyncio.get_event_loop().call_later(10, self._force_kill, p)

    def _force_kill(self, p: asyncio.subprocess.Process) -> None:
        self._killpg(p, signal.SIGKILL)

    def _killpg(self, p: asyncio.subprocess.Process, sig: int) -> bool:
        """Signal the tool's process group. False if there is no such group any more."""
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            return False
        except PermissionError:
            # macOS also says this for a group that has exited but isn't reaped yet, so look again before reporting it
            asyncio.get_event_loop().call_later(STOP_CHECK_S, self._check_stopped, p)
        return True

    def _check_stopped(self, p: asyncio.subprocess.Process) -> None:
        if p.returncode is None:
            self.event(None, f"Couldn't stop or pause a tool (process {p.pid}: operation not permitted). It may still be running.", "error")

    def cancel(self) -> None:
        self.cancelled = True
        if self.paused:
            self.resume()                    # stopped processes can't act on SIGTERM
        for p in list(self.procs):
            self._kill(p)

    # ---- pause / resume -----------------------------------------------------
    def paused_seconds(self) -> float:
        return self.paused_total + (time.monotonic() - self.paused_since if self.paused and self.paused_since else 0.0)

    def pause(self) -> None:
        if self.paused:
            return
        self.paused, self.paused_since = True, time.monotonic()
        for p in list(self.procs):
            self._signal(p, signal.SIGSTOP)
        self.event(None, "Scan paused: running tools are frozen and no new stages will start.", "warn")

    def resume(self) -> None:
        if not self.paused:
            return
        self.paused_total += time.monotonic() - (self.paused_since or time.monotonic())
        self.paused, self.paused_since = False, None
        for p in list(self.procs):
            self._signal(p, signal.SIGCONT)
        self.event(None, "Scan resumed.", "info")

    def _signal(self, p, sig) -> None:
        if p.returncode is None:
            self._killpg(p, sig)

    async def await_confirmation(self, stage: str, prompt: str, timeout: float | None = None) -> None:
        """Hold `stage` at a checkpoint until the operator confirms it. Other stages carry on meanwhile.
        Cancelling the scan cancels the wait; no answer within `timeout` seconds (default CONFIRM_TIMEOUT_S) skips the stage.
        The timeout is wall-clock: time spent paused counts towards it."""
        from .scan_run.context import StageSkip       # scan_run imports this module
        gate = GATES[(self.scan_id, stage)] = asyncio.Event()
        self.set_stage(stage, "waiting")
        self.event(stage, prompt, "warn")
        deadline = time.monotonic() + (CONFIRM_TIMEOUT_S if timeout is None else timeout)
        try:
            while not gate.is_set():
                if self.cancelled:
                    raise StageCancelled()
                left = deadline - time.monotonic()
                if left <= 0:
                    raise StageSkip(CONFIRM_TIMED_OUT)
                try:
                    await asyncio.wait_for(gate.wait(), timeout=min(2, left))
                except TimeoutError:
                    pass
            if (self.scan_id, stage) in DECLINED:
                raise StageSkip(DECLINED_REASON)
        finally:
            GATES.pop((self.scan_id, stage), None)
            DECLINED.discard((self.scan_id, stage))
        self.set_stage(stage, "running", keep_started=True)

    async def wait_while_paused(self) -> None:
        while self.paused and not self.cancelled:
            await asyncio.sleep(1)


# Live runners by scan id (single process, so a dict is enough)
ACTIVE: dict[str, Runner] = {}
TASKS: dict[str, asyncio.Task] = {}
# Confirmation checkpoints before a stage sends active traffic (#121): (scan id, stage key) -> event the operator
# sets through POST /api/scans/{id}/stages/{stage}/confirm (ZAP's host choice goes through /zap/confirm).
GATES: dict[tuple[str, str], asyncio.Event] = {}
CONFIRM_TIMEOUT_S = 24 * 3600     # an unanswered checkpoint gives the scan slot back after a day
CONFIRM_TIMED_OUT = "confirmation timed out"
DECLINED: set[tuple[str, str]] = set()     # checkpoints the operator answered "skip this stage"
DECLINED_REASON = "skipped by the operator at the confirmation step"


def waiting_stages(scan_id: str) -> list[str]:
    return sorted(stage for sid, stage in GATES if sid == scan_id)
# ZAP progress: scan id -> {"hosts": [...], "current": n, "job": str}
ZAP_PROGRESS: dict[str, dict] = {}
