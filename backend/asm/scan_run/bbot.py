"""The BBOT helper layer: one scoped BBOT pass (dry-run gate, module self-heal, idle watchdog) and the
small constants around it. Every stage that runs BBOT goes through `_bbot_pass`."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path

from ..allowlist import FORBIDDEN_BBOT_MODULES, NEVER_BBOT_MODULES
from ..discovery import BBOT_EXCLUDE_FLAGS, bbot_finished, parse_bbot_events
from ..db import DB
from ..runner import StageFailed
from .context import Ctx
from .events import ev_data
from .intake import _repoint, _rotate, _sev, bbot_confidence

DNS_ONLY_MODULES = ["baddns"]

# A BBOT pass that produces no new events for this long is treated as wedged and reaped (results kept).
# Long enough to sit through a single slow request/OOB wait, short enough that a true hang costs minutes.
BBOT_IDLE_TIMEOUT_S = 180


def _bbot_progress_line(line: str) -> bool:
    """False for BBOT's idle heartbeat lines, so a pass that only emits them is seen as making no progress.
    When a module is genuinely working, events complete ('N processed' with N>0) or other lines appear,
    which reset the idle watchdog; a wedged module prints only these three with no forward motion."""
    if "No events in queue (0 processed" in line:        # nothing completed in the last interval
        return False
    if "Modules running (" in line:                      # per-module status tally
        return False
    if "Events produced so far:" in line:                # cumulative tally (unchanged while wedged)
        return False
    return True


def _note_dropped(c: Ctx, stage: str, modules: Iterable[str]) -> None:
    c.dropped_modules.setdefault(stage, set()).update(modules)


def _setup_failed(log: Path, start: int, modules: list[str]) -> set[str]:
    """The requested modules that failed to load or set up in the run logged from byte `start`: BBOT carries on without them."""
    if not log.exists():
        return set()
    with log.open("rb") as fh:
        fh.seek(start)
        text = fh.read().decode("utf-8", errors="replace")
    names = re.findall(r"^\[\w+\] Setup (?:soft|hard)-failed for ([\w-]+):", text, re.M)
    for line in re.findall(r"^\[\w+\] Failed to load [\d,]+ scan modules: (.+)", text, re.M):
        names += re.split(r"[,\s]+", line)
    return set(names) & set(modules)


def _is_result(ev: dict) -> bool:
    """Did a BBOT module report this? Before any module runs, BBOT 3.1.1 writes the scan itself, its targets (module SEED) and
    their DNS records (module NS, SOA, MX and so on, or host), and `speculate` guesses and `asn` lookups from those: none of that is a check.
    The takeover passes write nothing more unless they find a problem, so for them silence is only good news if the pass finished."""
    module = str(ev.get("module") or "")
    return ev.get("type") != "SCAN" and not module.isupper() and module not in ("speculate", "host", "asn")


def _keep_partial(c: Ctx, stage: str, name: str, out: Path, why: str) -> Path:
    """What a pass that didn't finish found, or a failed stage if that is nothing: its silence isn't a clean result."""
    if not any(_is_result(ev) for ev in parse_bbot_events(out)):               # (#374)
        out.unlink(missing_ok=True)                         # so re-reading saved output can't take it for one either
        raise StageFailed(f"BBOT pass {name} {why} before it found anything, so this is not a clean result")
    c.partial_passes.setdefault(stage, set()).add(name)
    c.runner.event(stage, f"BBOT pass {name} stopped early; keeping the results gathered so far, and earlier findings it didn't reach.", "warn")
    return out


def _web_and_ip(c: Ctx, db: DB, targets: list[str]) -> dict[str, set[str]]:
    """Which of `targets` are now assets shown to be live ("web"), and which have an address ("ip")."""
    rows = [r for r in db.all("SELECT host, is_live, ips FROM assets WHERE scan_id = ?", c.scan_id) if r["host"] in set(targets)]
    return {"web": {r["host"] for r in rows if r["is_live"]}, "ip": {r["host"] for r in rows if json.loads(r["ips"])}}


def _note_not_reached(c: Ctx, db: DB, stage: str, targets: list[str]) -> None:
    """Which of a broken-off pass's targets it never showed to be live, or gave an address: later stages can't check those (#441)."""
    c.not_reached[stage] = {need: sorted(set(targets) - got) for need, got in _web_and_ip(c, db, targets).items()}


def _note_reached(c: Ctx, db: DB, stage: str, targets: list[str]) -> None:
    """The other side: what a later pass got to, so an earlier broken-off one no longer counts against it."""
    c.reached[stage] = {need: sorted(got) for need, got in _web_and_ip(c, db, targets).items()}


async def _bbot_pass(c: Ctx, name: str, hosts: list[str], modules: list[str], active: bool = False,
                     stage: str = "bbot_light") -> Path | None:
    if not hosts:
        return None
    existing = c.run_dir / "bbot" / name / "output.json"
    record = c.run_dir / "bbot" / f"{name}_dropped_modules.json"     # so re-reading the output still knows what the pass lacked
    c.runner.scrub(stage, existing.parent)               # an earlier pass that was killed never got to clean up after itself
    tfile = c.run_dir / "scope" / f"{name}_targets.txt"         # written when the pass runs
    if c.reuse_output and not tfile.exists():
        c.runner.event(stage, f"BBOT pass {name} hasn't run in this scan, so there is no output of it to read; re-run the stage to include it.", "warn")
        return None
    if c.reuse_output and not (existing.exists() and existing.stat().st_size):
        raise StageFailed(f"BBOT pass {name} has no saved output to read again; re-run the stage instead")
    if c.reuse_output:
        c.runner.event(stage, f"Re-reading the saved output of BBOT pass {name} (not re-scanning).")
        try:
            _note_dropped(c, stage, json.loads(record.read_text()))
        except FileNotFoundError:
            pass
        except ValueError:
            c.runner.event(stage, f"Can't tell which modules BBOT pass {name} went without: {record.name} is damaged.", "warn")
        return existing if bbot_finished(existing) else _keep_partial(c, stage, name, existing, "was stopped")
    tfile = c.file(f"scope/{name}_targets.txt")
    tfile.write_text("\n".join(hosts) + "\n")
    out_root = c.run_dir / "bbot"
    if moved := _rotate(out_root / name):
        db = c.db()
        try:
            _repoint(db, c.scan_id, name, moved)
        finally:
            db.close()
    record.unlink(missing_ok=True)

    def _build(mods: list[str]) -> list[str]:
        b = ["bbot", "-t", str(tfile)]
        if c.exclusions:
            b += ["-b", str(c.run_dir / "scope" / "blacklist.txt")]
        if active:
            # Active enumeration/vuln pass. The curated ACTIVE-tier modules are driven by -m only: no -f flag
            # selection, because -f active would pull in BBOT's entire active module set (brute-forcers and
            # all). portscan is excluded (the gated naabu stage owns port scanning) and the credential/content
            # brute-forcers are excluded by name as defence-in-depth should a dependency try to enable them —
            # the NEVER tier is blocked by the allowlist and the dry-run gate regardless.
            b += ["--strict-scope", "-m", *mods, "-em", "portscan", "webbrute", "webbrute_shortnames",
                  "-om", "json", "asset_inventory", "-o", str(out_root), "-n", name,
                  "-y", "--force", "--no-deps", "--no-color"]
        else:
            b += ["--strict-scope", "-m", *mods, "-ef", *BBOT_EXCLUDE_FLAGS, "-em", "portscan",
                  "-om", "json", "asset_inventory", "-o", str(out_root), "-n", name,
                  "-y", "--force", "--no-deps", "--no-color"]
        return b

    log = c.run_dir / "logs" / f"{stage}.log"

    async def _dry(mods: list[str]) -> tuple[str, str]:
        start = log.stat().st_size if log.exists() else 0
        await c.runner.run(stage, _build(mods) + ["--dry-run"], 300, allow_active=active,
                           line_filter=lambda l: "Loaded" in l or "[ERRR]" in l or "[CRIT]" in l)
        # start is a byte offset: slice bytes, then decode (earlier runs may have left multi-byte characters)
        txt = log.read_bytes()[start:].decode("utf-8", errors="replace") if log.exists() else ""
        ld = " ".join(l for l in txt.splitlines() if "Loaded" in l and "modules" in l)
        return txt, ld

    # Dry run first: confirm the exact module list BBOT will load contains nothing forbidden.
    # Module names drift between BBOT versions (2.x -> 3.0 renamed and removed many), and a single
    # unknown name makes BBOT refuse to start. So drop any module BBOT reports as unknown and retry,
    # looping until the list loads or nothing is left — the pass runs with whatever modules this BBOT
    # build actually has instead of failing the whole stage on one stale name.
    cur = list(modules)
    dropped: list[str] = []
    text, loaded = await _dry(cur)
    for _ in range(len(modules) + 1):
        if "scan modules" in loaded:
            break
        unknown = re.findall(r'[Cc]ould not find scan module "([^"]+)"', text)
        if not unknown:
            break
        cur = [m for m in cur if m not in unknown]
        dropped += unknown
        if not cur:
            break
        text, loaded = await _dry(cur)
    if dropped:
        _note_dropped(c, stage, dropped)
        c.runner.event(stage, f"This BBOT build does not have module(s) {', '.join(sorted(set(dropped)))}; "
                              f"skipping them and continuing with the rest.", "warn")
    if "scan modules" not in loaded:
        if dropped and not cur:
            c.runner.event(stage, "None of the requested modules are available in this BBOT build; "
                                  "skipping this pass.", "warn")
            return None
        errs = [l.strip() for l in text.splitlines() if "[ERRR]" in l or "[CRIT]" in l]
        raise StageFailed("BBOT would not start: " + (errs[0] if errs else "no modules loaded in the dry run"))
    modules = cur
    base = _build(modules)
    forbidden = NEVER_BBOT_MODULES if active else FORBIDDEN_BBOT_MODULES
    bad = sorted(m for m in forbidden if re.search(rf"[(,\s]{re.escape(m)}[,)\s]", loaded))
    if bad:
        raise StageFailed(f"dry run would load forbidden modules: {', '.join(bad)}")
    # The active pass can wedge on a single slow module (e.g. generic_ssrf waiting out OOB callbacks
    # against dead ports), so cap it tighter than the passive passes — a hung module reaps quickly and
    # the results gathered so far are kept. Both honour a settings override on the bbot_light stage.
    # The idle watchdog is the snappy path: a pass that stops producing events for BBOT_IDLE_TIMEOUT_S
    # is reaped (results kept) long before the outer budget, so a hang costs minutes, not the full clock.
    budget = c.timeout(stage, 30 if active else 90)
    start = log.stat().st_size if log.exists() else 0
    try:
        rc = await c.runner.run(stage, base, budget, allow_active=active,
                                idle_timeout_s=BBOT_IDLE_TIMEOUT_S, is_progress=_bbot_progress_line,
                                line_filter=lambda l: any(t in l for t in ("[INFO]", "[WARN]", "[ERRR]", "[SUCC]", "[FINDING]", "[VULN")))
    except StageFailed as exc:
        if str(exc) != "timeout":
            raise
        # BBOT writes output.json as it goes: keep what it found rather than losing the whole pass
        # (the runner already logged why it stopped — idle watchdog or the outer time budget).
        partial = out_root / name / "output.json"           # a pass can finish and then hang while it shuts down
        return partial if bbot_finished(partial) else _keep_partial(c, stage, name, partial, "ran out of time")
    finally:                                  # finished, timed out or cancelled: BBOT writes secrets it finds into its own files
        c.runner.scrub(stage, out_root / name)
        failed = _setup_failed(log, start, modules)
        if failed:
            _note_dropped(c, stage, failed)
            c.runner.event(stage, f"BBOT module(s) {', '.join(sorted(failed))} could not start, so their checks did not run.", "warn")
        if dropped or failed:
            c.file(f"bbot/{record.name}").write_text(json.dumps(sorted({*dropped, *failed})))
    out = out_root / name / "output.json"
    if rc != 0:
        c.runner.event(stage, f"BBOT pass {name} exited with code {rc}", "warn")
    if not out.exists():
        raise StageFailed(f"BBOT pass {name} produced no output (exit code {rc}); see the log")
    return out if bbot_finished(out) else _keep_partial(c, stage, name, out, "stopped with an error")


async def run_baddns(c: Ctx, hosts: list[str], stage: str = "takeover") -> list[dict]:
    """Run BBOT's baddns over the given (live) hosts and return takeover findings.

    baddns sends only DNS lookups and a little HTTP metadata, so this is light-touch, not an active scan. It
    catches dangling records on *live* hosts that resolve to a third-party/SaaS target (e.g. a CNAME to
    sites.framer.app or *.herokuapp.com) — the class the default dnsonly pass and dnsReaper can miss.
    """
    if not c.use_bbot or not hosts:
        return []
    out = await _bbot_pass(c, "baddns", sorted(set(hosts)), DNS_ONLY_MODULES, stage=stage)
    rel = str(out.relative_to(c.run_dir)) if out else None
    found: list[dict] = []
    for ev in parse_bbot_events(out) if out else []:
        if ev.get("type") not in ("FINDING", "VULNERABILITY"):
            continue
        host = (ev.get("host") or "").lower()
        mod = ev.get("module", "")
        d = ev_data(ev)
        d = d if isinstance(d, dict) else {"description": str(d or "")}
        desc = d.get("description") or json.dumps(d)[:300]
        if "baddns" not in mod and "takeover" not in desc.lower() and "dangling" not in desc.lower():
            continue
        sev = _sev(d.get("severity")) if d.get("severity") else ("high" if "takeover" in desc.lower() else "medium")
        found.append({"host": host, "severity": sev, "title": desc[:400], "url": d.get("url"), "efile": rel,
                      "confidence": bbot_confidence(d, desc)})
    return found
