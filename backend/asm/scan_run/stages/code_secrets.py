"""Opt-in secret scan of an organisation's public GitHub repositories (#268), using BBOT's own github_org and
trufflehog modules (already in the image) with `only_verified`.

ACTIVE: trufflehog tests each candidate secret against the service that issued it, so a live key is proven live
but the issuer sees the request. The operator names the organisation (`github_org`, never guessed from the domain)
and confirms before anything runs. Only a verified secret is a finding. Secret values are never stored: the
evidence is the detector, the repository, the file and line, and a masked hint; BBOT's raw output, the stage
log and BBOT's own logs are scrubbed after the run, however it ends, and only the redacted list is kept (code_secrets/findings.json).
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from ...discovery import BBOT_EXCLUDE_FLAGS, parse_bbot_events
from ...runner import StageFailed
from ..context import Ctx, StageSkip
from ..events import ev_data
from ..intake import _clear, _finding

STAGE = "code_secrets"
ORG_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
MAX_FINDINGS = 50
# BBOT's global logs (bbot.log, bbot.debug.log). Not relocated: BBOT keeps its pre-installed tools under the same home.
BBOT_LOG_DIR = Path.home() / ".bbot" / "logs"
LEAKY = ("[FINDING]", "[VULN", "Secret Found", "Secret: [")      # BBOT log lines that carry a secret value


def bbot_argv(c: Ctx, org: str) -> list[str]:
    out = c.run_dir / STAGE
    return ["bbot", "-t", f"ORG:{org}", "-m", "github_org", "trufflehog",
            "-c", "modules.trufflehog.only_verified=true", "modules.github_org.include_members=false",
            "modules.github_org.include_member_repos=false",
            "-ef", *BBOT_EXCLUDE_FLAGS, "-em", "portscan", "-om", "json", "-o", str(out), "-n", "scan",
            "-y", "--force", "--no-deps", "--no-color"]


def mask(raw: str) -> str:
    """A hint that lets an owner recognise the key without exposing it: four characters and the length."""
    return f"{raw[:4]}… ({len(raw)} characters)" if len(raw) >= 12 else "redacted"


def redact_event(ev: dict) -> dict | None:
    """The stored form of one BBOT trufflehog event, or None if it isn't a verified secret. Nothing from the
    secret's value survives but its mask."""
    if ev.get("type") not in ("FINDING", "VULNERABILITY"):
        return None
    d = ev_data(ev)
    text = str(d.get("description") if isinstance(d, dict) else d or "")
    if not text.startswith("Verified") or "Detector Type" not in text:
        return None
    pick = lambda rx: (m.group(1).strip() if (m := re.search(rx, text, re.S)) else "")   # noqa: E731
    secret = pick(r"Secret: \[(.*?)\] (?:Details|$)") or pick(r"Raw result: \[(.*?)\]")
    details = pick(r"Details: \[(.*)\]\s*$")
    field = lambda k: (m.group(1) if (m := re.search(rf"['\"]?{k}['\"]?\s*[:=]\s*['\"]?([^'\",}}\]]+)", details)) else "")   # noqa: E731
    return {"detector": pick(r"Detector Type: \[([^\]]*)\]")[:60] or "unknown",
            "repo": (field("repository") or field("link"))[:200], "file": field("file")[:200],
            "line": field("line")[:10], "commit": field("commit")[:12], "hint": mask(secret)}


def scrub_log(path) -> None:
    """Drop the lines of a log that carry a secret (the runner logs every line BBOT prints; BBOT keeps its own logs too)."""
    try:
        if path.is_file():
            keep = [ln for ln in path.read_text(errors="replace").splitlines() if not any(t in ln for t in LEAKY)]
            path.write_text("\n".join(keep) + ("\n" if keep else ""))
    except OSError:
        pass                                  # shortcut: a log we can't rewrite is left as is, upgrade if that ever happens


async def st_code_secrets(c: Ctx) -> dict:
    org = str(c.options.get("github_org") or "").strip()
    if not org:
        raise StageSkip("no GitHub organisation set (add one in this stage's options)")
    if not ORG_RE.fullmatch(org):
        raise StageSkip("not a valid GitHub organisation name")
    await c.runner.await_confirmation(STAGE, f"Waiting for you to confirm the code-secrets scan of github.com/{org}. It reads the "
                                             "organisation's public repositories and tests any secret it finds against the service "
                                             "that issued it (verification), so those services see the request. Secret values are never stored.")
    c.runner.event(STAGE, f"ACTIVE: scanning github.com/{org} for verified secrets. Values are redacted.", "warn")
    out = c.run_dir / STAGE
    found: list[dict] = []
    try:
        try:
            rc = await c.runner.run(STAGE, bbot_argv(c, org), c.timeout(STAGE, 45),
                                    line_filter=lambda ln: any(t in ln for t in ("[WARN]", "[ERRR]", "[SUCC]")) and not any(t in ln for t in LEAKY))
        except StageFailed as exc:
            if str(exc) != "timeout":
                raise
            c.runner.event(STAGE, "The scan stopped early; keeping what it found.", "warn")
            rc = 0
        raw = out / "scan" / "output.json"
        if not raw.exists():
            raise StageFailed(f"BBOT produced no output (exit code {rc}); see the log")
        for ev in parse_bbot_events(raw):
            r = redact_event(ev)
            if r and r not in found:
                found.append(r)
    finally:                                                 # whatever happened: cancelled, failed or done
        shutil.rmtree(out / "scan", ignore_errors=True)      # the raw events hold the secrets themselves
        scrub_log(c.run_dir / "logs" / f"{STAGE}.log")
        for p in BBOT_LOG_DIR.glob("*.log"):
            scrub_log(p)
    found = found[:MAX_FINDINGS]
    (out / "findings.json").write_text(json.dumps(found, indent=1))
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "trufflehog")
            for f in found:
                where = ", ".join(x for x in (f["repo"], f["file"] and f"file {f['file']}", f["line"] and f"line {f['line']}",
                                              f["commit"] and f"commit {f['commit']}") if x)
                _finding(db, c.scan_id, "exposure", "critical", f"Verified {f['detector']} secret in a public GitHub repository", c.roots[0], "trufflehog",
                         f"trufflehog verified this secret is live with its issuer. Location: {where or 'see findings.json'}. "
                         f"The value is not stored (hint: {f['hint']}). Revoke and rotate it, then remove it from the history.",
                         efile=f"{STAGE}/findings.json", confidence="confirmed")
    finally:
        db.close()
    return {"organisation": org, "verified": len(found)}
