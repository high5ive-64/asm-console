"""Opt-in secret scan of an organisation's public GitHub repositories (#268, #291), using the trufflehog binary BBOT installs.

ACTIVE: trufflehog tests each candidate key against the service that issued it, so a live key is proven live but the issuer
sees the request. The operator names the organisation (`github_org`, never guessed from the domain) and confirms before
anything runs. Only a verified key is a finding, and only the kinds in allowlist.TRUFFLEHOG_DETECTORS are looked for.

Public repositories only: GitHub is asked without a token, even if one is saved, so it can't list a private one. Trufflehog has
no filter for that. Listing takes one request per 100 repositories, well inside the 60 an hour GitHub allows without a token.

Values are never stored. Results are read from the tool's output and reduced to a location and a masked hint before anything
is written; its log keeps messages only; the clones, which hold the keys too, are deleted however the run ends (and at the
next start if the app was killed: mark_interrupted).
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
import urllib.error
import urllib.request

from ...allowlist import TRUFFLEHOG_DETECTORS
from ...leaked_secrets import secret_tag
from ...runner import LOW_DISK, StageFailed
from ...safe_http import pinned_opener, public_ip
from ...tools import TRUFFLEHOG
from ..context import Ctx, StageSkip
from ..intake import _clear, _finding

STAGE = "code_secrets"
ORG_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
MAX_FINDINGS = 50
MIN_FREE = 2 * 10**9              # bytes: the copies share a disk with the database, and nothing caps their size (#307)


def _github(path: str) -> tuple[int, object]:
    """One GitHub API request: (status, parsed body); status 0 if GitHub can't be reached."""
    headers = {"User-Agent": "asm-console", "Accept": "application/vnd.github+json"}
    try:
        ip = public_ip("api.github.com")
        if ip is None:
            return 0, {}
        with pinned_opener(ip).open(urllib.request.Request(f"https://api.github.com{path}", headers=headers), timeout=20) as r:
            return r.getcode(), json.loads(r.read(1_000_000))
    except urllib.error.HTTPError as e:
        return e.code, {}
    except (OSError, ValueError):
        return 0, {}


async def _organisation(name: str) -> str:
    """The organisation's exact name. A person's account stops here: it was never in scope."""
    status, d = await asyncio.to_thread(_github, f"/orgs/{name}")
    if status == 200 and isinstance(d, dict) and d.get("type") == "Organization" and ORG_RE.fullmatch(str(d.get("login"))):
        return str(d["login"])
    if status in (200, 404):
        raise StageSkip(f"{name} isn't a GitHub organisation (a person's account can't be scanned)")
    raise StageFailed(f"GitHub refused to describe the organisation (HTTP {status}; often its hourly limit, so try again in an hour)" if status
                      else "couldn't reach GitHub to check the organisation")


def trufflehog_argv(org: str) -> list[str]:
    # --local-dev: one process, without the updater that would replace the pinned binary, so stopping it stops everything
    return [str(TRUFFLEHOG), "github", "--org", org, "--include-repos", f"{org}/*", "--results", "verified,unknown", "--include-detectors", ",".join(sorted(TRUFFLEHOG_DETECTORS)),
            "--concurrency", "4", "--ignore-gists", "--json", "--no-update", "--local-dev", "--fail-on-scan-errors"]


def mask(raw: str) -> str:
    """A hint that lets an owner recognise the key without exposing it: four characters and the length."""
    return f"{raw[:4]}… ({len(raw)} characters)" if len(raw) >= 12 else "redacted"


def redact(d: dict) -> dict:
    """The stored form of one trufflehog result. Nothing of the key survives but its mask and a keyed tag (#461)."""
    gh = d.get("SourceMetadata")
    for k in ("Data", "Github"):
        gh = gh.get(k) if isinstance(gh, dict) else None
    gh = gh if isinstance(gh, dict) else {}
    raw, parts = str(d.get("Raw") or ""), d.get("SecretParts")
    # Raw can be only the public half (AWS); the other fields hold the rest. Longest first, so a part can't break up a whole
    values = sorted({raw, str(d.get("RawV2") or ""), *(str(v) for v in (parts.values() if isinstance(parts, dict) else ()) if len(str(v)) >= 8)} - {""}, key=len, reverse=True)

    def field(k: str, size: int) -> str:
        v = str(gh.get(k) or "")
        for secret in values:
            v = v.replace(secret, "[removed]")
        return v[:size]
    return {"detector": str(d.get("DetectorName") or "unknown")[:60],
            "repo": field("repository", 200).removeprefix("https://github.com/").removesuffix(".git") or "unknown",
            "file": field("file", 200), "line": field("line", 10), "commit": field("commit", 12), "hint": mask(raw),
            "tag": secret_tag(str(d.get("RawV2") or raw))}        # RawV2 has both halves of a two-part key


class Report:
    """What trufflehog said, read line by line. It exits 0 for an organisation that doesn't exist, so its log decides
    whether an empty result means anything."""

    def __init__(self) -> None:
        self.found: list[dict] = []
        self.verified = self.unchecked = self.errors = 0
        self.repos: int | None = None
        self.claimed: int | None = None       # how many verified keys it says it found, once it has finished

    def read(self, line: str) -> str:
        """Take one line in and return what may be logged."""
        try:
            d = json.loads(line)
        except (ValueError, RecursionError):
            return "(a line that isn't JSON, not kept)" if line else ""
        if not isinstance(d, dict):
            return ""
        if "DetectorName" in d:
            if d.get("Verified") is not True:
                self.unchecked += 1
                return ""
            self.verified += 1
            hit = redact(d)
            if hit not in self.found:
                self.found.append(hit)
            return f"Verified {hit['detector']} key in {hit['repo']}"
        msg = str(d.get("msg") or "")[:200]
        if d.get("level") == "error":
            failed = d.get("errors")
            self.errors += len(failed) if isinstance(failed, list) and failed else 1
            return f"[error] {msg}"           # not its `error` field: that can quote the request, key included
        if msg == "Completed enumeration" and isinstance(d.get("num_repos"), int):
            self.repos = d["num_repos"]
            return f"GitHub listed {self.repos} {'repository' if self.repos == 1 else 'repositories'}"
        if msg == "finished scanning" and isinstance(d.get("verified_secrets"), int):
            self.claimed = d["verified_secrets"]
        if msg == "exceeded rate limit":
            return "GitHub's rate limit is reached: waiting for it to reset"
        return msg

    def problem(self, rc: int) -> str | None:
        """Why this isn't a full scan, or None if it is."""
        if self.errors:
            return f"trufflehog reported {self.errors} error{'s' if self.errors != 1 else ''}; see the log"
        if rc or self.claimed is None:
            return f"trufflehog stopped early (exit code {rc}); see the log"
        if self.verified < self.claimed:
            return f"{self.claimed - self.verified} of its results couldn't be read"
        return None


async def st_code_secrets(c: Ctx) -> dict:
    org = str(c.options.get("github_org") or "").strip()
    if not org:
        raise StageSkip("no GitHub organisation set (add one in this stage's options)")
    if not ORG_RE.fullmatch(org):
        raise StageSkip("not a valid GitHub organisation name")
    if not shutil.which(str(TRUFFLEHOG)):
        raise StageFailed("trufflehog isn't installed in this image (rebuild the container)")
    if shutil.disk_usage(c.run_dir).free < MIN_FREE:
        raise StageFailed(f"less than {MIN_FREE / 1e9:.0f} GB of disk space is free, and the repositories are copied to it first")
    await c.runner.await_confirmation(STAGE, f"Waiting for you to confirm the code-secrets scan of github.com/{org}. It copies the organisation's "
                                             "public repositories to this machine, tests any key it finds against the service that issued it (verification), so those "
                                             "services see the request, then deletes the copies. Key values are never stored.")
    org = await _organisation(org)
    c.runner.event(STAGE, f"ACTIVE: scanning github.com/{org} for verified keys. Values are redacted.", "warn")
    out = c.run_dir / STAGE
    clones = out / "scan"                      # its temp folder. /tmp is a small RAM disk, and nobody would clean it after a kill
    clones.mkdir(parents=True, exist_ok=True)
    report, rc, stopped = Report(), 0, None
    try:
        rc = await c.runner.run(STAGE, trufflehog_argv(org), c.timeout(STAGE, 45), clean=report.read, min_free=MIN_FREE,
                                env={"TMPDIR": str(clones), "GIT_TERMINAL_PROMPT": "0"})
    except StageFailed as exc:
        stopped = {"timeout": "it ran out of time", LOW_DISK: "it was stopped before it filled the disk"}.get(str(exc))
        if not stopped:
            raise
    finally:                                   # whatever happened: cancelled, failed or done
        shutil.rmtree(clones, ignore_errors=True)
        if clones.exists():
            c.runner.event(STAGE, "Couldn't delete the copied repositories, which may contain secrets. Delete this scan to remove them.", "error")
    problem = stopped or report.problem(rc)
    if not report.found and (problem or not report.repos):         # an empty result from part of a scan proves nothing
        if problem or report.repos is None:
            raise StageFailed(f"nothing was found, but the scan is incomplete: {problem or 'GitHub listed no repositories'}")
        raise StageSkip(f"github.com/{org} has no public repositories to scan")
    if problem:
        c.runner.event(STAGE, f"This scan is incomplete: {problem}. Keeping what it found.", "warn")
    if report.unchecked:
        c.runner.event(STAGE, f"{report.unchecked} possible key{'s' if report.unchecked != 1 else ''} couldn't be checked with the issuer, so not reported.", "warn")
    if len(report.found) > MAX_FINDINGS:
        c.runner.event(STAGE, f"Keeping the first {MAX_FINDINGS} of {len(report.found)} verified keys.", "warn")
    found = report.found[:MAX_FINDINGS]
    (out / "findings.json").write_text(json.dumps(found, indent=1))
    db = c.db()
    try:
        with db.tx():
            if not (problem or report.unchecked):      # a partial re-run adds to what an earlier run found
                _clear(db, c.scan_id, "trufflehog")
            before = {(r["title"], r["evidence_ref"]) for r in db.all("SELECT title, evidence_ref FROM findings WHERE scan_id = ? AND source_tool = 'trufflehog'", c.scan_id)}
            for f in found:
                where = ", ".join(x for x in (f["file"] and f"file {f['file']}", f["line"] and f"line {f['line']}", f["commit"] and f"commit {f['commit']}") if x)
                title = f"Verified {f['detector']} secret in GitHub repository {f['repo']}"
                evidence = (f"trufflehog verified this secret is live with its issuer. Location: {where or 'see findings.json'}. "
                            f"The value is not stored (hint: {f['hint']}). Revoke and rotate it, then remove it from the history.")
                if (title, evidence) not in before:
                    _finding(db, c.scan_id, "exposure", "critical", title, c.roots[0], "trufflehog", evidence,
                             efile=f"{STAGE}/findings.json", confidence="confirmed", secret_tag=f["tag"])
    finally:
        db.close()
    return {"organisation": org, "repositories": report.repos or 0, "verified": len(report.found), "unchecked": report.unchecked,
            **({"incomplete": True} if problem or report.unchecked else {})}
