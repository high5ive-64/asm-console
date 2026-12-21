"""#268: the opt-in code-secrets stage. BBOT/trufflehog is replaced by canned output: nothing is scanned or cloned."""
import asyncio
import json
from types import SimpleNamespace

import pytest

from asm import allowlist
from asm import runner as rmod
from asm.api_run import OptionsIn
from asm.db import DB, migrate
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import code_secrets as cs
from asm.stages import STAGES

SECRET = "AKIAIOSFODNN7EXAMPLEKEY1"       # the AWS documentation example key: not a real credential
VERIFIED = {"type": "VULNERABILITY", "module": "trufflehog", "data": {"severity": "HIGH", "description":
            f"Verified Secret Found. Detector Type: [AWS] Decoder Type: [PLAIN] Secret: [{SECRET}] "
            "Details: [{'repository': 'https://github.com/acme-corp/infra', 'file': 'deploy/.env', 'line': 12, 'commit': 'abc123def456789'}]"}}
UNVERIFIED = {"type": "FINDING", "module": "trufflehog", "data": {"description":
              "Potential Secret Found. Detector Type: [Slack] Decoder Type: [PLAIN] Secret: [xoxb-not-verified-0000] Details: [{}]"}}


@pytest.fixture
def stage(tmp_path, monkeypatch):
    bbot_logs = tmp_path / "home/.bbot/logs"
    bbot_logs.mkdir(parents=True)
    (bbot_logs / "bbot.log").write_text(f"[INFO] hello\n[VULN] Verified Secret Found. Secret: [{SECRET}]\n[INFO] bye\n")
    monkeypatch.setattr(cs, "BBOT_LOG_DIR", bbot_logs)
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.close()
    runner = rmod.Runner(db_path, "s1", tmp_path, [])
    seen = []

    async def fake_run(stage, argv, timeout_s, **kw):
        seen.append(argv)
        raw = tmp_path / "code_secrets/scan/output.json"
        raw.parent.mkdir(parents=True)
        raw.write_text("\n".join(json.dumps(e) for e in EVENTS) + "\n")
        (tmp_path / "logs").mkdir(exist_ok=True)
        (tmp_path / "logs/code_secrets.log").write_text(f"[INFO] started\n[VULN] Verified Secret Found. Secret: [{SECRET}]\n[SUCC] done\n")
        return 0
    runner.run = fake_run

    def go(options, confirm=True):
        c = SimpleNamespace(scan_id="s1", runner=runner, db=lambda: DB(db_path), run_dir=tmp_path, options=options, roots=["acme.com"],
                            timeout=lambda k, d: d * 60)

        async def main():
            if confirm:
                async def ok():
                    while ("s1", "code_secrets") not in rmod.GATES:
                        await asyncio.sleep(0.01)
                    rmod.GATES[("s1", "code_secrets")].set()
                t = asyncio.create_task(ok())
                r = await cs.st_code_secrets(c)
                await t
                return r
            return await cs.st_code_secrets(c)
        summary = asyncio.run(main())
        db = c.db()
        rows = [dict(r) for r in db.all("SELECT severity, title, host, evidence_ref, confidence, source_tool FROM findings")]
        db.close()
        return summary, rows, seen, tmp_path
    yield go
    rmod.GATES.clear()
    rmod.DECLINED.clear()


EVENTS = [VERIFIED, UNVERIFIED]


def test_only_verified_secrets_are_findings_and_no_value_is_stored(stage):
    summary, rows, _, tmp = stage({"github_org": "acme-corp"})
    assert summary == {"organisation": "acme-corp", "verified": 1}
    (r,) = rows
    assert r["severity"] == "critical" and r["confidence"] == "confirmed" and r["source_tool"] == "trufflehog" and r["host"] == "acme.com"
    assert "AWS" in r["title"] and "acme-corp/infra" in r["evidence_ref"] and "deploy/.env" in r["evidence_ref"] and "line 12" in r["evidence_ref"]
    assert "AKIA… (24 characters)" in r["evidence_ref"]
    # the secret appears nowhere: not in the database, the kept file, the log, or the raw BBOT output
    blob = json.dumps(rows) + "".join(p.read_text() for p in tmp.rglob("*") if p.is_file() and p.suffix in (".json", ".log"))
    assert SECRET not in blob and "xoxb-not-verified" not in blob
    assert not (tmp / "code_secrets/scan").exists() and (tmp / "code_secrets/findings.json").exists()
    assert "[SUCC] done" in (tmp / "logs/code_secrets.log").read_text()
    assert (tmp / "home/.bbot/logs/bbot.log").read_text() == "[INFO] hello\n[INFO] bye\n"     # BBOT's own log too


def test_command_is_allowed_verified_only_and_scoped_to_the_org(stage):
    _, _, seen, tmp = stage({"github_org": "acme-corp"})
    argv = seen[0]
    allowlist.validate(argv, allowlist.Ctx(allowed_dirs=[tmp]))      # passive context: no active BBOT module is used
    assert "ORG:acme-corp" in argv and "modules.trufflehog.only_verified=true" in argv
    assert {"github_org", "trufflehog"} <= set(argv) and "-f" not in argv


def test_allowlist_rejects_a_bad_org_target(tmp_path):
    ctx = allowlist.Ctx(allowed_dirs=[tmp_path])
    for bad in ("ORG:acme corp", "ORG:../x", "ORG:", "ORG:-x;rm"):
        with pytest.raises(allowlist.CommandRejected):
            allowlist.validate(["bbot", "-t", bad], ctx)


def test_needs_an_org_a_valid_one_and_a_confirmation(stage):
    with pytest.raises(StageSkip):
        stage({}, confirm=False)
    with pytest.raises(StageSkip):
        stage({"github_org": "bad org!"}, confirm=False)
    assert OptionsIn(github_org="acme-corp").github_org == "acme-corp"
    with pytest.raises(ValueError):
        OptionsIn(github_org="x y")


def test_declined_confirmation_scans_nothing(stage):
    async def decline():
        while ("s1", "code_secrets") not in rmod.GATES:
            await asyncio.sleep(0.01)
        rmod.DECLINED.add(("s1", "code_secrets"))
        rmod.GATES[("s1", "code_secrets")].set()
    with pytest.raises(StageSkip):
        async def both():
            t = asyncio.create_task(decline())
            try:
                await stage_call()
            finally:
                await t
        # reuse the fixture's context through a confirm=False call run beside the decline task
        def stage_call():
            return asyncio.to_thread(stage, {"github_org": "acme-corp"}, False)
        asyncio.run(both())


@pytest.mark.parametrize("boom", [rmod.StageFailed("bbot crashed"), RuntimeError("parse blew up"), rmod.StageCancelled()])
def test_raw_output_and_logs_are_removed_when_the_run_fails_or_is_cancelled(stage, monkeypatch, boom):
    monkeypatch.setattr(cs, "parse_bbot_events", lambda p: (_ for _ in ()).throw(boom))
    with pytest.raises(type(boom)):
        stage({"github_org": "acme-corp"})
    tmp = cs.BBOT_LOG_DIR.parents[1].parent
    assert not (tmp / "code_secrets/scan").exists()
    assert SECRET not in (tmp / "logs/code_secrets.log").read_text() + (tmp / "home/.bbot/logs/bbot.log").read_text()


def test_registered_active_off_by_default():
    s = next(s for s in STAGES if s.key == "code_secrets")
    assert s.traffic == "active" and s.default is False and "github_org" in s.switches
    assert "code_secrets" not in OptionsIn().stages
