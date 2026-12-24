"""#268, #291: the opt-in code-secrets stage. A stand-in `trufflehog` script prints canned output in the format the
pinned 3.100.1 prints: nothing is scanned or cloned."""
import asyncio
import hashlib
import json
import re
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asm import allowlist, leaked_secrets
from asm import runner as rmod
from asm.api_run import OptionsIn
from asm.db import DB, migrate
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import code_secrets as cs
from asm.stages import STAGES

SECRET = "AKIAIOSFODNN7EXAMPLEKEY1"       # the AWS documentation example key: not a real credential
MAYBE = "xoxb-not-verified-0000"
TOKEN = "github-token-for-the-test"


def hit(raw=SECRET, verified=True, detector="AWS", **gh):
    github = {"link": f"https://github.com/acme-corp/infra/blob/abc/deploy/.env#L12?{raw}", "repository": "https://github.com/acme-corp/infra.git",
              "commit": "abc123def456789", "email": "Dev <dev@acme.com>", "file": "deploy/.env", "line": 12, **gh}
    return {"SourceMetadata": {"Data": {"Github": github}}, "DetectorName": detector, "Verified": verified, "Raw": raw, "RawV2": raw + ":second-half",
            "Redacted": raw, "ExtraData": {"account": raw}, "SecretParts": {"key": raw}}


def log(msg, level="info-0", **kw):
    return {"level": level, "ts": "2026-12-22T11:50:31Z", "logger": "trufflehog", "msg": msg, **kw}


def ending(repos=1, verified=1):
    return [log("Completed enumeration", num_repos=repos), log("finished scanning", verified_secrets=verified)]


@pytest.fixture
def stage(tmp_path, monkeypatch):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(run_dir))
    db.close()
    runner = rmod.Runner(db_path, "s1", run_dir, [TOKEN])
    tool = tmp_path / "bin/trufflehog"
    tool.parent.mkdir()
    monkeypatch.setattr(cs, "TRUFFLEHOG", tool)
    asked = []

    def github(path):
        asked.append(path)
        return 200, {"login": "Acme-Corp", "type": "Organization"}
    monkeypatch.setattr(cs, "_github", github)

    def go(lines, rc=0, options=None, confirm=True, secrets=None, then=""):
        (tmp_path / "canned").write_text("".join((ln if isinstance(ln, str) else json.dumps(ln)) + "\n" for ln in lines))
        # like the real tool: clones under TMPDIR, prints results and logs, and leaves its clones when it is killed
        tool.write_text(f'#!/bin/sh\nmkdir -p "$TMPDIR/trufflehog-1-2"\necho {SECRET} > "$TMPDIR/trufflehog-1-2/.env"\n'
                        f'echo "$@" > "{tmp_path}/argv"\nenv > "{tmp_path}/env"\ncat "{tmp_path}/canned"\n{then}\nexit {rc}\n')
        tool.chmod(0o755)
        c = SimpleNamespace(scan_id="s1", runner=runner, db=lambda: DB(db_path), run_dir=run_dir, roots=["acme.com"], secrets=secrets or {},
                            options={"github_org": "acme-corp"} if options is None else options, timeout=lambda k, d: d * 60)

        async def main():
            async def answer():
                while ("s1", "code_secrets") not in rmod.GATES:
                    await asyncio.sleep(0.01)
                if not confirm:
                    rmod.DECLINED.add(("s1", "code_secrets"))
                rmod.GATES[("s1", "code_secrets")].set()
            t = asyncio.create_task(answer())
            try:
                return await cs.st_code_secrets(c)
            finally:
                t.cancel()
        return asyncio.run(main())

    def rows(sql="SELECT severity, title, host, evidence_ref, confidence, source_tool FROM findings ORDER BY id"):
        db = DB(db_path)
        try:
            return [dict(r) for r in db.all(sql)]
        finally:
            db.close()

    def stored():
        """Everything the app keeps: the database with its journal, and the run folder."""
        return b"".join(p.read_bytes() for p in [*tmp_path.glob("asm.db*"), *(p for p in run_dir.rglob("*") if p.is_file())]).decode(errors="replace")
    yield SimpleNamespace(go=go, rows=rows, stored=stored, tmp=tmp_path, run_dir=run_dir, runner=runner, asked=asked)
    rmod.GATES.clear()
    rmod.DECLINED.clear()


def test_a_verified_secret_is_a_finding_and_no_value_is_stored(stage):
    summary = stage.go([hit(), hit(MAYBE, False, "Slack"), *ending()])
    assert summary == {"organisation": "Acme-Corp", "repositories": 1, "verified": 1, "unchecked": 1, "incomplete": True}
    (r,) = stage.rows()
    assert r["severity"] == "critical" and r["confidence"] == "confirmed" and r["source_tool"] == "trufflehog" and r["host"] == "acme.com"
    assert r["title"] == "Verified AWS secret in GitHub repository acme-corp/infra"
    for part in ("deploy/.env", "line 12", "commit abc123def456", "AKIA… (24 characters)"):
        assert part in r["evidence_ref"]
    kept = stage.stored()
    assert SECRET not in kept and MAYBE not in kept and "second-half" not in kept and "dev@acme.com" not in kept
    assert not (stage.run_dir / "code_secrets/scan").exists()          # the clones, which hold the secrets too
    assert [f["detector"] for f in json.loads((stage.run_dir / "code_secrets/findings.json").read_text())] == ["AWS"]
    assert "couldn't be checked" in kept


def test_a_secret_repeated_in_the_location_is_removed(stage):
    stage.go([hit(file=f"keys/{SECRET}.txt"), *ending()])
    assert SECRET not in stage.stored() and "keys/[removed].txt" in stage.rows()[0]["evidence_ref"]


def test_no_part_of_a_two_part_key_is_kept(stage):
    half = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"      # AWS documentation example; `Raw` holds only the public ID
    d = hit(file=f"{half}/x", repository=f"https://github.com/acme-corp/{half}")
    d |= {"RawV2": f"{SECRET}:{half}", "SecretParts": {"id": SECRET, "secret": half}}
    stage.go([d, *ending()])
    assert half not in stage.stored() and "[removed]/x" in stage.rows()[0]["evidence_ref"]


@pytest.mark.parametrize(("reply", "error", "why"), [
    ((404, {}), StageSkip, "isn't a GitHub organisation"),
    ((200, {"login": "someone", "type": "User"}), StageSkip, "isn't a GitHub organisation"),
    ((403, {}), rmod.StageFailed, "HTTP 403"),
    ((200, ["unexpected"]), StageSkip, "isn't a GitHub organisation"),
    ((0, {}), rmod.StageFailed, "couldn't reach"),
])
def test_only_an_organisation_is_scanned(stage, monkeypatch, reply, error, why):
    monkeypatch.setattr(cs, "_github", lambda path: reply)
    with pytest.raises(error, match=why):
        stage.go([hit()])
    assert not (stage.tmp / "argv").exists()


def test_the_scan_is_limited_to_the_organisation_github_named(stage):
    stage.go(ending(verified=0))
    assert stage.asked == ["/orgs/acme-corp"]
    assert "--org Acme-Corp --include-repos Acme-Corp/*" in (stage.tmp / "argv").read_text()


def test_an_incomplete_rerun_keeps_what_was_found_before(stage):
    stage.go([hit(), hit(detector="Stripe"), *ending(verified=2)])
    stage.go([hit(), hit(detector="OpenAI"), log("Completed enumeration", num_repos=1)])     # stopped early
    assert sorted(r["title"].split()[1] for r in stage.rows()) == ["AWS", "OpenAI", "Stripe"]
    stage.go([hit(), *ending()])                                                              # a full one replaces them
    assert [r["title"].split()[1] for r in stage.rows()] == ["AWS"]


def test_a_rerun_that_could_not_check_a_key_keeps_the_earlier_finding(stage):
    stage.go([hit(), *ending()])
    assert stage.go([hit(verified=False), *ending(verified=0)])["incomplete"]        # the issuer timed out this time
    assert len(stage.rows()) == 1


def test_the_count_is_not_cut_at_the_number_of_findings_kept(stage):
    n = cs.MAX_FINDINGS + 5
    assert stage.go([*(hit(line=i) for i in range(1, n + 1)), *ending(verified=n)])["verified"] == n and len(stage.rows()) == cs.MAX_FINDINGS


def test_the_log_keeps_messages_but_not_their_data(stage):
    stage.go([hit(), log("error verifying", "error", error=f"Get https://api.example/{SECRET}"), f"panic: {SECRET}", *ending()])
    text = (stage.run_dir / "logs/code_secrets.log").read_text()
    assert SECRET not in stage.stored() and "error verifying" in text and "1 repository" in text


def test_a_long_line_does_not_stop_the_stage(stage):
    many = log("encountered errors during scan", "error", errors=[f"could not clone repo: https://github.com/acme-corp/{i}" for i in range(4000)])
    assert stage.go([many, hit(), *ending()])["verified"] == 1


# An empty result must mean "looked and found nothing" (#291: the first version said that without looking).
@pytest.mark.parametrize(("lines", "rc", "why"), [
    ([log("error fetching repos for org or user", "error", error="account 'x' not found"), *ending(0, 0)], 0, "incomplete"),      # exits 0!
    ([log("error running scan", "error", error="error getting user")], 1, "1 error"),
    ([], 0, "incomplete"),
    (["trufflehog: error: unknown long flag"], 1, "exit code 1"),
    ([log("Completed enumeration", num_repos=2), log("encountered errors during scan", "error", errors=["could not clone repo"] * 2),
      log("error running scan", "error")], 1, "3 errors"),                          # no clone worked: it exits without "finished scanning"
])
def test_a_scan_that_looked_at_nothing_fails(stage, lines, rc, why):
    with pytest.raises(rmod.StageFailed, match=why):
        stage.go(lines, rc)
    assert stage.rows() == [] and not (stage.run_dir / "code_secrets/scan").exists()


def test_an_organisation_with_no_repositories_is_skipped(stage):
    with pytest.raises(StageSkip, match="no public repositories"):
        stage.go(ending(0, 0))


@pytest.mark.parametrize("lines", [
    [hit(), log("encountered errors during scan", "error", errors=["could not clone repo"]), *ending(3)],
    [hit(), *ending(1, verified=2)],                 # it reported two, one line was unreadable
    [hit(), log("Completed enumeration", num_repos=2)],      # it never finished
])
def test_a_partial_scan_keeps_what_it_found_and_says_so(stage, lines):
    summary = stage.go(lines)
    assert summary["verified"] == 1 and summary["incomplete"] and len(stage.rows()) == 1
    assert "incomplete" in " ".join(r["message"] for r in stage.rows("SELECT message FROM events WHERE level = 'warn'"))


def test_a_timeout_keeps_results_and_removes_the_clones(stage, monkeypatch):
    real = stage.runner.run

    async def short(stage_key, argv, timeout_s, **kw):
        return await real(stage_key, argv, 1, **kw)
    monkeypatch.setattr(stage.runner, "run", short)
    summary = stage.go([hit(), log("Completed enumeration", num_repos=9)], then="sleep 30")
    assert summary["incomplete"] and len(stage.rows()) == 1
    assert not (stage.run_dir / "code_secrets/scan").exists() and SECRET not in stage.stored()


def free_space(monkeypatch, *amounts):
    """What the disk has free each time it is asked; the last answer repeats."""
    left = list(amounts)
    monkeypatch.setattr(cs.shutil, "disk_usage", lambda path: SimpleNamespace(free=left.pop(0) if len(left) > 1 else left[0]))


def test_it_does_not_start_on_a_nearly_full_disk(stage, monkeypatch):          # #307
    free_space(monkeypatch, cs.MIN_FREE - 1)
    with pytest.raises(rmod.StageFailed, match="disk space"):
        stage.go([*ending()])
    assert not stage.asked and not (stage.tmp / "argv").exists()


def test_it_stops_before_it_fills_the_disk_and_keeps_what_it_found(stage, monkeypatch):
    free_space(monkeypatch, cs.MIN_FREE * 2, cs.MIN_FREE - 1)
    summary = stage.go([hit(), log("Completed enumeration", num_repos=9)], then="sleep 30")
    assert summary["incomplete"] and len(stage.rows()) == 1 and not (stage.run_dir / "code_secrets/scan").exists()
    assert "before it filled the disk" in " ".join(r["message"] for r in stage.rows("SELECT message FROM events"))


def test_a_cancel_removes_the_clones(stage):
    async def cancel_soon():
        while not list(stage.run_dir.glob("code_secrets/scan/*/.env")):
            await asyncio.sleep(0.02)
        stage.runner.cancel()
    real = stage.runner.run

    async def run(*a, **kw):
        t = asyncio.create_task(cancel_soon())
        try:
            return await real(*a, **kw)
        finally:
            await t
    stage.runner.run = run
    with pytest.raises(rmod.StageCancelled):
        stage.go([hit()], then="sleep 30")
    assert not (stage.run_dir / "code_secrets/scan").exists() and SECRET not in stage.stored()


def test_a_saved_token_is_never_used(stage):
    """With one, GitHub would list the private repositories it can read as well, and trufflehog can't leave them out."""
    stage.go(ending(verified=0), secrets={"github": TOKEN})
    assert "GITHUB_TOKEN" not in (stage.tmp / "env").read_text() and TOKEN not in (stage.tmp / "env").read_text() + (stage.tmp / "argv").read_text()
    assert "public repositories" in stage.stored() and "private repositories" not in stage.stored()


def test_command_is_allowed_and_cannot_be_widened(tmp_path):
    ctx = allowlist.Ctx(allowed_dirs=[tmp_path])
    argv = cs.trufflehog_argv("acme-corp")
    allowlist.validate(argv, ctx)
    assert "--no-update" in argv and "--local-dev" in argv           # it would otherwise replace its own binary

    def without(flag, n=2):
        i = argv.index(flag)
        return argv[:i] + argv[i + n:]
    for bad in (without("--include-detectors"), without("--no-update", 1), without("--results"), without("--org"), without("--include-repos"), without("--ignore-gists", 1), without("--fail-on-scan-errors", 1),
                [a.replace("acme-corp/*", "*") for a in argv], [*argv, "--token", "x"],
                [*argv, "--endpoint", "https://evil.example"], [*argv, "--no-cleanup"], [*argv, "--include-members"], [*argv, "--verifier", "x=y"],
                [a.replace("AWS,", "AWS,Postgres,") for a in argv], [a.replace("verified,unknown", "unverified") for a in argv],
                [a.replace("acme-corp", "acme corp") for a in argv], [a.replace("acme-corp", "-x") for a in argv],
                ["trufflehog", "filesystem", "/data"]):
        with pytest.raises(allowlist.CommandRejected):
            allowlist.validate(bad, ctx)


def test_only_detectors_that_ask_the_issuer_are_allowed():
    """These log in to, or post to, an address taken from the leaked data."""
    assert not allowlist.TRUFFLEHOG_DETECTORS & {"all", "Postgres", "SQLServer", "MongoDB", "JDBC", "Redis", "LDAP", "FTP", "RabbitMQ", "URI", "PrivateKey",
                                                 "GCP", "SlackWebhook", "ZapierWebhook", "Okta", "Snowflake", "PyPI", "Dockerhub"}
    assert {"AWS", "Github", "OpenAI", "Anthropic"} <= allowlist.TRUFFLEHOG_DETECTORS
    assert all(re.fullmatch(r"[A-Za-z]+", d) for d in allowlist.TRUFFLEHOG_DETECTORS)


def test_allowlist_has_nothing_left_for_bbots_own_secret_scan(tmp_path):     # the stage runs TruffleHog itself (#308)
    ctx = allowlist.Ctx(allowed_dirs=[tmp_path])
    for argv in (["bbot", "-t", "ORG:acme-corp"], ["bbot", "-t", "example.com", "-c", "modules.trufflehog.only_verified=false"],
                 ["bbot", "-t", "example.com", "-c", "modules.github_org.include_members=true"]):
        with pytest.raises(allowlist.CommandRejected):
            allowlist.validate(argv, ctx)


def test_needs_an_org_and_a_valid_one(stage):
    for options in ({}, {"github_org": "bad org!"}):
        with pytest.raises(StageSkip):
            stage.go([], options=options)
    assert not (stage.tmp / "argv").exists()
    assert OptionsIn(github_org="acme-corp").github_org == "acme-corp"
    with pytest.raises(ValueError):
        OptionsIn(github_org="x y")


def test_declined_confirmation_scans_nothing(stage):
    with pytest.raises(StageSkip):
        stage.go([hit()], confirm=False)
    assert not (stage.tmp / "argv").exists()


def test_a_missing_binary_fails_with_the_reason(stage, monkeypatch):
    monkeypatch.setattr(cs, "TRUFFLEHOG", stage.tmp / "nowhere/trufflehog")
    with pytest.raises(rmod.StageFailed, match="isn't installed"):
        stage.go([])


json_values = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=20),
                           lambda c: st.lists(c, max_size=3) | st.dictionaries(st.sampled_from(["SourceMetadata", "Data", "Github", "msg", "level", "errors", "num_repos",
                                                                                               "DetectorName", "Verified", "Raw", "file", "line", "verified_secrets"]), c, max_size=6), max_leaves=20)


@given(json_values | st.text(max_size=60))
def test_no_tool_output_breaks_the_reader(value):
    report = cs.Report()
    assert isinstance(report.read(value if isinstance(value, str) else json.dumps(value)), str)


def test_registered_active_off_by_default():
    s = next(s for s in STAGES if s.key == "code_secrets")
    assert s.traffic == "active" and s.default is False and "github_org" in s.switches
    assert "code_secrets" not in OptionsIn().stages


def test_an_incomplete_scan_is_listed_as_not_fully_collected():
    from asm.scan_view.model import code_secrets_gap
    assert "opt-in" in code_secrets_gap(False, {}) and "incomplete" in code_secrets_gap(True, {"incomplete": True})
    assert code_secrets_gap(True, {"verified": 0}) is None


def test_two_keys_of_one_kind_in_one_repository_are_told_apart(stage):     # 461
    other = "AKIAIOSFODNN7EXAMPLEKEY2"
    leaked_secrets.set_tag_key(b"k" * 32)                                  # conftest clears it before each test
    stage.go([hit(), hit(other), hit(line=40), *ending(verified=3)])
    a, b, again = (r["fingerprint"] for r in stage.rows("SELECT fingerprint FROM findings ORDER BY id"))
    assert a != b and a == again and a.partition(":")[2]
    kept = stage.stored()
    for value in (SECRET, other):
        assert value not in kept
        for text in (value, value + ":second-half"):
            assert hashlib.sha256(text.encode()).hexdigest()[:16] not in kept
