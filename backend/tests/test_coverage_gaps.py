"""The coverage card says why a source is missing: no key, not set up, turned off, or a module this BBOT build dropped."""
import asyncio
import json
from types import SimpleNamespace

import pytest

from asm.scan_run.bbot import _bbot_pass
from asm.scan_view.model import coverage_gaps, why_missing


def rows(**stages):
    return {k: {"status": s, "summary": json.dumps(summary)} for k, (s, summary) in stages.items()}


@pytest.mark.parametrize("stage, why", [
    (None, "not part of this scan"),
    (("skipped", {"reason": "turned off in options"}), "turned off for this scan"),
    (("skipped", {"reason": "no live web hosts"}), "skipped: no live web hosts"),
    (("skipped", {}), "skipped"),
    (("failed", {"error": "OSError: <script>"}), "failed"),                # the error itself can quote a scanned host
    (("cancelled", {}), "didn't finish"),
    (("done", {"ct": 0}), "crt.sh didn't answer"),
    (("done", {"ct": 1}), None), (("done", {}), None),
])
def test_each_missing_source_says_why(stage, why):
    assert why_missing(rows(discovery=stage)["discovery"] if stage else None) == why


def test_missing_keys_and_exports_are_listed_once():
    gaps = coverage_gaps(rows(
        discovery=("done", {"no_key": ["Shodan", "VirusTotal"]}), intel=("done", {"no_key": ["Shodan"]}),
        feeds=("skipped", {"reason": "no LeakIX or Netlas key saved (both have free tiers)"}),
        cloudlist=("skipped", {"reason": "no cloudlist upload and no cloud keys saved"}),
        spiderfoot=("skipped", {"reason": "SpiderFoot sidecar not reachable at http://internal-name:5001 (OSError)"}),
        hibp=("done", {"sources": ["XposedOrNot"]})))
    assert gaps == ["LeakIX, Netlas, Shodan, VirusTotal, XposedOrNot domain key or HIBP (skipped: no key)",
                    "cloud inventory (skipped: no cloud keys or export)", "SpiderFoot (skipped: its container wasn't reachable)"]


def test_nothing_is_listed_for_a_source_turned_off_or_with_its_key():
    off = ("skipped", {"reason": "turned off in options"})
    assert coverage_gaps(rows(feeds=off, cloudlist=off, spiderfoot=off, hibp=("done", {"sources": ["XposedOrNot", "HIBP"]}))) == []
    assert coverage_gaps({}) == []
    assert coverage_gaps(rows(feeds=("done", {"no_key": ["Netlas"]}))) == ["Netlas (skipped: no key)"]


def test_what_a_limit_left_out_is_listed_unless_the_stage_was_skipped():
    assert coverage_gaps(rows(port_check=("done", {"over_limit": ["44 of 300 public IPs in the port scan"]}),
                              tls_deep=("failed", {"over_limit": ["3 of 8 hosts in the deep TLS check"]}), intel=("done", {}),
                              agent_probe=("skipped", {"reason": "skipped by the operator", "over_limit": ["5 of 30 hosts in the AI-agent check"]}))) == \
        ["what this scan's limits left out: 44 of 300 public IPs in the port scan, 3 of 8 hosts in the deep TLS check"]


def test_dropped_bbot_modules_from_every_stage_are_named():
    assert coverage_gaps(rows(bbot_light=("done", {"modules_dropped": ["hunt", "ntlm"]}), takeover=("failed", {"modules_dropped": ["baddns"]}))) == \
        ["checks by BBOT modules that didn't load: baddns, hunt, ntlm"]


@pytest.fixture
def bbot(tmp_path):
    """A fake runner: `gone` is unknown to this build, `broken` and `slow` fail their setup in the real run."""
    log = tmp_path / "logs" / "bbot_light.log"
    log.parent.mkdir()
    log.write_text("[INFO] Setup soft-failed for earlier: from a previous run\n")

    async def run(stage, argv, *a, **kw):
        mods = argv[argv.index("-m") + 1:argv.index("-ef")]
        with log.open("a") as fh:
            if "gone" in mods:
                fh.write('[ERRR] Could not find scan module "gone". Did you mean "git"?\n')
                return 1
            fh.write(f"[INFO] Loaded {len(mods)}/{len(mods)} scan modules ({','.join(mods)})\n")
            if "--dry-run" not in argv:
                fh.write("[INFO] Setup soft-failed for slow: missing dependency\n[ERRR] Setup hard-failed for broken: boom\n"
                         "[ERRR] Failed to load 1 scan modules: crashes\n"
                         "[INFO] page said: Setup soft-failed for http: fake\n[INFO] Setup soft-failed for json: not one we asked for\n")
                out = tmp_path / "bbot" / argv[argv.index("-n") + 1]
                out.mkdir(parents=True)
                (out / "output.json").write_text("{}\n")
        return 0

    def ctx(reuse=False):
        def file(rel):
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            return p
        return SimpleNamespace(run_dir=tmp_path, file=file, exclusions=[], reuse_output=reuse, dropped_modules={}, partial_passes=set(), timeout=lambda *a: 60,
                               runner=SimpleNamespace(run=run, event=lambda *a: None, scrub=lambda *a: None))
    return ctx


def test_a_pass_records_unknown_modules_and_ones_whose_setup_failed(bbot):
    c = bbot()
    asyncio.run(_bbot_pass(c, "light", ["a.acme.com"], ["http", "gone", "slow", "broken", "crashes"]))
    assert c.dropped_modules == {"bbot_light": {"gone", "slow", "broken", "crashes"}}
    again = bbot(reuse=True)                       # re-reading the saved output keeps what that pass had dropped
    asyncio.run(_bbot_pass(again, "light", ["a.acme.com"], ["http"]))
    assert again.dropped_modules == c.dropped_modules
    (again.run_dir / "bbot" / "light_dropped_modules.json").write_text('["go')       # a damaged record doesn't fail the stage
    damaged = bbot(reuse=True)
    assert asyncio.run(_bbot_pass(damaged, "light", ["a.acme.com"], ["http"])) and damaged.dropped_modules == {}


def test_a_pass_with_every_module_records_nothing(bbot):
    c = bbot()
    asyncio.run(_bbot_pass(c, "light", ["a.acme.com"], ["http"]))
    assert c.dropped_modules == {}
