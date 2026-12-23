"""Property tests (Hypothesis) for the code that sits on a trust boundary: parsers of hostile tool output,
the scope filter, the command allowlist, redaction and the risk score. Each test states an invariant that
must hold for every input, not just the examples the unit tests pick."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, example, given, settings
from hypothesis import strategies as st

from asm.allowlist import TOOLS, CommandRejected, Ctx, validate
from asm.redaction import Redactor
from asm.risk import CRIT_FACTOR, SEV_BASE, score_asset, score_finding
from asm.scan_run.stages.cdn import parse_cdncheck
from asm.scan_run.stages.cloudlist import parse_cloudlist
from asm.scan_run.stages.dns import parse_dnsx, parse_dnsx_ptr
from asm.scan_run.stages.port_check import parse_naabu
from asm.scan_run.stages.ports import parse_nmap_names, parse_nmap_normal
from asm.scan_run.stages.squat import parse_opensquat
from asm.scan_run.stages.takeover import parse_dnsreaper
from asm.scan_run.stages.tls_deep import parse_testssl
from asm.scope import ScopeError, host_of, in_scope, normalise_domain

# CI loads the "ci" profile (conftest.py): derandomised, so a run is reproducible and a new random find
# can't fail an unrelated PR; local runs explore at random and keep failures in .hypothesis/.
FAST = settings(deadline=None, suppress_health_check=[HealthCheck.too_slow])

# ---- strategies ---------------------------------------------------------------------------------
label = st.from_regex(r"[a-z][a-z0-9]{0,10}", fullmatch=True)
domain = st.builds(lambda a, b: f"{a}.{b}", label, st.sampled_from(["com", "net", "io", "co.uk", "org"]))
json_scalar = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20)
json_value = st.recursive(json_scalar, lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4),
                          max_leaves=12)
# keys the parsers actually read, so generated objects reach the interesting branches
PARSER_KEYS = ["host", "ip", "input", "port", "a", "aaaa", "cname", "mx", "ns", "txt", "caa", "ptr", "cdn", "waf",
               "cloud", "cdn_name", "waf_name", "cloud_name", "domain", "id", "severity", "finding", "provider",
               "public_ip", "dns_name", "Port", "protocol"]
json_object = st.dictionaries(st.sampled_from(PARSER_KEYS) | st.text(max_size=8), json_value, max_size=6)
hostile_text = st.one_of(
    st.text(max_size=300),
    st.lists(json_object.map(json.dumps), max_size=6).map("\n".join),
    st.lists(st.one_of(json_object.map(json.dumps), st.text(max_size=40)), max_size=6).map("\n".join),
)

TEXT_PARSERS = [parse_cdncheck, parse_cloudlist, parse_dnsx, parse_dnsx_ptr, parse_naabu, parse_nmap_names, parse_nmap_normal]
DATA_PARSERS = [parse_dnsreaper, parse_opensquat, parse_testssl]


# ---- parsers: tool output is hostile, a stage must never crash on it ----------------------------
@pytest.mark.parametrize("parse", TEXT_PARSERS, ids=lambda f: f.__name__)
@FAST
@given(text=hostile_text)
@example(text='{"host":1,"a":true}')    # found on CI: dnsx/ptr iterated a bare bool
@example(text='{"host":"h.acme.com","a":5,"txt":true}')
@example(text='{"port":Infinity}')      # json accepts it, int() raises OverflowError
@example(text='{"port":' + "1" * 5000 + "}")    # json.loads raises a plain ValueError
@example(text='{"a":' + "[" * 20_000)          # and here a RecursionError
def test_text_parsers_never_raise(parse, text):
    out = parse(text)
    assert isinstance(out, (dict, list))


@pytest.mark.parametrize("parse", DATA_PARSERS, ids=lambda f: f.__name__)
@FAST
@given(data=json_value | st.lists(json_object, max_size=5) | json_object)
def test_data_parsers_never_raise(parse, data):
    out = parse(data)
    assert isinstance(out, list)


# ---- scope: the one filter every stage relies on -------------------------------------------------
@FAST
@given(root=domain, sub=label, evil=domain)
def test_in_scope_suffix_confusion(root, sub, evil):
    assume(evil != root and not evil.endswith("." + root))   # otherwise root.evil really is under root
    inside = [root, f"{sub}.{root}", f"https://{sub}.{root}/path", f"{sub}.{root}:8443"]
    outside = [f"{sub}{root}", f"{root}.{evil}", f"{sub}-{root}", f"https://{root}.{evil}/{root}", f"{root}x"]
    assert in_scope(inside, [root]) == inside
    assert in_scope(outside, [root]) == []


@FAST
@given(root=domain, host=domain, user=label, password=st.none() | st.text("abc.:@-", max_size=12), port=st.none() | st.integers(1, 65535))
def test_a_login_in_a_url_never_changes_its_host(root, host, user, password, port):
    for name in (user, root, f"[{root}]"):
        login = name if password is None else f"{name}:{password}"
        url = f"http://{login}@{host}" + (f":{port}" if port else "") + f"/{root}"
        assert host_of(url) == host
        assert bool(in_scope([url], [root])) == bool(in_scope([host], [root]))


@FAST
@given(root=domain, sub=label, deeper=label)
def test_exclusion_removes_the_whole_subtree(root, sub, deeper):
    items = [f"{sub}.{root}", f"{deeper}.{sub}.{root}"]
    assert in_scope(items, [root], exclusions=[f"{sub}.{root}"]) == []


@FAST
@given(value=st.text(max_size=80))
def test_normalise_domain_is_idempotent_or_rejects(value):
    try:
        once = normalise_domain(value)
    except ScopeError:
        return
    assert normalise_domain(once) == once
    assert once == once.lower() and not once.endswith(".")


# ---- allowlist: what may reach a process ----------------------------------------------------------
CTX = Ctx(allowed_dirs=[Path("/tmp/asm-run-folder")])
known_tool = st.sampled_from(sorted(TOOLS))


@FAST
@given(tool=known_tool, args=st.lists(st.text(max_size=12), max_size=4), bad=st.sampled_from(["\n", "\r", "\x00"]),
       where=st.integers(min_value=0, max_value=4))
def test_control_characters_are_always_rejected(tool, args, bad, where):
    argv = [tool, *args]
    i = min(where, len(argv) - 1)
    argv[i] = argv[i] + bad
    with pytest.raises(CommandRejected):
        validate(argv, CTX)


@FAST
@given(name=st.from_regex(r"[a-z][a-z0-9_-]{0,15}", fullmatch=True), args=st.lists(st.text(max_size=12), max_size=3))
def test_unknown_binaries_are_rejected(name, args):
    if name in TOOLS:
        return
    with pytest.raises(CommandRejected):
        validate([name, *args], CTX)


@FAST
@given(rel=st.lists(st.sampled_from(["..", "etc", "x", "."]), min_size=1, max_size=5))
def test_path_flags_stay_inside_the_run_folder(rel):
    target = Path("/tmp/asm-run-folder", *rel)
    resolved = target.resolve()
    inside = resolved == Path("/tmp/asm-run-folder").resolve() or Path("/tmp/asm-run-folder").resolve() in resolved.parents
    if inside:
        validate(["tlsx", "-l", str(target)], CTX)
    else:
        with pytest.raises(CommandRejected):
            validate(["tlsx", "-l", str(target)], CTX)


# ---- redaction: nothing identifying survives a share pack -----------------------------------------
ipv4 = st.tuples(*[st.integers(1, 254)] * 4).map(lambda t: ".".join(map(str, t)))


@FAST
@given(root=domain, subs=st.lists(label, min_size=1, max_size=4, unique=True), ips=st.lists(ipv4, max_size=3),
       user=label, filler=st.lists(st.sampled_from(["see", "host", "on", "and", "-", ":", "(", ")"]), max_size=6))
def test_redacted_document_keeps_no_original(root, subs, ips, user, filler):
    hosts = [f"{s}.{root}" for s in subs]
    email = f"{user}@{root}"
    words = [*hosts, *ips, email, root, *filler]
    doc = " ".join(words)
    out = Redactor(True, root=root, known=hosts).document(doc)
    low = out.lower()
    for original in [*hosts, *ips, email]:
        assert not re.search(rf"(?<![\w.-]){re.escape(original.lower())}(?![\w-])", low), (original, out)


# ---- risk: bounded, banded and monotonic -------------------------------------------------------------
SEVS = ["info", "low", "medium", "high", "critical"]
CRITS = ["low", "standard", "crown_jewel"]
assert set(SEVS) == set(SEV_BASE) and set(CRITS) == set(CRIT_FACTOR)


@FAST
@given(exploit=st.sampled_from([None, "act_now", "verify", "defer"]), exposure=st.integers(0, 60),
       age=st.none() | st.integers(0, 2000), crit=st.sampled_from(CRITS))
def test_finding_score_is_bounded_and_monotonic_in_severity(exploit, exposure, age, crit):
    scores = [score_finding(severity=s, exploit=exploit, exposure_pts=exposure, exposure_reasons=[], criticality=crit,
                            age_days=age)["score"] for s in SEVS]
    assert all(0 <= x <= 100 for x in scores)
    assert scores == sorted(scores)


@FAST
@given(sev=st.sampled_from(SEVS), exploit=st.sampled_from([None, "act_now", "verify"]), exposure=st.integers(0, 60),
       age=st.none() | st.integers(0, 2000))
def test_finding_score_is_monotonic_in_criticality(sev, exploit, exposure, age):
    scores = [score_finding(severity=sev, exploit=exploit, exposure_pts=exposure, exposure_reasons=[], criticality=c,
                            age_days=age)["score"] for c in CRITS]
    assert scores == sorted(scores)


@FAST
@given(exposure=st.integers(0, 60), crit=st.sampled_from(CRITS), worst=st.integers(0, 100))
def test_asset_is_at_least_its_worst_finding(exposure, crit, worst):
    r = score_asset(exposure_pts=exposure, exposure_reasons=[], criticality=crit, worst_finding_score=worst)
    assert worst <= r["score"] <= 100
    assert r["band"] in {"low", "medium", "high", "critical"}
