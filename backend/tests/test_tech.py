"""Technology fingerprints from cookies (#157): the value has to match too, and can carry a version."""
import json

import pytest

from asm.scan_run.stages.tech import fingerprint, load_fingerprints


@pytest.fixture
def match(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({
        "NameOnly": {"cookies": {"PHPSESSID": ""}},
        "Valued": {"cookies": {"Lang": "^[a-z]{2}$"}},
        "Versioned": {"cookies": {"build": "^v([\\d.]+)$\\;version:\\1"}},
        "Fixed": {"cookies": {"_gat": "\\;version:UA"}},
    }))
    techs = load_fingerprints(tmp_path)
    return lambda **cookies: fingerprint({"cookies": cookies}, techs)


def test_a_cookie_with_no_pattern_matches_on_its_name(match):
    assert match(PHPSESSID="abc") == match(phpsessid="") == {"NameOnly": ""}


def test_a_cookie_with_a_pattern_needs_a_matching_value(match):
    assert match(lang="en") == {"Valued": ""}
    assert match(lang="0f3a99") == {} and match(lang="") == {}


def test_a_cookie_can_carry_the_version(match):
    assert match(build="v4.2.1") == {"Versioned": "4.2.1"} and match(build="nightly") == {}
    assert match(_gat="1") == {"Fixed": "UA"}


def test_no_cookies(match):
    assert match() == {}
