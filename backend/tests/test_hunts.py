"""The hunting appendix (#367): fixed text, in the full and the redacted report."""
import re

from asm import hunts, reports


def test_every_hunt_says_what_to_look_for_where_and_who_said_so():
    for h in hunts.HUNTS:
        assert h["title"] and h["logs"] and h["look_for"] and h["source"] in hunts.SOURCES
        assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in h["attack"])
    assert all(m["step"] and m["source"] in hunts.SOURCES for m in hunts.HARDENING)


def test_queries_never_group_by_an_address_that_carries_a_port():
    q = next(h["query"] for h in hunts.HUNTS if "StorageBlobLogs" in h.get("query", ""))
    assert "CallerIpAddress" not in q.split(" by ", 1)[1]


def test_the_appendix_says_it_ran_nothing_and_keeps_the_queries_whole():
    src = reports._sec_hunts()
    assert "Appendix G" in src and "Nothing in this appendix was run" in src
    assert all(h["title"] in src for h in hunts.HUNTS) and "api.deepseek.com" in src
    assert r"\nDeviceNetworkEvents" in src or r'"DeviceNetworkEvents\n' in src       # line breaks survive into the code block
