"""A name whose DNS lookup fails is looked up again, and said so if it still fails: it gets DNS checks only."""
import asyncio

import pytest

from asm.discovery import Collector, _group_subdomains


class R:
    def event(self, *a, **k):
        pass


class Flaky:
    def __init__(self, failures):
        self.failures = failures

    async def resolve(self, name):
        if name == "www.acme.com" and self.failures:
            self.failures -= 1
            return {"cname": [], "ips": [], "error": "lookup failed"}
        return {"cname": [], "ips": ["203.0.113.9"]} if name == "www.acme.com" else None


@pytest.mark.parametrize("failures,group", [(0, "resolves"), (2, "resolves"), (3, "no_dns")])
def test_a_failed_lookup_is_tried_again(failures, group):
    col = Collector("acme.com", ["acme.com"], [])
    col.add("www.acme.com", "subdomain-enum", "found by otx")
    asyncio.run(_group_subdomains(R(), Flaky(failures), col, "acme.com", []))
    c = col.c["www.acme.com"]
    assert c.grp == group
    assert ("DNS lookup failed" in c.reasons) is (group == "no_dns")
