"""How sure the app is of a finding or an attack path, and why, in the same three words for every source (#597). Display only: the risk
score and p0_floor read the stored `confidence`, never this.

confirmed    this scan saw it directly: a version in the affected range, a service that answered with no login, a DNS record
probable     a named source reported it, or a version was worked out
unconfirmed  matched on a name, a pattern or a product only
None         no rule for its source, so it is "not rated", never a guess
"""
from __future__ import annotations

from collections.abc import Mapping

from .findings import BADDNS_TOOLS, CONFIDENCES

CVE = {"confirmed": "The version the scan read is in the affected range",
       "probable": "The scan worked out the product and version, but didn't match them to the affected range",
       "unconfirmed": "A source links this to the address. No version was read"}
# sources that store their own verdict: what it rests on
STORED = {
    "service-auth": "The service answered a greeting without asking for a login",
    "buckets": "An anonymous request was given the bucket's listing",
    "trufflehog": "The key's issuer accepted it",
    "js-keys": "It looks like a key. It wasn't tested with its issuer",
    "attacker-ips": "A published list names this address, but addresses change hands",
}
STORED_BY_LEVEL = {
    "admin-pages": {"probable": "The page looks like a known admin product or sign-in prompt"},
    "api-docs": {"confirmed": "The scan read the document", "probable": "The page looks like one"},
    "rdap": {"confirmed": "Read from the domain's registry", "probable": "The registry has no record of the domain"},
    **{t: {"confirmed": "baddns confirmed it", "probable": "baddns rates it likely", "unconfirmed": "baddns saw signs of it, no more"} for t in BADDNS_TOOLS},
}
# sources that store none: every finding of theirs is known in the same way
BY_TOOL = {
    **dict.fromkeys(("dns-email", "checkdmarc", "dnsx"), ("confirmed", "Read from public DNS")),
    "dnstwist": ("confirmed", "The domain's own DNS records were read. Whether it is meant to deceive isn't known"),
    "opensquat": ("probable", "A feed of newly registered domains lists it"),
    "urlscan": ("probable", "urlscan.io has a record of it"),
    "leakix": ("probable", "LeakIX reported it. This scan didn't see it"),
    "netlas": ("probable", "Netlas reported it. This scan didn't see it"),
    "spiderfoot": ("probable", "SpiderFoot reported it. This scan didn't see it"),
    "hibp": ("probable", "Have I Been Pwned reported it"),
    "xposedornot": ("probable", "XposedOrNot reported it"),
    **dict.fromkeys(("internetdb", "internetdb-extra"), ("probable", "Shodan lists the port")),
    "censys": ("probable", "Censys lists the port"),
    "naabu": ("confirmed", "This scan connected to the port"),
    "tlsx": ("confirmed", "Read from the server's TLS handshake"),
}
LIKELIHOOD = {"observed": ("confirmed", "The scan saw the weakness this path starts from"),
              "plausible": ("probable", "The scan saw a strong sign of it"),
              "theoretical": ("unconfirmed", "The parts are there, but nothing shows they connect")}
NOT_RATED = (None, "Not rated: this source doesn't say how sure it is")


def of_finding(f: Mapping) -> tuple[str | None, str]:
    """(level, why) for a finding, from its stored confidence where it has one, else from how its source knows."""
    tool, title, stored = f["source_tool"], str(f["title"] or ""), f["confidence"]
    if stored in CONFIDENCES:      # anything else is damaged data, so its source's own rule speaks
        why = CVE[stored] if f["area"] == "vulns" else STORED.get(tool) or STORED_BY_LEVEL.get(tool, {}).get(stored)
        return stored, why or "The source's own verdict"
    if tool == "dnsreaper":
        return ("confirmed", "dnsReaper confirmed it") if title.endswith(", confirmed)") else ("unconfirmed", "dnsReaper matched a pattern, no more")
    if tool == "webfiles":
        return ("probable", "The scan read the file. The credential in it wasn't tested") if title.startswith("Credential in a public file") else ("confirmed", "The scan fetched it")
    if tool == "agent-probe":
        return "confirmed", "The server listed its tools without a login" if "lists its tools" in title else "The server opened a session without a login"
    if tool == "naabu" and title.endswith("closed now"):
        return "confirmed", "This scan tried the port and it was closed"
    if tool == "testssl":
        return ("probable", "testssl.sh calls it potential") if "potential" in title.lower() else ("confirmed", "testssl.sh read it from the server's replies")
    return BY_TOOL.get(tool, NOT_RATED)


def of_path(p: Mapping, findings: Mapping[int, Mapping]) -> tuple[str | None, str]:
    """(level, why) for an attack path: its likelihood, but never surer than the best of the findings it is built on."""
    level, why = LIKELIHOOD[p["likelihood"]]
    cited = [of_finding(findings[i]) for s in p["steps"] if (i := s["evidence"].get("finding_id")) in findings]
    best = min((c for c in cited if c[0]), key=lambda c: CONFIDENCES.index(c[0] or ""), default=None)
    if best is None:
        return (None, "Not rated: the finding it starts from isn't") if cited else (level, why)
    return (best[0], f"It rests on a finding that is {best[0]}") if CONFIDENCES.index(best[0] or "") > CONFIDENCES.index(level) else (level, why)
