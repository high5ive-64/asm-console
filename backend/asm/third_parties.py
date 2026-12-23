"""The outside suppliers a scan's sites and domains rely on, one entry per supplier domain (#392).

Built when asked for from what the scan already stored: the hosts each front page loads things from (web_refs) and the DNS
snapshot. Nothing is fetched or stored. A name a page only mentions is left out, because a mention isn't a dependency.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from .db import DB
from .domains import registrable_domain, under

# what a supplier could do if it were taken over, worst first
USES = ("script", "form", "dns", "mail_in", "mail_out", "hosting", "frame", "redirect", "style")
_DNS_USE = {"NS": "dns", "MX": "mail_in", "CNAME": "hosting"}
_WEB_USES = {"script", "form", "frame", "redirect", "style"}
_NAME = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,62}")
_SPF = re.compile(r"(?:^|\s)\+?(?:include:|redirect=)(\S+)", re.I)
MAX_HOSTS = 5


def _targets(rtype: str, value: str) -> list[tuple[str, str]]:
    if rtype in _DNS_USE:
        return [(_DNS_USE[rtype], (value.split() or [""])[-1])]           # an MX value can start with its priority
    text = value.strip().strip('"')
    if rtype == "TXT" and text.lower().startswith("v=spf1"):
        return [("mail_out", t) for t in _SPF.findall(text)]
    return []


def third_parties(roots: Iterable[str], refs: Iterable[tuple[str, str, str]], dns: Iterable[tuple[str, str, str]]) -> list[dict]:
    """refs: (host, kind, target); dns: (host, record type, value). Suppliers with the most serious use first, then the most hosts."""
    own = [r.lower() for r in roots]
    found: dict[str, dict[str, set[str]]] = {}
    uses = [(h, k, t) for h, k, t in refs if k in _WEB_USES] + [(h, use, t) for h, rtype, v in dns for use, t in _targets(rtype, v)]
    for host, use, target in uses:
        name = target.lower().rstrip(".")
        if _NAME.fullmatch(name) and not any(under(name, r) for r in own) and any(under(host, r) for r in own):
            found.setdefault(registrable_domain(name), {}).setdefault(use, set()).add(host.lower())
    out = []
    for domain, by_use in found.items():
        hosts = sorted(set().union(*by_use.values()))
        out.append({"domain": domain, "uses": [{"kind": u, "hosts": len(by_use[u])} for u in USES if u in by_use], "hosts": hosts[:MAX_HOSTS], "hosts_total": len(hosts)})
    return sorted(out, key=lambda p: (USES.index(p["uses"][0]["kind"]), -p["hosts_total"], p["domain"]))


def for_scan(db: DB, sid: str, roots: Iterable[str]) -> list[dict]:
    return third_parties(roots, [(r["host"], r["kind"], r["target"]) for r in db.all("SELECT host, kind, target FROM web_refs WHERE scan_id = ?", sid)],
                         [(r["host"], r["rtype"], r["value"]) for r in db.all("SELECT host, rtype, value FROM dns_records WHERE scan_id = ?", sid)])
