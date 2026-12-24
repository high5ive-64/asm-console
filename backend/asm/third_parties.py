"""The outside suppliers a scan's sites and domains rely on, one entry per supplier domain (#392).

Built when asked for from what the scan already stored: the hosts each front page loads things from (web_refs) and the DNS
snapshot. Nothing is fetched or stored. A name a page only mentions is left out, because a mention isn't a dependency.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from .db import DB
from .domains import registrable_domain, under
from .scope import in_scope

# what a supplier could do if it were taken over, worst first
USES = ("dns", "script", "form", "mail_in", "mail_out", "hosting", "frame", "redirect", "style")
_DNS_USE = {"NS": "dns", "MX": "mail_in", "CNAME": "hosting"}
_WEB_USES = {"script", "form", "frame", "redirect", "style"}
_NAME = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,62}")
_COUNTRY = re.compile(r"(?:^|\.)([^.]+\.(?:co|com|net|org|ac|edu|gov|gob)\.[a-z]{2})$")       # foo.co.th, not co.th
# anyone can have a name here, so what a page loads from one is that customer's, not the provider's
_SHARED = ("github.io", "gitlab.io", "amazonaws.com", "cloudfront.net", "azurewebsites.net", "azureedge.net", "blob.core.windows.net", "herokuapp.com",
           "netlify.app", "vercel.app", "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "appspot.com")
MAX_HOSTS = 5


def _supplier(name: str) -> str:
    m = _COUNTRY.search(name)
    return m[1] if m else registrable_domain(name)


def _ascii(target: str) -> str:
    """The name in the form DNS uses, so a look-alike in another alphabet shows as xn--…; empty if it isn't one."""
    try:
        return target.strip().encode("idna").decode().lower().rstrip(".")
    except UnicodeError:
        return ""


def _spf(text: str) -> list[str]:
    """The names whose senders an SPF record accepts. Nothing after `all` is used, and `redirect=` only without one (RFC 7208, 5.1 and 6.1)."""
    names: list[str] = []
    redirect: list[str] = []
    for term in text.lower().split()[1:]:
        term = term.removeprefix("+")
        if term.lstrip("-~?") == "all":
            return names
        if term.startswith("include:"):
            names.append(term[8:])
        elif term.startswith("redirect="):
            redirect.append(term[9:])
    return names + redirect


def _targets(rtype: str, value: str) -> list[tuple[str, str]]:
    if rtype in _DNS_USE:
        return [(_DNS_USE[rtype], (value.split() or [""])[-1])]           # an MX value can start with its priority
    text = value.strip().strip('"')
    if rtype == "TXT" and text.lower().startswith("v=spf1"):
        return [("mail_out", t.rsplit("}", 1)[-1].lstrip(".")) for t in _spf(text)]      # %{i}._spf.x: the fixed part names the supplier
    return []


def third_parties(roots: Iterable[str], refs: Iterable[tuple[str, str, str]], dns: Iterable[tuple[str, str, str]],
                  exclusions: Iterable[str] = ()) -> list[dict]:
    """refs: (host, kind, target); dns: (host, record type, value). Suppliers with the most serious use first, then the most hosts."""
    roots = [r.lower() for r in roots]
    own = [r if any(under(r, s) for s in _SHARED) else _supplier(r) for r in roots]
    found: dict[str, dict[str, set[str]]] = {}
    uses = [(h, k, t) for h, k, t in refs if k in _WEB_USES] + [(h, use, t) for h, rtype, v in dns for use, t in _targets(rtype, v)]
    ours = set(in_scope({h for h, _, _ in uses}, roots, exclusions))
    for host, use, target in uses:
        name = _ascii(target)
        if host in ours and _NAME.fullmatch(name) and not any(under(name, r) for r in own):
            supplier = name if use in _WEB_USES and any(under(name, s) for s in _SHARED) else _supplier(name)
            found.setdefault(supplier, {}).setdefault(use, set()).add(host.lower())
    out = []
    for domain, by_use in found.items():
        hosts = sorted(set().union(*by_use.values()))
        out.append({"domain": domain, "uses": [{"kind": u, "hosts": len(by_use[u])} for u in USES if u in by_use], "hosts": hosts[:MAX_HOSTS], "hosts_total": len(hosts)})
    return sorted(out, key=lambda p: (USES.index(p["uses"][0]["kind"]), -p["hosts_total"], p["domain"]))


def stored(db: DB, sid: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    return ([(r["host"], r["kind"], r["target"]) for r in db.all("SELECT host, kind, target FROM web_refs WHERE scan_id = ? AND kind != 'mention'", sid)],
            [(r["host"], r["rtype"], r["value"]) for r in db.all("SELECT host, rtype, value FROM dns_records WHERE scan_id = ? AND rtype IN ('NS', 'MX', 'CNAME', 'TXT')", sid)])
