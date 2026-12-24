"""Scope rules: domain validation, the single in_scope() filter every stage uses, and the scope
snapshot a scan freezes when it starts (the only scope any stage ever reads)."""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from collections.abc import Iterable

from .db import DB

LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(rf"^(?:{LABEL}\.)+[a-z][a-z0-9-]{{1,62}}$")
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


class ScopeError(ValueError):
    pass


def normalise_domain(value: str) -> str:
    """Return a lower-case hostname or raise. Rejects schemes, paths, ports, IPs, wildcards."""
    v = value.strip().lower().rstrip(".")
    if SCHEME_RE.match(v) or any(c in v for c in "/:?#@ *\\"):
        raise ScopeError("enter a bare domain name, e.g. example.com")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError("invalid internationalised domain name") from exc
    if len(v) > 253 or not DOMAIN_RE.match(v):
        raise ScopeError("not a valid domain name")
    return v


def host_of(value: str) -> str:
    """Extract the host from a hostname, URL or 'host<TAB>extra' line; "" when a URL's host is ambiguous."""
    v = value.strip().lower()
    h = SCHEME_RE.sub("", v)
    is_url = h != v
    h = re.split(r"[/?#]", h, maxsplit=1)[0]
    # browsers and HTTP libraries disagree on which host these name, so it is nobody's (#312)
    if "\\" in h or (is_url and re.search(r"\s", h)):
        return ""
    h = re.split(r"\s", h, maxsplit=1)[0]
    h = h.rsplit("@", 1)[-1]  # the login goes first: it may hold a colon
    if h.startswith("["):  # [ipv6]:port
        return h[1:].split("]", 1)[0]
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def _under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def in_scope(items: Iterable[str], roots: Iterable[str], exclusions: Iterable[str] = ()) -> list[str]:
    """Keep items whose host equals or is a subdomain of a root, minus excluded hosts/subtrees.

    Unlike substring matching, 'notexample.com' is not under 'example.com', and
    'example.com.evil.io' is not either.
    """
    r = [d.lower().rstrip(".") for d in roots if d.strip()]
    x = [d.lower().rstrip(".") for d in exclusions if d.strip()]
    out = []
    for item in items:
        h = host_of(item)
        if not h or any(_under(h, e) for e in x):
            continue
        if any(_under(h, d) for d in r):
            out.append(item)
    return out


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


_NAT64 = ipaddress.ip_network("64:ff9b::/96")          # carries an IPv4 address in its last 32 bits
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")           # global unicast
_PLATFORM = {ipaddress.ip_address(a) for a in (          # cloud services reachable only from inside the cloud
    "168.63.129.16", "192.0.0.192")}                    # Azure; Oracle Cloud's classic metadata
_6TO4 = ipaddress.ip_network("2002::/16")               # carries an IPv4 address; 3.11 before 3.11.9 calls it global


def is_public_ip(value: str) -> bool:
    """A public host's address. `is_global` alone also takes cloud platform addresses, multicast, and IPv6 forms
    that lead to a private IPv4 address (#357)."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip not in _GLOBAL_V6 or ip in _6TO4:
            return False
    return ip.is_global and not ip.is_multicast and ip not in _PLATFORM


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def is_inventory_ip(value: str) -> bool:
    """An address that belongs in the IP inventory: not internal (RFC 1918, CGNAT, ULA), loopback, link-local,
    multicast or unspecified. Unlike `is_global`, documentation ranges count, since Python 3.11.4 calls them
    private and the synthetic data uses them (#150)."""
    try:
        a = ipaddress.ip_address(value)
    except ValueError:
        return False
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return False
    return not any(a in n for n in _INTERNAL_NETS if n.version == a.version)


# ---- the snapshot a scan freezes at start ------------------------------------------------

def snapshot_scope(db: DB, scan_id: str, run_dir: Path) -> dict:
    """Freeze the scan's scope: the roots, the light-touch hosts, the DNS-only hosts and the exclusions.

    Written both as one JSON snapshot and as the flat word-lists tools take on the command line, so every
    later stage reads the scope that was confirmed at start rather than the live (still-editable) rows.
    """
    scan = db.one("SELECT root_domain FROM scans WHERE id = ?", scan_id)
    rows = db.all("SELECT value, kind, grp, decision, third_party FROM scope_items WHERE scan_id = ?", scan_id)
    roots = [scan["root_domain"]] + sorted(r["value"] for r in rows
                                           if r["kind"] == "related" and r["decision"] == "included" and not r["third_party"])
    light, dns_only, excl = set(roots), set(), set()
    for r in rows:
        v = r["value"]
        if r["kind"] == "exclusion" or (r["kind"] == "subdomain" and r["decision"] == "excluded"):
            excl.add(v)
        elif r["kind"] == "subdomain" and r["decision"] == "included" and not v.startswith("*."):
            (dns_only if r["grp"] in ("third_party", "no_dns") else light).add(v)
    light -= excl
    dns_only -= excl | light
    snap = {"roots": roots, "light_hosts": sorted(light), "dns_hosts": sorted(dns_only), "exclusions": sorted(excl)}
    (run_dir / "scope").mkdir(parents=True, exist_ok=True)
    for name, items in (("roots.txt", roots), ("hosts_light.txt", snap["light_hosts"]),
                        ("hosts_dnsonly.txt", snap["dns_hosts"]), ("blacklist.txt", snap["exclusions"])):
        (run_dir / "scope" / name).write_text("\n".join(items) + ("\n" if items else ""))
    (run_dir / "scope" / "snapshot.json").write_text(json.dumps(snap, indent=2))
    return snap
