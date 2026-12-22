"""dnsx: full DNS record snapshot (DNS only)."""
from __future__ import annotations

import json

from ..context import Ctx, StageSkip
from ...runner import StageFailed
from ..intake import _clear, _finding, _rotate
from ._common import _own_ips, _under


DNS_TYPES = ("a", "aaaa", "cname", "mx", "ns", "txt", "caa")


def parse_dnsx(text: str) -> dict[str, dict[str, list[str]]]:
    out: dict[str, dict[str, list[str]]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except (ValueError, RecursionError):
            continue
        host = str(r.get("host") or "").lower().rstrip(".")
        if not host:
            continue
        rec = out.setdefault(host, {})
        for t in DNS_TYPES:
            vals = r.get(t) or []
            if isinstance(vals, (str, dict)):
                vals = [vals]
            elif not isinstance(vals, list):    # a bare number or bool isn't a record set; don't iterate it
                continue
            for v in vals:
                if isinstance(v, dict):         # some dnsx versions emit CAA as objects
                    v = " ".join(str(x) for x in v.values())
                v = str(v).strip().rstrip(".")
                if v and v not in rec.setdefault(t.upper(), []):
                    rec[t.upper()].append(v)
    return out


DNS_BRUTE_WORDS = (
    "www api dev staging stage test qa uat prod preprod demo beta alpha sandbox admin portal app apps web mail smtp "
    "imap pop webmail mx mx1 mx2 ns ns1 ns2 dns vpn remote gateway gw proxy cdn static assets img images media files "
    "download downloads docs doc wiki blog shop store cart checkout pay payment payments billing invoice support help "
    "status monitor monitoring metrics grafana kibana prometheus jenkins ci cd git gitlab github jira confluence "
    "dashboard console manage internal intranet extranet corp office hr finance legal m mobile auth login sso idp "
    "oauth accounts account id identity secure vault secrets config api1 api2 api-dev api-staging v1 v2 v3 graphql ws "
    "socket live events data db database sql mysql postgres redis cache queue mq kafka s3 backup backups old legacy "
    "new beta2 edge origin lb loadbalancer k8s kube cluster node1 node2 registry harbor nexus artifactory email "
    "newsletter crm erp analytics tracking pixel tag cms wp wordpress drupal partner partners vendor vendors client "
    "clients customer customers public private test1 test2 demo1 uat1 training lab labs research"
).split()


async def st_dns(c: Ctx) -> dict:
    hosts = sorted(c.all_hosts | set(c.roots))
    if not hosts:
        raise StageSkip("no hosts")
    f = c.file("dns/hosts.txt")
    f.write_text("\n".join(hosts) + "\n")
    out = c.file("dns/dnsx.jsonl")
    _rotate(out)
    await c.runner.run("dns", ["dnsx", "-l", str(f), *[f"-{t}" for t in DNS_TYPES], "-resp", "-json", "-silent",
                               "-t", "20", "-rl", "100", "-duc", "-o", str(out)], c.timeout("dns", 15))
    recs = parse_dnsx(out.read_text(errors="replace") if out.exists() else "")
    import ipaddress
    private = []
    db = c.db()
    try:
        with db.tx():
            db.run("DELETE FROM dns_records WHERE scan_id = ?", c.scan_id)
            _clear(db, c.scan_id, "dnsx")
            for host, rr in recs.items():
                for t, vals in rr.items():
                    for v in vals:
                        db.run("INSERT OR IGNORE INTO dns_records (scan_id, host, rtype, value) VALUES (?, ?, ?, ?)",
                               c.scan_id, host, t, v[:1000])
                bad = []
                for ip in rr.get("A", []) + rr.get("AAAA", []):
                    try:
                        a = ipaddress.ip_address(ip)
                        if a.is_private or a.is_loopback or a.is_link_local:
                            bad.append(ip)
                    except ValueError:
                        pass
                if bad:
                    private.append(host)
                    _finding(db, c.scan_id, "exposure", "low", "Public DNS name resolves to a private/internal address",
                             host, "dnsx", ", ".join(bad[:5]), efile="dns/dnsx.jsonl")
    finally:
        db.close()
    counts = {"hosts": len(recs), "records": sum(len(v) for r in recs.values() for v in r.values()),
              "cnames": sum(1 for r in recs.values() if r.get("CNAME")), "private_addresses": len(private),
              "brute_new_hosts": 0, "ptr_names": 0, "cohosted_found": 0}
    if c.options.get("reverse_dns", True):
        counts["ptr_names"], counts["cohosted_found"] = await _reverse_dns(c)
    if c.options.get("dns_bruteforce"):
        counts["brute_new_hosts"] = await _dns_brute(c, set(c.all_hosts))
    return counts


def parse_dnsx_ptr(text: str) -> dict[str, list[str]]:
    """dnsx -ptr -json: {ip: [names]}."""
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except (ValueError, RecursionError):
            continue
        ip = str(r.get("host") or r.get("ip") or "").strip()
        names = r.get("ptr") or r.get("a") or []
        if isinstance(names, str):
            names = [names]
        elif not isinstance(names, list):      # a bare number or bool isn't a name list; don't iterate it
            continue
        if ip:
            for n in names:
                n = str(n).strip().rstrip(".").lower()
                if n and n not in out.setdefault(ip, []):
                    out[ip].append(n)
    return out


async def _reverse_dns(c: Ctx) -> tuple[int, int]:
    """PTR lookups on your own public IPs (not CDN/shared): finds co-hosted names discovery may have missed."""
    ips = sorted(_own_ips(c))
    if not ips:
        return 0, 0
    f = c.file("dns/own_ips.txt")
    f.write_text("\n".join(ips) + "\n")
    out = c.file("dns/ptr.jsonl")
    _rotate(out)
    try:
        await c.runner.run("dns", ["dnsx", "-l", str(f), "-ptr", "-resp", "-json", "-silent", "-t", "20", "-rl", "100",
                                   "-duc", "-o", str(out)], c.timeout("dns", 15))
    except StageFailed as exc:
        c.runner.event("dns", f"reverse DNS failed: {exc}", "warn")
        return 0, 0
    ptr = parse_dnsx_ptr(out.read_text(errors="replace") if out.exists() else "")
    names = {n for v in ptr.values() for n in v}
    known = {h.lower() for h in c.all_hosts}
    cohosted = 0
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "ptr")
            for ip, ns in ptr.items():
                for n in ns:
                    db.run("INSERT OR IGNORE INTO dns_records (scan_id, host, rtype, value) VALUES (?, ?, 'PTR', ?)",
                           c.scan_id, ip, n[:1000])
                new = [n for n in ns if _under(n, c.roots) and n not in known]
                for n in new:
                    cohosted += 1
                    _finding(db, c.scan_id, "surface", "low", "Co-hosted name found by reverse DNS (not in discovery)",
                             n, "ptr", f"shares {ip}", efile="dns/ptr.jsonl")
    finally:
        db.close()
    return len(names), cohosted


async def _dns_brute(c: Ctx, known: set[str]) -> int:
    """Opt-in subdomain brute: resolve a wordlist against each root. Active — many queries to the target's DNS."""
    c.runner.event("dns", f"ACTIVE: brute-forcing {len(DNS_BRUTE_WORDS)} subdomain names against your DNS for each root "
                          f"domain ({len(c.roots)} roots). This is a lot of DNS queries from this machine's IP.", "warn")
    wl = c.file("dns/wordlist.txt")
    wl.write_text("\n".join(DNS_BRUTE_WORDS) + "\n")
    new = 0
    db = c.db()
    try:
        for root in c.roots:
            out = c.file(f"dns/brute_{root}.jsonl")
            _rotate(out)
            try:
                await c.runner.run("dns", ["dnsx", "-d", root, "-w", str(wl), "-a", "-cname", "-resp", "-json",
                                           "-silent", "-t", "40", "-rl", "500", "-duc", "-o", str(out)], c.timeout("dns", 15))
            except StageFailed as exc:
                c.runner.event("dns", f"brute of {root} failed: {exc}", "warn")
                continue
            recs = parse_dnsx(out.read_text(errors="replace") if out.exists() else "")
            with db.tx():
                for host, rr in recs.items():
                    host = host.lower().rstrip(".")
                    if not _under(host, c.roots):
                        continue
                    for t, vals in rr.items():
                        for v in vals:
                            db.run("INSERT OR IGNORE INTO dns_records (scan_id, host, rtype, value) VALUES (?, ?, ?, ?)",
                                   c.scan_id, host, t, v[:1000])
                    if host not in known:
                        new += 1
                        _finding(db, c.scan_id, "surface", "low", "Subdomain found by DNS brute-force (not in discovery)",
                                 host, "dnsx", ", ".join(rr.get("A", []) + rr.get("CNAME", []))[:200] or None, efile=f"dns/brute_{root}.jsonl")
    finally:
        db.close()
    return new
