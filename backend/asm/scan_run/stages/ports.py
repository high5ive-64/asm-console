"""Exposed services from Shodan InternetDB (passive) over resolved IPs and extra/cloudlist IPs, plus Censys with a token."""
from __future__ import annotations

import json
import re

from ..context import Ctx, StageSkip
from ...db import DB
from ...scope import is_public_ip
from ..intake import RISKY_PORTS, _clear, _finding, _upsert_asset
from . import _censys
from ._common import _extra_ips, _own_ips


NMAP_REPORT_RE = re.compile(r"^Nmap scan report for (?:\S+ \(([^)]+)\)|(\S+))\s*$")


NMAP_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\b")


def parse_nmap_names(text: str) -> dict[str, str]:
    """The hostname smap reports for each IP (from Shodan), when it gives one."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^Nmap scan report for (\S+) \(([^)]+)\)\s*$", line.strip())
        if m:
            out[m.group(2).strip("[]")] = m.group(1).lower().rstrip(".")
    return out


def parse_nmap_normal(text: str) -> dict[str, list[int]]:
    """smap writes nmap's normal (-oN) format: a 'Nmap scan report for name (ip)' line, then 'port/tcp open ...' lines."""
    out: dict[str, list[int]] = {}
    ip = None
    for line in text.splitlines():
        m = NMAP_REPORT_RE.match(line.strip())
        if m:
            ip = (m.group(1) or m.group(2)).strip("[]")
            continue
        m = NMAP_PORT_RE.match(line.strip())
        if m and ip:
            out.setdefault(ip, []).append(int(m.group(1)))
    return out


async def _smap(c: Ctx, stage: str, ips: list[str], tag: str) -> dict[str, list[int]]:
    if not ips:
        return {}
    ip_file = c.file(f"services/{tag}_ips.txt")
    ip_file.write_text("\n".join(ips) + "\n")
    normal = c.file(f"services/{tag}.txt")
    # smap doesn't write nmap's -oP "pairs" format, so read the normal output it does write
    await c.runner.run(stage, ["smap", "-iL", str(ip_file), "-oN", str(normal)], c.timeout(stage, 30))
    text = normal.read_text(errors="replace") if normal.exists() else ""
    c.results[f"smap_names_{tag}"] = parse_nmap_names(text)
    return parse_nmap_normal(text)


def _risky(db: DB, c: Ctx, ip: str, ports: list[int], hosts: list[str], tool: str) -> int:
    n = 0
    for p in sorted(set(ports)):
        if p in RISKY_PORTS:
            sev, label = RISKY_PORTS[p]
            _finding(db, c.scan_id, "exposure", sev, f"{label} exposed on port {p}", hosts or ip, tool, f"{ip}:{p}", efile="services/shared_ips.json")
            n += 1
    return n


def is_shared_infra(shodan_name: str | None, roots: list[str]) -> bool:
    if not shodan_name:
        return False
    return not any(shodan_name == r or shodan_name.endswith("." + r) for r in roots)


def _named_yours(db: DB, scan_id: str) -> set[str]:
    """Addresses Shodan has named under your domain in any scan of this target."""
    return {ip for r in db.all("SELECT st.summary FROM scans s JOIN stages st ON st.scan_id = s.id AND st.stage_key = 'ports' "
                               "WHERE s.root_domain = (SELECT root_domain FROM scans WHERE id = ?)", scan_id)
            for ip in json.loads(r["summary"] or "{}").get("yours_by_name", [])}


async def st_ports(c: Ctx) -> dict:
    db = c.db()
    try:
        rows = db.all("SELECT host, ips, cdn FROM assets WHERE scan_id = ?", c.scan_id)
    finally:
        db.close()
    # st_cloud reports pasted + cloudlist IPs under internetdb-extra; ports must not double-report
    extra = set(_extra_ips(c))
    ip_hosts: dict[str, list[str]] = {}
    for r in rows:
        if r["cdn"]:
            continue
        for ip in json.loads(r["ips"]):
            if is_public_ip(ip) and ip not in extra:
                ip_hosts.setdefault(ip, []).append(r["host"])
    if not ip_hosts:
        raise StageSkip("no non-CDN public IPs known yet")
    found = await _smap(c, "ports", sorted(ip_hosts), "dns")
    names = c.results.get("smap_names_dns", {})
    risky = 0
    db = c.db()
    try:
        # one address can have several names and Shodan reports one at a time, so yours once is yours from then on (#511)
        yours = {ip for ip in ip_hosts if names.get(ip) and not is_shared_infra(names[ip], c.roots)} | (_named_yours(db, c.scan_id) & set(ip_hosts))
        shared = {ip for ip in found if ip not in yours and is_shared_infra(names.get(ip), c.roots)}
        with db.tx():
            _clear(db, c.scan_id, "internetdb")
            for ip, ports in found.items():
                for h in ip_hosts.get(ip, []):
                    _upsert_asset(db, c.scan_id, h, ports=ports)
                if ip in shared:
                    # Shodan names the IP after someone else (a SaaS or hosting platform your subdomain points at):
                    # its open ports are the vendor's, so they aren't reported as your exposed services.
                    continue
                risky += _risky(db, c, ip, ports, ip_hosts.get(ip, []), "internetdb")
    finally:
        db.close()
    own = {ip: p for ip, p in found.items() if ip not in shared}
    c.file("services/shared_ips.json").write_text(json.dumps(sorted(shared)))
    if shared:
        c.runner.event("ports", f"{len(shared)} IPs belong to shared third-party platforms (Shodan names them after other "
                                "organisations); their ports aren't counted as your exposed services.")
    # the IPs Shodan has nothing on come first: that's where a second source adds most
    todo = sorted((ip for ip in _own_ips(c) if ip in ip_hosts), key=lambda ip: (ip in own, ip))
    seen, counts = await _censys.lookup(c, todo)
    # and those never up for a lookup: an IP that became a pasted or cloud one since an earlier scan isn't fixed either
    counts["censys_unasked"] = sorted((set(ip_hosts) | extra) - (set(todo) - set(counts["censys_unasked"])))
    answers = c.file("services/censys.json")      # st_intel reads the software, port_check the ports
    # a re-run keeps what an earlier run of this scan heard about IPs not answered for now: no finding records a port that isn't risky (#463)
    kept = {ip: d for ip, d in (json.loads(answers.read_text()) if answers.exists() else {}).items() if ip in counts["censys_unasked"]}
    if kept:
        counts.setdefault("censys_lookups", 0)      # a comparison must know Censys was asked, even if the token has gone since
    tmp = answers.with_suffix(".tmp")    # this file is read back now, so it is never left half written
    tmp.write_text(json.dumps({**kept, **seen}))
    tmp.replace(answers)
    db = c.db()
    try:
        with db.tx():
            for r in db.all("SELECT id, evidence_ref FROM findings WHERE scan_id = ? AND source_tool = 'censys'", c.scan_id):
                ip, _, port = str(r["evidence_ref"]).rpartition(":")
                if ip not in counts["censys_unasked"] or int(port) in own.get(ip, []):      # on a re-run, keep what wasn't looked up again
                    db.run("DELETE FROM findings WHERE id = ?", r["id"])
            for ip, d in seen.items():
                new = sorted(set(d["ports"]) - set(own.get(ip, [])))
                for h in ip_hosts[ip]:
                    _upsert_asset(db, c.scan_id, h, ports=new)
                risky += _risky(db, c, ip, new, ip_hosts[ip], "censys")
                if new:
                    own[ip] = [*own.get(ip, []), *new]
    finally:
        db.close()
    return {"ips_checked": len(ip_hosts), "ips_with_ports": len(own), "shared_platform_ips": len(shared),
            "open_ports": sum(len(set(p)) for p in own.values()), "risky_services": risky, **counts,
            **({"yours_by_name": sorted(yours)} if yours else {}),
            # an earlier port finding on an address left out now isn't fixed (#511)
            **({"not_targeted": [f"ip:{ip}" for ip in sorted(shared)]} if shared else {})}


async def st_cloud(c: Ctx) -> dict:
    ips = _extra_ips(c)        # pasted IPs plus cloudlist's public IPs
    if not ips:
        raise StageSkip("no extra IPs supplied and none from cloudlist")
    found = await _smap(c, "cloud", ips, "extra")
    risky = 0
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "internetdb-extra")
            for ip, ports in found.items():
                _upsert_asset(db, c.scan_id, ip, ips=[ip], ports=ports)
                risky += _risky(db, c, ip, ports, [], "internetdb-extra")
    finally:
        db.close()
    return {"ips_checked": len(ips), "ips_with_ports": len(found), "open_ports": sum(len(set(p)) for p in found.values()),
            "risky_services": risky}
