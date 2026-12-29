"""naabu: opt-in active port confirmation (TCP connect, low rate)."""
from __future__ import annotations

import json
import urllib.parse
from collections.abc import Callable, Collection
from pathlib import Path
from typing import Any

from ... import findings
from ...runner import StageFailed
from ..context import Ctx, StageSkip
from ..intake import RISKY_PORTS, _clear, _finding, _rotate
from ._common import _addresses, _earlier, _own_ips, shared_ips


TOP_100_PORTS = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199,
                 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025,
                 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306,
                 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646,
                 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155,
                 49156, 49157]


def parse_naabu(text: str) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                r = json.loads(line)
            except (ValueError, RecursionError):
                continue
            ip, port = str(r.get("ip") or r.get("host") or ""), r.get("port")
            if isinstance(port, dict):
                port = port.get("Port") or port.get("port")
        else:
            ip, _, port = line.rpartition(":")
        try:
            out.setdefault(ip, set()).add(int(port))
        except (TypeError, ValueError, OverflowError):
            pass
    return out


def censys_mark(listed: dict[int, list[str]], port: int) -> str:
    """Set when the port was only probed because Censys listed it (on any of your IPs), so it isn't probed when Censys isn't asked."""
    return "" if port in TOP_100_PORTS else findings.censys_mark(listed.get(port, []))


def _with_lookups(listed: dict[int, list[str]], answers: Path) -> dict[int, list[str]]:
    """`listed` plus what this run's lookups returned: a port that isn't risky has no finding to say Censys listed it."""
    out = {p: set(ips) for p, ips in listed.items()}
    for ip, d in (json.loads(answers.read_text()) if answers.exists() else {}).items():
        for p in d["ports"]:
            out.setdefault(int(p), set()).add(ip)
    return {p: sorted(ips) for p, ips in out.items()}


def _censys_listed(db, scan_id: str) -> dict[int, list[str]]:
    """port -> the IPs Censys listed it on, from its findings: a re-run keeps those for addresses it got no answer about."""
    listed: dict[int, list[str]] = {}
    for r in db.all("SELECT evidence_ref FROM findings WHERE scan_id = ? AND source_tool = 'censys'", scan_id):
        ip, _, port = str(r["evidence_ref"]).rpartition(":")
        listed.setdefault(int(port), []).append(ip)
    return {p: sorted(ips) for p, ips in listed.items()}


def _closed(c: Ctx, ip: str, port: int) -> bool:
    """Whether this scan's port scan shows nothing listening at ip:port. Only where another port there answered:
    a host that is down looks closed all over."""
    report = c.run_dir / "services" / "port_check.json"
    entry = json.loads(report.read_text()).get(ip, {}) if report.exists() else {}
    found = entry.get("open")
    # what naabu was given, not what the assets list now (#479); a report from before that was stored had the top 100 at least
    if not found or port in found or port not in entry.get("tried", TOP_100_PORTS):
        return False
    db = c.db()
    try:
        # a run that failed or was cut short leaves an earlier report behind; one left out of a re-run keeps its "done"
        return bool(db.one("SELECT 1 FROM stages WHERE scan_id = ? AND stage_key = 'port_check' AND status = 'done'", c.scan_id))
    finally:
        db.close()


def not_targeted(c: Ctx, tool: str, asked: set[str], port: int | None = None,
                 wanted: Callable[[Any], object] = lambda r: True) -> dict[str, list[int]]:
    """host -> finding ids, for `tool`'s earlier findings on hosts this run didn't ask (down, not picked, or over the cap) that may
    still stand (#467, #476). Not one the scan no longer has, or whose port (`port`, else the web address's) the port scan found
    closed on every address."""
    addresses = _addresses(c)
    listed = {h.lower() for h in c.light_hosts}
    out: dict[str, list[int]] = {}
    for r in _earlier(c, tool):
        host = r["host"]
        # a name still on the target list isn't gone: a passing DNS failure leaves it no asset row (#479, #496)
        if host in asked or host not in addresses and host.lower() not in listed or not wanted(r):
            continue
        number = port
        if number is None:
            try:
                u = urllib.parse.urlsplit(str(r["web_url"] or ""))
                number = u.port or (80 if u.scheme == "http" else 443)
            except ValueError:
                pass      # unreadable, so it can't be shown closed
        ips = addresses.get(host)
        if not (number and ips and all(_closed(c, ip, number) for ip in ips)):
            out.setdefault(host, []).append(r["id"])
    return out


def kept_ids(missed: dict[str, list[int]]) -> list[int]:
    return [i for ids in missed.values() for i in ids]


def unheard(missed: dict[str, list[int]], targeted: Collection[str]) -> dict[str, list[str]]:
    """not_targeted()'s hosts for a stage's summary: `no_answer` for those the stage did ask (#485)."""
    said = {"no_answer": sorted(set(missed) & set(targeted)), "not_targeted": sorted(set(missed) - set(targeted))}
    return {k: v for k, v in said.items() if v}


async def st_port_check(c: Ctx) -> dict:
    ips = _own_ips(c)
    if not ips:
        raise StageSkip("no public IPs of yours known (CDN and shared-platform IPs are never scanned)")
    db = c.db()
    try:
        reported: dict[str, set[int]] = {}
        for r in db.all("SELECT ips, ports FROM assets WHERE scan_id = ?", c.scan_id):
            for ip in json.loads(r["ips"]):
                if ip in ips:
                    reported.setdefault(ip, set()).update(int(p) for p in json.loads(r["ports"]))
    finally:
        db.close()
    targets = c.first("port_check", sorted(ips), 256, "public IPs in the port scan")
    ports = sorted(set(TOP_100_PORTS) | {p for s in reported.values() for p in s if 0 < p < 65536})
    c.runner.event("port_check", f"ACTIVE: TCP connect checks on {len(ports)} ports across {len(targets)} of your own IPs "
                                 "(~100 packets/second). CDN edges and shared third-party platforms are excluded.", "warn")
    f = c.file("services/port_check_ips.txt")
    f.write_text("\n".join(targets) + "\n")
    out = c.file("services/naabu.jsonl")
    _rotate(out)
    rc = await c.runner.run("port_check", ["naabu", "-list", str(f), "-p", ",".join(map(str, ports)), "-s", "c", "-rate", "100",
                                           "-c", "25", "-retries", "1", "-timeout", "1500", "-json", "-silent", "-duc", "-o", str(out)],
                            c.timeout("port_check", 30))
    if rc:      # naabu v2.8.0 exits 0 after a whole run, open ports or none: anything else broke off part-way
        raise StageFailed(f"naabu stopped before it finished (exit code {rc}), so its results aren't used")
    found = parse_naabu(out.read_text(errors="replace") if out.exists() else "")
    counts = {"ips_checked": len(targets), "ports_per_ip": len(ports), "confirmed_open": 0, "not_in_shodan": 0,
              "shodan_but_closed": 0, "new_risky": 0}
    report = {}
    db = c.db()
    try:
        listed = _censys_listed(db, c.scan_id)
        any_listed = _with_lookups(listed, c.run_dir / "services" / "censys.json")
        with db.tx():
            _clear(db, c.scan_id, "naabu")
            for ip in targets:
                open_now, rep = found.get(ip, set()), reported.get(ip, set())
                counts["confirmed_open"] += len(open_now)
                new, stale = open_now - rep, rep - open_now
                counts["not_in_shodan"] += len(new)
                counts["shodan_but_closed"] += len(stale)
                report[ip] = {"open": sorted(open_now), "new": sorted(new), "closed_since_shodan": sorted(stale), "tried": ports}
                hosts = ips.get(ip, [])
                for h in hosts or [ip]:
                    row = db.one("SELECT ports_confirmed FROM assets WHERE scan_id = ? AND host = ?", c.scan_id, h)
                    if row is not None:
                        db.run("UPDATE assets SET ports_confirmed = ? WHERE scan_id = ? AND host = ?",
                               json.dumps(sorted(open_now)), c.scan_id, h)
                where = hosts or ip
                for p in sorted(new):
                    if p in RISKY_PORTS:
                        sev, label = RISKY_PORTS[p]
                        counts["new_risky"] += 1
                        _finding(db, c.scan_id, "exposure", sev, f"{label} exposed on port {p} (confirmed, not in Shodan's data)",
                                 where, "naabu", f"{censys_mark(listed, p)}{ip}:{p}", efile="services/port_check.json")
                # the info findings are marked only when Censys alone led to every port in them (#453)
                if new:
                    marks = [censys_mark(any_listed, p) for p in new]
                    mark = findings.censys_mark(sorted({i for p in new for i in any_listed[p]})) if all(marks) else ""
                    _finding(db, c.scan_id, "exposure", "info", f"{len(new)} open port{'s' if len(new) != 1 else ''} not in Shodan's data",
                             where, "naabu", f"{mark}{ip}: " + ", ".join(map(str, sorted(new))), efile="services/port_check.json")
                if stale:
                    # shortcut: a port Shodan lists too is marked all the same, which only errs towards "not checked"
                    mark = findings.censys_mark([ip]) if all(ip in any_listed.get(p, []) for p in stale) else ""
                    _finding(db, c.scan_id, "exposure", "info",
                             f"{len(stale)} port{'s' if len(stale) != 1 else ''} listed as open are closed now",
                             where, "naabu", f"{mark}{ip}: " + ", ".join(map(str, sorted(stale))), efile="services/port_check.json")
    finally:
        db.close()
    c.file("services/port_check.json").write_text(json.dumps(report, indent=2))
    # a shared platform is never scanned, so an earlier finding on one isn't fixed
    return {**counts, "not_targeted": sorted(f"ip:{ip}" for ip in shared_ips(c))}
