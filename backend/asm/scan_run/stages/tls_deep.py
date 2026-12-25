"""testssl.sh on a handful of key hosts."""
from __future__ import annotations

import re

from ..context import Ctx, StageSkip
from ...runner import StageFailed
from ..intake import _clear, _finding, _rotate, status_rank
from ._common import _load_json_any
from .port_check import kept_ids, not_targeted, unheard


TESTSSL_SEV = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


TESTSSL_SAFE = ["--protocols", "--server-defaults", "--server-preference", "--std", "--headers"]


TESTSSL_SKIP_IDS = re.compile(r"^(scanTime|engine_problem|service|pre_|clientsimulation|cipher_order|DNS_CAArecord$|cert_crlDistributionPoints)")


def testssl_hosts(c: Ctx) -> list[str]:
    wanted = c.options.get("testssl_hosts") or []
    chosen = [h for h in wanted if h in c.light_hosts]
    if chosen:
        return c.first("tls_deep", chosen, int(c.options.get("testssl_max_hosts", 5)), "hosts in the deep TLS check")
    if any(h in c.dns_hosts for h in wanted):
        return []                       # they moved to someone else's servers (#395): don't test hosts nobody picked instead
    db = c.db()
    try:
        rows = {r["host"]: r for r in db.all("SELECT host, is_live, http_status FROM assets WHERE scan_id = ?", c.scan_id)}
    finally:
        db.close()
    live = [h for h in c.light_hosts if rows.get(h) and rows[h]["is_live"]]
    roots_first = sorted(live, key=lambda h: (0 if h in c.roots else 1 if h.startswith("www.") and h[4:] in c.roots else 2,
                                              status_rank(rows[h]["http_status"]), len(h)))
    return c.first("tls_deep", roots_first, int(c.options.get("testssl_max_hosts", 5)), "hosts in the deep TLS check")


def parse_testssl(data) -> list[dict]:
    rows = data if isinstance(data, list) else data.get("scanResult", []) if isinstance(data, dict) else []
    flat = []
    for r in rows:
        if isinstance(r, dict) and "id" in r:
            flat.append(r)
        elif isinstance(r, dict):           # --json-pretty layout: sections of lists
            for v in r.values():
                if isinstance(v, list):
                    flat += [x for x in v if isinstance(x, dict) and "id" in x]
    return flat


TESTSSL_NO_RESULT = ("scanProblem", "scanTime", "engine_problem", "optimal_proto")


async def st_tls_deep(c: Ctx) -> dict:
    hosts = testssl_hosts(c)
    if not hosts:
        raise StageSkip("the hosts chosen for it are on someone else's servers now" if any(h in c.dns_hosts for h in c.options.get("testssl_hosts") or [])
                        else "no live hosts to test")
    vuln = bool(c.options.get("testssl_vuln_checks"))
    if vuln:
        c.runner.event("tls_deep", "Vulnerability probes are ON: testssl.sh will send deliberately malformed TLS handshakes "
                                   "(Heartbleed, CCS, ROBOT...). Make sure this is covered by your authorisation.", "warn")
    counts = {"hosts": 0, "high": 0, "medium": 0, "low": 0, "grades": {}}
    per_host = max(300, c.timeout("tls_deep", 60) // max(1, len(hosts)))
    read: set[str] = set()
    for h in hosts:
        out = c.file(f"tls/testssl/{h}.json")
        _rotate(out)
        argv = ["testssl.sh", "--quiet", "--warnings", "batch", "--color", "0", "--ip", "one", "--connect-timeout", "10",
                "--openssl-timeout", "10", *TESTSSL_SAFE, *(["--vulnerable"] if vuln else []), "--jsonfile", str(out), h]
        try:
            await c.runner.run("tls_deep", argv, per_host, line_filter=lambda l: False)
        except StageFailed as exc:
            c.runner.event("tls_deep", f"{h}: {exc}; moving on.", "warn")
        try:
            rows = parse_testssl(_load_json_any(out))
        except StageFailed:
            rows = []
        if all(r.get("id") in TESTSSL_NO_RESULT for r in rows):      # none at all, or only that it could not connect (#485)
            c.runner.event("tls_deep", f"{h}: testssl.sh wrote no results that can be read; earlier findings kept.", "warn")
            continue
        counts["hosts"] += 1
        read.add(h)
        db = c.db()
        try:
            with db.tx():
                _clear(db, c.scan_id, "testssl", h)
                for r in rows:
                    rid = str(r.get("id", ""))
                    if rid == "overall_grade":
                        counts["grades"][h] = r.get("finding")
                    sev = TESTSSL_SEV.get(str(r.get("severity", "")).upper())
                    if not sev or TESTSSL_SKIP_IDS.match(rid):
                        continue
                    counts[sev] += 1
                    title = f"TLS ({rid}): {str(r.get('finding', '')).strip()}"[:200]
                    _finding(db, c.scan_id, "tls", sev, title, h, "testssl",
                             " ".join(x for x in (str(r.get("cve") or ""), str(r.get("cwe") or "")) if x).strip() or None, efile=f"tls/testssl/{h}.json")
        finally:
            db.close()
    if not counts["hosts"]:
        raise StageFailed("testssl.sh wrote no results that can be read")
    missed = not_targeted(c, "testssl", read, port=443)     # not picked, or nothing readable came back
    db = c.db()
    try:
        for r in db.all("SELECT DISTINCT host FROM findings WHERE scan_id = ? AND source_tool = 'testssl'", c.scan_id):
            if r["host"] not in hosts:
                _clear(db, c.scan_id, "testssl", r["host"], keep=kept_ids(missed))
    finally:
        db.close()
    grades = counts.pop("grades")
    return counts | {"vulnerability_probes": vuln, "tested": ", ".join(hosts),
                     "grades": ", ".join(f"{h} {g}" for h, g in grades.items()) or "n/a",
                     **unheard(missed, hosts)}
