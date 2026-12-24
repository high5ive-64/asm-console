"""cdncheck: CDN / WAF / cloud classification of resolved IPs (offline)."""
from __future__ import annotations

import json
import re

from ..context import Ctx, StageSkip
from ...scope import is_public_ip
from ..intake import _upsert_asset


def parse_cdncheck(text: str) -> dict[str, dict]:
    """cdncheck -jsonl lines, or its plain '1.2.3.4 [waf] [cloudflare]' output. Only matched inputs are printed."""
    out: dict[str, dict] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                r = json.loads(line)
            except (ValueError, RecursionError):
                continue
            key = str(r.get("ip") or r.get("input") or "").strip()
            if not key:
                continue
            e = out.setdefault(key, {})
            for kind in ("cdn", "waf", "cloud"):
                if r.get(kind) or r.get(f"{kind}_name"):
                    e[kind] = str(r.get(f"{kind}_name") or kind)
            continue
        m = re.match(r"^(\S+)\s+\[(cdn|waf|cloud)\]\s+\[([^\]]+)\]", line)
        if m:
            out.setdefault(m.group(1), {})[m.group(2)] = m.group(3)
    return out


async def st_cdn(c: Ctx) -> dict:
    db = c.db()
    try:
        rows = db.all("SELECT host, ips, cdn FROM assets WHERE scan_id = ?", c.scan_id)
    finally:
        db.close()
    ips = sorted({ip for r in rows for ip in json.loads(r["ips"]) if is_public_ip(ip)})
    if not ips:
        raise StageSkip("no resolved IPs yet")
    inp = c.file("cdn/ips.txt")
    inp.write_text("\n".join(ips) + "\n")
    out = c.file("cdn/cdncheck.jsonl")
    # IP input only: cdncheck matches against provider ranges built into the binary, so nothing is sent anywhere
    await c.runner.run("cdn", ["cdncheck", "-i", str(inp), "-resp", "-jsonl", "-silent", "-nc"], c.timeout("cdn", 5),
                       stdout_file=out)
    verdict = parse_cdncheck(out.read_text(errors="replace") if out.exists() else "")
    counts = {"ips_checked": len(ips), "cdn": 0, "waf": 0, "cloud": 0, "hosts_reclassified": 0}
    for v in verdict.values():
        for k in ("cdn", "waf", "cloud"):
            counts[k] += int(k in v)
    db = c.db()
    try:
        with db.tx():
            for r in rows:
                host_ips = [ip for ip in json.loads(r["ips"]) if is_public_ip(ip)]
                if not host_ips:
                    continue
                edge: dict[str, str] = {}
                for ip in host_ips:
                    for k, name in verdict.get(ip, {}).items():
                        edge.setdefault(k, name)
                clouds = {verdict.get(ip, {}).get("cloud") for ip in host_ips}
                if len(clouds) == 1 and None not in clouds:      # "cloud" is set by any one address; this only when all are in it
                    edge["cloud_all"] = edge["cloud"]
                is_edge = bool(edge.get("cdn") or edge.get("waf"))
                if is_edge != bool(r["cdn"]):
                    counts["hosts_reclassified"] += 1
                _upsert_asset(db, c.scan_id, r["host"], edge=edge, cdn_exact=is_edge)
    finally:
        db.close()
    c.file("cdn/verdict.json").write_text(json.dumps(verdict, indent=2))
    return counts
