"""dnsReaper: subdomain takeover signatures (DNS only), plus the live-host baddns pass."""
from __future__ import annotations

from ..context import Ctx, StageSkip
from ...runner import StageFailed
from ..intake import _clear, _drop_repeats, _finding, _last_finding, _rotate
from ._common import _under, _load_json_any
from ..bbot import run_baddns


def _lower_keys(d: dict) -> dict:
    return {str(k).lower().replace(" ", "_"): v for k, v in d.items()}


DNSREAPER_SEV = {"confirmed": "high", "potential": "medium", "unlikely": "low"}


def parse_dnsreaper(data) -> list[dict]:
    rows = data if isinstance(data, list) else (data.get("findings") or data.get("results") or []) if isinstance(data, dict) else []
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        r = _lower_keys(r)
        dom = str(r.get("domain") or r.get("subdomain") or "").lower().rstrip(".")
        if not dom:
            continue
        out.append({"domain": dom, "signature": str(r.get("signature") or "unknown"),
                    "info": str(r.get("info") or ""), "confidence": str(r.get("confidence") or "POTENTIAL").lower(),
                    "more_info": str(r.get("more_info_url") or r.get("more_info") or "")})
    return out


async def _dnsreaper_run(c: Ctx, tag: str, args: list[str]) -> list[dict]:
    base = c.file(f"takeover/{tag}")
    for p in (base, base.with_suffix(".json")):
        _rotate(p)
    await c.runner.run("takeover", ["dnsreaper", *args, "--out", str(base), "--out-format", "json", "--parallelism", "20"],
                       c.timeout("takeover", 30))
    # dnsReaper appends the format extension to --out
    for p in (base.with_suffix(".json"), base):
        if p.exists():
            return parse_dnsreaper(_load_json_any(p))
    return []


async def st_takeover(c: Ctx) -> dict:
    hosts = sorted(c.all_hosts)
    if not hosts:
        raise StageSkip("no hosts")
    f = c.file("takeover/hosts.txt")
    f.write_text("\n".join(hosts) + "\n")
    failed: StageFailed | None = None
    found: list[dict] = []
    try:
        found = await _dnsreaper_run(c, "dnsreaper", ["file", "--filename", str(f)])
    except StageFailed as exc:       # raised once the baddns pass has been recorded: it doesn't depend on dnsReaper
        failed = exc
    zone_names = 0
    zones_failed = False
    token = c.secrets.get("cloud_cloudflare")
    if token and not failed and c.options.get("takeover_zones", True):
        # Every record in your Cloudflare zones, including names no enumeration found. Still DNS-only.
        c.runner.event("takeover", "Also checking every record in your Cloudflare zones (read-only token).")
        try:
            zone = await _dnsreaper_run(c, "dnsreaper-cloudflare", ["cloudflare", "--cloudflare-token", token])
            zone = [z for z in zone if _under(z["domain"], c.roots) and z["domain"] not in set(c.exclusions)]
            zone_names = len({z["domain"] for z in zone} - set(hosts))
            found += zone
        except StageFailed as exc:
            c.runner.event("takeover", f"Cloudflare zone check failed ({exc}); file-based results kept.", "warn")
            zones_failed = True
    # baddns over the LIVE hosts catches dangling SaaS/CNAME records that resolve fine (and so never reach the
    # dnsonly pass) — e.g. a CNAME to sites.framer.app or *.herokuapp.com. Light-touch (DNS + a little HTTP).
    # A host that moved to someone else's servers stays in: a name pointed at an unclaimed service is what this looks for (#395).
    deep = c.options.get("takeover_deep", True) and c.use_bbot
    baddns: list[dict] = []
    baddns_failed: StageFailed | None = None         # likewise raised at the end, so dnsReaper's results are saved
    try:
        baddns = await run_baddns(c, sorted({*c.light_hosts, *c.moved_hosts})) if deep else []
    except StageFailed as exc:
        baddns_failed = exc
        c.runner.event("takeover", str(exc), "error")
    seen = set()
    counts = {"hosts_checked": len(hosts), "confirmed": 0, "potential": 0, "unlikely": 0, "from_zones_only": zone_names,
              "baddns_live_hits": 0}
    db = c.db()
    try:
        with db.tx():
            if not failed:
                _clear(db, c.scan_id, "dnsreaper")
            if not baddns_failed and (deep or not failed) and "baddns" not in c.partial_passes.get("takeover", ()):
                _clear(db, c.scan_id, "baddns-live")   # deep-pass findings are kept separate from the dnsonly baddns ones
            last = _last_finding(db)
            for b in baddns:
                if not _under(b["host"], c.roots):
                    continue
                counts["baddns_live_hits"] += 1
                _finding(db, c.scan_id, "exposure", b["severity"], b["title"], b["host"], "baddns-live", b.get("url"), efile=b.get("efile"),
                         confidence=b.get("confidence"))
            for r in found:
                key = (r["domain"], r["signature"])
                if key in seen or not _under(r["domain"], c.roots):
                    continue
                seen.add(key)
                conf = r["confidence"] if r["confidence"] in DNSREAPER_SEV else "potential"
                counts[conf] += 1
                if conf == "unlikely" and not c.options.get("takeover_include_unlikely"):
                    continue
                _finding(db, c.scan_id, "exposure", DNSREAPER_SEV[conf],
                         f"Possible subdomain takeover ({r['signature']}, {conf})", r["domain"], "dnsreaper",
                         (r["info"] + (" " + r["more_info"] if r["more_info"] else "")).strip()[:400] or None, efile="takeover/dnsreaper.json")
            _drop_repeats(db, c.scan_id, last)
    finally:
        db.close()
    failed = failed or baddns_failed
    if failed:
        raise failed
    return counts | ({"zones_failed": True} if zones_failed else {})
