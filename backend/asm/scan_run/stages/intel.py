"""Exposure intelligence: InternetDB / Shodan CVEs ranked by CISA KEV and EPSS, plus NVD enrichment."""
from __future__ import annotations

import asyncio
import json
import re
import time
from datetime import UTC, datetime
import urllib.parse

from ..context import Ctx, StageSkip
from ...findings import EPSS_LIKELY, found_ip, likely_cve
from ..intake import _clear, _drop_repeats, _finding, _last_finding
from ._common import _earlier, _own_ips, _shared_ips, _http_code
from .port_check import kept_ids, not_targeted


KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


EPSS_URL = "https://api.first.org/data/v1/epss"


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


async def _kev(c: Ctx) -> tuple[dict[str, dict], float]:
    """KEV catalogue and when it was fetched. Raises if it was never fetched, so the stage shows as failed."""
    cache = c.state.cfg.data_dir / "cache" / "kev.json"
    if not cache.exists() or time.time() - cache.stat().st_mtime > 86400:
        try:
            data = await c.providers.http_json(KEV_URL, timeout=60)
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(data))
        except Exception as exc:
            if not cache.exists():
                raise RuntimeError(f"CISA KEV catalogue never fetched and the download failed: {exc}") from exc
            days = int((time.time() - cache.stat().st_mtime) // 86400)
            c.runner.event("intel", f"Using the cached KEV catalogue from {days} day{'s' if days != 1 else ''} ago "
                                    "(download failed).", "warn")
    data = json.loads(cache.read_text())
    return {v["cveID"]: v for v in data.get("vulnerabilities", []) if v.get("cveID")}, cache.stat().st_mtime


EPSS_TTL = 86400              # EPSS is a once-a-day model, so a day-old score is fine to reuse


async def _epss(c: Ctx, cves: list[str]) -> tuple[dict[str, float], float | None, set[str]]:
    """EPSS score per CVE (cached for a day so repeat scans don't re-query), when the scores were fetched, and
    the CVEs whose lookup failed (an outage, not 'FIRST has no score')."""
    cache = c.state.cfg.data_dir / "cache" / "epss.json"
    blob: dict = {}
    if cache.exists():
        try:
            blob = json.loads(cache.read_text())
        except Exception:
            blob = {}
    fetched = blob.get("fetched", 0)
    scores: dict[str, float] = blob.get("scores", {}) if (time.time() - fetched) < EPSS_TTL else {}
    if not scores:
        fetched = time.time()
    out = {v: float(scores[v]) for v in cves if v in scores}
    need = [v for v in cves if v not in out]
    failed: set[str] = set()
    for i in range(0, len(need), 80):
        batch = need[i:i + 80]
        try:
            data = await c.providers.http_json(f"{EPSS_URL}?cve={','.join(batch)}", timeout=60)
        except Exception as exc:
            c.runner.event("intel", f"EPSS lookup failed for {len(batch)} CVEs: {exc}", "warn")
            failed.update(batch)
            continue
        for r in (data or {}).get("data", []):
            try:
                out[r["cve"]] = scores[r["cve"]] = float(r["epss"])
            except (KeyError, TypeError, ValueError):
                pass
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"fetched": fetched, "scores": scores}))
    except Exception:
        pass
    return out, (fetched if scores else None), failed


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


NVD_INTERVAL_NOKEY = 6.5      # NVD allows ~5 requests / 30s without a key


NVD_INTERVAL_KEY = 0.7        # ~50 / 30s with a free key


NVD_MAX_LOOKUPS = 120         # uncached lookups per scan (cached CVEs are free); the rest fill in next run


NVD_TTL = 14 * 86400          # a published CVE record barely changes, so cache it for a fortnight


NVD_EMPTY_TTL = 86400         # "no such CVE" is often just early, so ask again the next day


NVD_MAX_FAILURES = 3          # in a row: NVD is down, and each further try can take 40 seconds


NVD_FORMAT = 2                # raise it when _parse_nvd keeps something new: records in an older format are fetched again


NVD_NO_RECORD = "No record"   # our own status, beside NVD's ("Analyzed", "Awaiting Analysis", ...)


SSVC = {"exploitation": ("none", "poc", "active"), "automatable": ("no", "yes"), "technicalImpact": ("partial", "total")}


FIX_TAGS = ("Patch", "Vendor Advisory", "Mitigation")


def _ver(s: str | None):
    """A comparable version object: packaging.Version if it parses, else a numeric tuple, else None."""
    s = (s or "").strip()
    if not s or s in ("*", "-"):
        return None
    try:
        from packaging.version import Version
        return Version(s)
    except Exception:
        nums = re.findall(r"\d+", s)
        return tuple(int(n) for n in nums) if nums else None


def _version_in_range(running_cpe: str, ranges: list[dict]) -> str | None:
    """Compare the running CPE's version against a CVE's affected ranges, but only ranges for the SAME
    product (same CPE vendor:product) — a version number is meaningless across products. 'in' if it
    falls in a vulnerable range, 'out' if clearly outside every same-product range, None if undecidable."""
    rparts = running_cpe.split(":")
    if len(rparts) < 6:
        return None
    r_vendor, r_product, version = rparts[3], rparts[4], rparts[5]
    v = _ver(version)
    if v is None or not ranges:
        return None
    saw_decidable = False
    for r in ranges:
        cparts = (r.get("cpe") or "").split(":")
        if len(cparts) < 6 or cparts[4] != r_product or cparts[3] != r_vendor:
            continue                          # different product: not comparable by version
        si, se = _ver(r.get("startInc")), _ver(r.get("startExc"))
        ei, ee = _ver(r.get("endInc")), _ver(r.get("endExc"))
        bounds = [si, se, ei, ee]
        if not any(x is not None for x in bounds):
            exact = _ver(cparts[5]) if len(cparts) > 5 else None
            if exact is None:
                continue                      # version '*' CPE: can't use version to decide
            saw_decidable = True
            if type(exact) is type(v) and exact == v:
                return "in"
            continue
        ok, comparable = True, True
        try:
            if si is not None and not (type(si) is type(v) and v >= si):
                ok = False
            if se is not None and not (type(se) is type(v) and v > se):
                ok = False
            if ei is not None and not (type(ei) is type(v) and v <= ei):
                ok = False
            if ee is not None and not (type(ee) is type(v) and v < ee):
                ok = False
        except TypeError:
            comparable = False
        if not comparable:
            continue
        saw_decidable = True
        if ok:
            return "in"
    return "out" if saw_decidable else None


def _dicts(x) -> list[dict]:
    return [d for d in x if isinstance(d, dict)] if isinstance(x, list) else []


def _text(x, cap: int = 60) -> str:
    return x.strip()[:cap] if isinstance(x, str) else ""


def _cvss(metrics: dict, *keys: str) -> dict | None:
    """The first usable score under these keys, NVD's own (Primary) first; otherwise in the order of the keys."""
    for m in sorted((m for k in keys for m in _dicts(metrics.get(k))), key=lambda m: m.get("type") != "Primary"):
        d = m.get("cvssData")
        if isinstance(d, dict) and type(score := d.get("baseScore")) in (int, float) and 0 <= score <= 10:
            severity = _text(m.get("baseSeverity") or d.get("baseSeverity")).upper() or None
            return {"score": score, "severity": severity, "vector": _text(d.get("vectorString"), 300) or None}
    return None


def _ssvc(metrics: dict) -> dict | None:
    """CISA's latest assessment: is it exploited, can it be automated, how much does it give an attacker."""
    data = [d for m in _dicts(metrics.get("ssvcV203")) if isinstance(d := m.get("ssvcData"), dict)]
    for d in sorted(data, key=lambda d: _text(d.get("timestamp")), reverse=True):
        said = {k: v for o in _dicts(d.get("options")) for k, v in o.items() if k in SSVC and v in SSVC[k]}
        if said:
            return said
    return None


def _vendor_ranges(cve_obj: dict) -> list[dict]:
    """The versions the vendor says are affected, for a CVE NVD hasn't matched to products. Shown on the finding page only: the
    names are free text, so they can't be compared with a fingerprinted product (_version_in_range)."""
    out = []
    for a in (a for s in _dicts(cve_obj.get("affected")) for a in _dicts(s.get("affectedData"))):
        for v in _dicts(a.get("versions")):
            start, before, upto = _text(v.get("version")), _text(v.get("lessThan")), _text(v.get("lessThanOrEqual"))
            unsaid = start.lower() in ("", "0", "*", "n/a", "unspecified", "unknown")
            if v.get("status") != "affected" or v.get("versionType") == "git" or (unsaid and not before and not upto):
                continue
            row = {"product": _text(a.get("product")) or _text(a.get("packageName"))}
            if before or upto:
                row |= {"startInc": None if unsaid else start, "endExc": before if before != "*" else None, "endInc": upto if upto != "*" else None}
            else:
                row["only"] = start
            out.append(row)
    return out[:40]


def _fix_links(refs: list[dict]) -> list[dict]:
    """The patch, advisory and workaround pages NVD tags, patches first. Never one tagged as exploit code."""
    found: dict[str, int] = {}
    tagged = [(r["url"], r["tags"]) for r in refs if isinstance(r.get("url"), str) and isinstance(r.get("tags"), list)]
    bad = {url for url, tags in tagged if "Exploit" in tags or "Broken Link" in tags}      # NVD can list one address twice, tagged differently
    for url, tags in tagged:
        if url in bad:
            continue
        kind = next((i for i, t in enumerate(FIX_TAGS) if t in tags), None)
        if kind is None or len(url) > 500 or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?([/?#][!-~]*)?", url):
            continue
        found[url] = min(kind, found.get(url, kind))
    return [{"kind": FIX_TAGS[k], "url": u} for u, k in sorted(found.items(), key=lambda x: x[1])][:5]


def _parse_nvd(cve_obj: dict) -> dict:
    metrics = cve_obj.get("metrics", {}) or {}
    cvss4 = _cvss(metrics, "cvssMetricV40")
    # exploit_tag reads this score, so it moves risk: v4 only fills in when there is no v3 or v2 score
    best = _cvss(metrics, "cvssMetricV31", "cvssMetricV30") or _cvss(metrics, "cvssMetricV2") or cvss4 or {}
    cwes: list[str] = []
    for w in cve_obj.get("weaknesses", []) or []:
        for desc in w.get("description", []) or []:
            val = desc.get("value", "")
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)
    ranges: list[dict] = []
    for cfg in cve_obj.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable"):
                    continue
                ranges.append({"cpe": m.get("criteria", ""),
                               "startInc": m.get("versionStartIncluding"), "startExc": m.get("versionStartExcluding"),
                               "endInc": m.get("versionEndIncluding"), "endExc": m.get("versionEndExcluding")})
    # NVD tags each reference. Only the count is kept: the pages behind them are other people's exploit code.
    refs = _dicts(cve_obj.get("references"))
    exploits = {str(r.get("url")) for r in refs if isinstance(r.get("tags"), list) and "Exploit" in r["tags"]}
    summary = next((d.get("value", "") for d in cve_obj.get("descriptions", []) or [] if d.get("lang") == "en"), "")
    return {"cvss": best.get("score"), "severity": best.get("severity"), "vector": best.get("vector"), "cwes": cwes[:4],
            "published": (cve_obj.get("published") or "")[:10], "ranges": ranges[:40], "summary": summary[:700],
            "exploits": len(exploits), "cvss4": cvss4, "ssvc": _ssvc(metrics), "links": _fix_links(refs),
            "vendor_ranges": [] if ranges else _vendor_ranges(cve_obj), "status": _text(cve_obj.get("vulnStatus")) or None,
            "format": NVD_FORMAT}


async def _nvd(c: Ctx, cves: list[str]) -> dict[str, dict]:
    """CVSS, CWE and affected-version ranges per CVE from the NVD 2.0 API, cached per-CVE on disk.
    Only the actionable CVEs are enriched, so the per-scan request count stays small."""
    cache_dir = c.state.cfg.data_dir / "cache" / "nvd"
    cache_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, dict] = {}
    pending: list[str] = []
    for v in cves:
        f = cache_dir / f"{v}.json"
        if f.exists():
            try:
                rec = json.loads(f.read_text())
                ttl = NVD_EMPTY_TTL if rec.get("status") == NVD_NO_RECORD else NVD_TTL
                if time.time() - f.stat().st_mtime < ttl:
                    out[v] = rec              # in an older format it stands in until the new lookup succeeds; an expired one never does
                    if rec.get("format") == NVD_FORMAT:
                        continue
            except Exception:
                pass
        pending.append(v)
    pending.sort(key=lambda v: v in out)      # the cap goes to CVEs with nothing to show first
    failures = 0
    todo = c.first("intel", pending, NVD_MAX_LOOKUPS, "new CVEs in the NVD detail lookup (later scans fill them in)")
    for i, v in enumerate(todo):
        if i:
            await asyncio.sleep(NVD_INTERVAL_KEY if c.secrets.get("nvd") else NVD_INTERVAL_NOKEY)
        key = c.secrets.get("nvd")
        try:
            data = await c.providers.http_json(f"{NVD_URL}?cveId={v}", headers={"apiKey": key} if key else None, timeout=40) or {}
        except Exception as exc:
            c.runner.event("intel", f"NVD lookup for {v} failed: {exc}", "warn")
            failures += 1
            if failures == NVD_MAX_FAILURES and i + 1 < len(todo):
                c.runner.event("intel", f"NVD isn't answering, so {len(todo) - i - 1} CVEs weren't looked up. The next scan tries again.", "warn")
                break
            continue
        failures = 0
        vulns = data.get("vulnerabilities") or []
        found = vulns[0].get("cve") if vulns else None
        if not found and v in out and (out[v].get("cvss") is not None or out[v].get("ranges")):
            continue                          # an empty reply doesn't undo a record we have
        parsed = _parse_nvd(found) if found else _parse_nvd({}) | {"status": NVD_NO_RECORD, "exploits": None}
        out[v] = parsed
        try:
            (cache_dir / f"{v}.json").write_text(json.dumps(parsed))
        except Exception:
            pass
    return out


def _cvss_tail(v: str, nvd: dict) -> str:
    """' · CVSS 9.8 (CRITICAL) · CWE-787' from enrichment, or '' if unknown."""
    e = nvd.get(v) or {}
    bits = []
    if e.get("cvss") is not None:
        sev = f" ({e['severity']})" if e.get("severity") else ""
        v4 = " v4" if str(e.get("vector") or "").startswith("CVSS:4") else ""
        bits.append(f"CVSS {e['cvss']}{sev}{v4}")
    if e.get("cwes"):
        bits.append(", ".join(e["cwes"][:2]))
    return (" · " + " · ".join(bits)) if bits else ""


def _cpe_version(cpe: str) -> str:
    parts = cpe.split(":")
    return parts[5] if len(parts) > 5 else ""


async def st_intel(c: Ctx) -> dict:
    ips = _own_ips(c)
    cpef = c.run_dir / "tech" / "cpes.json"
    if not ips and not cpef.exists():
        raise StageSkip("no public IPs of yours known (CDN and shared-platform IPs are excluded)")
    targets = c.first("intel", sorted(ips), 400, "public IPs in the known-vulnerability lookup")
    sem = asyncio.Semaphore(5)
    per_ip: dict[str, dict] = {}
    unheard = set(ips) - set(targets)      # no answer, or not asked: that says nothing about their CVEs (#498)
    unheard |= _shared_ips(c)      # nor does leaving an address out as a shared platform (#511)

    async def idb(ip: str) -> None:
        async with sem:
            try:
                d = await c.providers.http_json(f"https://internetdb.shodan.io/{ip}", timeout=30) or {}
            except Exception as exc:
                if _http_code(exc) != 404:
                    c.runner.event("intel", f"InternetDB {ip}: {exc}", "warn")
                    unheard.add(ip)
                d = {}
            per_ip[ip] = {"ports": d.get("ports") or [], "cpes": d.get("cpes") or [], "vulns": set(d.get("vulns") or []),
                          "products": []}
    await asyncio.gather(*(idb(ip) for ip in targets))
    shodan_key = c.secrets.get("shodan")
    used_shodan = 0
    if shodan_key and c.settings.shodan_lookups:
        # host lookups are free on a free account; 1 request/second
        listed = [ip for ip in targets if per_ip[ip]["ports"]]
        unheard.update(listed)
        for ip in c.first("intel", listed, 100, "public IPs in the Shodan lookup"):
            if not (shodan_key := c.secrets.get("shodan")):
                break
            try:
                d = await c.providers.http_json(f"https://api.shodan.io/shodan/host/{ip}?key={urllib.parse.quote(shodan_key)}",
                                                timeout=30) or {}
                used_shodan += 1
                per_ip[ip]["vulns"] |= set((d.get("vulns") or []) if isinstance(d.get("vulns"), list) else (d.get("vulns") or {}).keys())
                per_ip[ip]["products"] = sorted({f"{x.get('product')} {x.get('version') or ''}".strip()
                                                 for x in d.get("data", []) if x.get("product")})[:10]
                unheard.discard(ip)      # only once the whole reply parsed
            except Exception as exc:
                if _http_code(exc) == 404:
                    unheard.discard(ip)
                if _http_code(exc) == 401:
                    c.runner.event("intel", "Shodan rejected the key; continuing with InternetDB only.", "warn")
                    break
            await asyncio.sleep(1.1)
    netlas = c.run_dir / "intel" / "netlas_cves.json"
    if netlas.exists():
        for ip, cves in json.loads(netlas.read_text()).items():
            if ip in per_ip:
                per_ip[ip]["vulns"] |= set(cves)
    censys = c.run_dir / "services" / "censys.json"
    if censys.exists():
        for ip, d in json.loads(censys.read_text()).items():
            if ip in per_ip:
                per_ip[ip]["products"] = sorted({*per_ip[ip]["products"], *d["products"]})[:10]
    # software versions fingerprinted on your web pages -> CVEs via Shodan's free CVEDB
    tech_cves: dict[str, dict[str, set[str]]] = {}
    host_cpes: dict[str, list[str]] = {}
    unasked: set[str] = set()
    if cpef.exists():
        host_cpes = json.loads(cpef.read_text() or "{}")
        by_cpe, unasked = await cves_for_cpes(c, sorted({x for v in host_cpes.values() for x in v}))
        for h, cps in host_cpes.items():
            for cp in cps:
                if by_cpe.get(cp):
                    tech_cves.setdefault(h, {})[cp] = set(by_cpe[cp])
    cve_re = re.compile(r"^CVE-\d{4}-\d{4,}$")
    all_cves = sorted({v for d in per_ip.values() for v in d["vulns"] if cve_re.match(v)} |
                      {v for m in tech_cves.values() for s in m.values() for v in s if cve_re.match(v)})
    kev, kev_at = await _kev(c) if all_cves else ({}, None)
    epss, epss_at, epss_failed = await _epss(c, all_cves) if all_cves else ({}, None, set())
    # enrich the CVEs that actually matter (KEV or likely-exploited) with CVSS / CWE / affected-version
    # ranges from NVD, so the findings carry authoritative scores and can be version-checked.
    actionable = sorted({v for v in all_cves if v in kev or epss.get(v, 0) >= EPSS_LIKELY})
    nvd = await _nvd(c, actionable) if actionable else {}
    counts = {"ips_checked": len(targets), "shodan_lookups": used_shodan, "cves": len(all_cves),
              "kev": sum(1 for v in all_cves if v in kev), "epss_likely": sum(1 for v in all_cves if v not in kev and epss.get(v, 0) >= EPSS_LIKELY),
              "nvd_enriched": sum(1 for v in actionable if nvd.get(v, {}).get("cvss") is not None),
              "kev_fetched": _iso(kev_at), "epss_fetched": _iso(epss_at), "epss_unavailable": len(epss_failed)}
    if c.settings.shodan_lookups and not shodan_key:
        counts["no_key"] = ["Shodan"]
    # a CVE read from a page's software says nothing about a host whose page the tech stage didn't fetch (#476)
    seen = c.run_dir / "tech" / "fingerprints.json"
    missed = not_targeted(c, "intel-cve", set(json.loads(seen.read_text())) if seen.exists() else set(), wanted=lambda r: r["cpe"])
    # nor about a product CVEDB wasn't asked about, or didn't answer for, whichever version the row was for (#489)
    product = lambda cp: tuple(cp.split(":")[3:5])
    lost = {h: {product(cp) for cp in cps if cp in unasked} for h, cps in host_cpes.items()}
    earlier = _earlier(c, "intel-cve")
    held = [r for r in earlier if r["cpe"] and product(r["cpe"]) in lost.get(r["host"], ())
            and (r["cpe"] in unasked or r["cpe"] not in host_cpes[r["host"]])]
    units = {f"tech:{h} {cp}" for h, cps in host_cpes.items() for cp in unasked & set(cps)} | {f"tech:{r['host']} {r['cpe']}" for r in held}
    # nor about an IP's CVEs when its lookup gave no answer, nor that a likely-exploited CVE no longer is while EPSS is down (#498)
    by_ip = [r for r in earlier if not r["cpe"] and found_ip(r["evidence_ref"]) in unheard]
    unscored = [r for r in earlier if (v := likely_cve(r["title"])) in epss_failed and v not in kev]
    units |= {f"ip:{ip}" for ip in unheard} | {f"epss:{likely_cve(r['title'])}" for r in unscored}
    held += by_ip + unscored
    units = [f"tech:{h}" for h in sorted(missed)] + sorted(units)
    report = {}
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "intel-cve", keep=kept_ids(missed) + [r["id"] for r in held])
            kept_upto = _last_finding(db)
            for ip, d in per_ip.items():
                hosts = ips.get(ip, [])
                where = hosts or ip
                cves = sorted(v for v in d["vulns"] if v in all_cves)
                if not cves:
                    continue
                report[ip] = {"hosts": hosts, "cves": [{"cve": v, "kev": v in kev, "epss": epss.get(v),
                                                        "cvss": (nvd.get(v) or {}).get("cvss")} for v in cves],
                              "products": d["products"], "cpes": d["cpes"]}
                rest, unknown = [], []
                for v in cves:
                    if v in kev:
                        k = kev[v]
                        rw = " · used in ransomware" if str(k.get("knownRansomwareCampaignUse", "")).lower() == "known" else ""
                        _finding(db, c.scan_id, "vulns", "high",
                                 f"Known-exploited vulnerability reported: {v}", where,
                                 "intel-cve", (f"{ip} · {k.get('vendorProject', '')} {k.get('product', '')}: "
                                               f"{k.get('vulnerabilityName', '')}{rw}{_cvss_tail(v, nvd)}")[:400], efile="intel/cves.json",
                                 kev=True, epss=epss.get(v), cves=[v], cvss=(nvd.get(v) or {}).get("cvss"), confidence="unconfirmed")
                    elif epss.get(v, 0) >= EPSS_LIKELY:
                        _finding(db, c.scan_id, "vulns", "medium",
                                 f"Likely-exploited vulnerability reported: {v}", where,
                                 "intel-cve", f"{ip}{_cvss_tail(v, nvd)}", efile="intel/cves.json",
                                 epss=epss[v], cves=[v], cvss=(nvd.get(v) or {}).get("cvss"), confidence="unconfirmed")
                    elif v in epss_failed:
                        unknown.append(v)
                    else:
                        rest.append(v)
                if rest:
                    _finding(db, c.scan_id, "vulns", "info",
                             f"{len(rest)} CVE{'s' if len(rest) != 1 else ''} suggested by service banners (low exploit likelihood)",
                             where, "intel-cve", f"{ip}: " + ", ".join(rest[:20]), efile="intel/cves.json",
                             cves=rest, confidence="unconfirmed")
                if unknown:
                    _finding(db, c.scan_id, "vulns", "low",
                             f"{len(unknown)} CVE{'s' if len(unknown) != 1 else ''} suggested by service banners (EPSS unavailable)",
                             where, "intel-cve", f"{ip}: " + ", ".join(unknown[:20]) + " · exploit likelihood unknown, EPSS lookup failed",
                             efile="intel/cves.json", cves=unknown, confidence="unconfirmed")
            for h, by in tech_cves.items():
                for cp, cves in by.items():
                    product = " ".join(cp.split(":")[3:6])
                    running = _cpe_version(cp)
                    rest, unknown = [], []
                    for v in sorted(cves):
                        verdict = _version_in_range(cp, (nvd.get(v) or {}).get("ranges", [])) if running else None
                        vtag = {"in": f" · running {running} is in the affected range",
                                "out": f" · running {running} appears outside the affected ranges"}.get(verdict, "")
                        if v in kev and verdict == "out":
                            rest.append(v)   # the fingerprinted version is outside every affected range: not a KEV hit
                        elif v in kev:
                            # a version that matches the affected range turns a fingerprint guess into a confirmed hit
                            conf = "confirmed" if verdict == "in" else "probable"
                            _finding(db, c.scan_id, "vulns", "high",
                                     f"Known-exploited vulnerability for {product}: {v}",
                                     h, "intel-cve", (f"{kev[v].get('vulnerabilityName', '')}{_cvss_tail(v, nvd)}{vtag}")[:300] or None, efile="intel/cves.json",
                                     kev=True, epss=epss.get(v), cves=[v], cvss=(nvd.get(v) or {}).get("cvss"), confidence=conf, cpe=cp)
                        elif epss.get(v, 0) >= EPSS_LIKELY:
                            _finding(db, c.scan_id, "vulns", "medium",
                                     f"Likely-exploited vulnerability for {product}: {v}",
                                     h, "intel-cve", f"{cp}{_cvss_tail(v, nvd)}{vtag}", efile="intel/cves.json",
                                     epss=epss[v], cves=[v], cvss=(nvd.get(v) or {}).get("cvss"), confidence="probable", cpe=cp)
                        elif v in epss_failed:
                            unknown.append(v)
                        else:
                            rest.append(v)
                    if rest:
                        _finding(db, c.scan_id, "vulns", "info",
                                 f"{len(rest)} CVE{'s' if len(rest) != 1 else ''} listed for {product} (low exploit likelihood)",
                                 h, "intel-cve", ", ".join(rest[:20]), efile="intel/cves.json",
                                 cves=rest, confidence="probable", cpe=cp)
                    if unknown:
                        _finding(db, c.scan_id, "vulns", "low",
                                 f"{len(unknown)} CVE{'s' if len(unknown) != 1 else ''} listed for {product} (EPSS unavailable)",
                                 h, "intel-cve", ", ".join(unknown[:20]) + " · exploit likelihood unknown, EPSS lookup failed",
                                 efile="intel/cves.json", cves=unknown, confidence="probable", cpe=cp)
                report.setdefault("by_host", {})[h] = {cp: sorted(v) for cp, v in by.items()}
            _drop_repeats(db, c.scan_id, kept_upto)      # a partial answer can list a kept CVE again
    finally:
        db.close()
    counts["software_versions_checked"] = sum(len(v) for v in tech_cves.values())
    c.file("intel/cves.json").write_text(json.dumps(report, indent=2))
    return counts | ({"not_targeted": units} if units else {})


CVEDB_URL = "https://cvedb.shodan.io/cves"


CVEDB_PAGE = 200      # a reply this long may have been cut off (#499)


async def cves_for_cpes(c: Ctx, cpes: list[str]) -> tuple[dict[str, list[str]], set[str]]:
    """CVE IDs per CPE from Shodan's free CVEDB (no key), and the CPEs it gave no full answer for: past the cap, a failed
    request, or a full page. A 404 is an answer (no CVEs)."""
    out: dict[str, list[str]] = {}
    todo = c.first("intel", cpes, 100, "detected products in the CVE lookup")
    unasked = set(cpes) - set(todo)
    for cp in todo:
        try:
            data = await c.providers.http_json(f"{CVEDB_URL}?cpe23={urllib.parse.quote(cp)}&limit={CVEDB_PAGE}", timeout=30) or {}
        except Exception as exc:
            if _http_code(exc) != 404:
                c.runner.event("intel", f"CVEDB lookup for {cp}: {exc}", "warn")
                unasked.add(cp)
            continue
        listed = data.get("cves", [])
        if len(listed) >= CVEDB_PAGE:
            unasked.add(cp)
            c.left_out("intel", f"CVEs past the first {CVEDB_PAGE} for {' '.join(cp.split(':')[3:5])}")
        ids = [str(x.get("cve_id") or x.get("cve") or "") for x in listed if isinstance(x, dict)]
        out[cp] = [i for i in ids if i.startswith("CVE-")]
        await asyncio.sleep(0.3)
    return out, unasked
