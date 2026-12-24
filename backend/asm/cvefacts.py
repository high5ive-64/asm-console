"""What the local KEV and NVD caches say about a CVE: the facts a finding page shows beside its scores.

The intel stage downloads the CISA KEV catalogue and each actionable CVE's NVD record into <data_dir>/cache. Nothing here
touches the network, so a CVE the scan never enriched simply has fewer facts (or none)."""
from __future__ import annotations

import json
from pathlib import Path


def load_kev(data_dir) -> dict:
    """CVE id -> its entry in the cached CISA KEV catalogue; empty when there is no cache."""
    if not data_dir:
        return {}
    try:
        raw = json.loads((Path(data_dir) / "cache" / "kev.json").read_text())
        return {v["cveID"]: v for v in raw.get("vulnerabilities", []) if v.get("cveID")}
    except Exception:
        return {}


def load_nvd(data_dir, cve: str) -> dict:
    """The cached NVD record for one CVE (cvss, severity, cwes, published, affected ranges); empty when not cached."""
    if not data_dir:
        return {}
    try:
        return json.loads((Path(data_dir) / "cache" / "nvd" / f"{cve}.json").read_text())
    except Exception:
        return {}


def _range_text(r: dict) -> str:
    """One affected-version range in words: 'from 1.0.3, before 3.5.0'."""
    lo, lo_exc = r.get("startInc"), r.get("startExc")
    hi, hi_exc = r.get("endInc"), r.get("endExc")
    parts = []
    if lo:
        parts.append(f"from {lo}")
    elif lo_exc:
        parts.append(f"after {lo_exc}")
    if hi:
        parts.append(f"up to {hi}")
    elif hi_exc:
        parts.append(f"before {hi_exc}")
    if parts:
        return ", ".join(parts)
    cpe = (r.get("cpe") or "").split(":")
    ver = r.get("only") or (cpe[5] if len(cpe) > 5 else "*")
    return f"{ver} only" if ver not in ("*", "-", "") else "all versions"


def _product(r: dict) -> str:
    cpe = (r.get("cpe") or "").split(":")
    return cpe[4].replace("_", " ") if len(cpe) > 4 and cpe[4] not in ("*", "-") else ""


def cve_facts(data_dir, cves: list[str]) -> list[dict]:
    """Per CVE, what the caches know: scores, weaknesses, the affected versions and first fixed version, fix links,
    how many exploit references NVD lists, and its KEV entry."""
    kev_all = load_kev(data_dir)
    out = []
    for cve in cves:
        nvd, k = load_nvd(data_dir, cve), kev_all.get(cve)
        if not nvd and not k:
            continue
        affected, fixed, seen = [], [], set()
        by_nvd = nvd.get("ranges", [])
        for r in by_nvd or nvd.get("vendor_ranges", []):
            row = {"product": r.get("product") or _product(r), "range": _range_text(r)}
            if (row["product"], row["range"]) not in seen:
                seen.add((row["product"], row["range"]))
                affected.append(row)
            if by_nvd and r.get("endExc") and r["endExc"] not in fixed:      # a vendor's bound may be for another product
                fixed.append(r["endExc"])
        out.append({
            "cve": cve, "cvss": nvd.get("cvss"), "severity": nvd.get("severity"), "vector": nvd.get("vector"),
            "cwes": nvd.get("cwes", []), "published": nvd.get("published") or None,
            "summary": nvd.get("summary") or (k or {}).get("shortDescription") or None,
            "affected": affected[:6], "fixed_in": fixed[:3], "affected_by": "nvd" if by_nvd else "vendor" if affected else None,
            "cvss4": nvd.get("cvss4"), "ssvc": nvd.get("ssvc"), "links": nvd.get("links", []), "status": nvd.get("status"),
            "exploits": nvd.get("exploits"),        # None: not looked up, or cached before the count was kept
            "kev": None if not k else {
                "name": k.get("vulnerabilityName"), "vendor": k.get("vendorProject"), "product": k.get("product"),
                "added": k.get("dateAdded"), "due": k.get("dueDate"), "action": k.get("requiredAction"),
                "ransomware": str(k.get("knownRansomwareCampaignUse", "")).lower() == "known"},
        })
    return out
