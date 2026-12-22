"""checkdmarc (SPF / DMARC / MTA-STS / TLS-RPT / BIMI), with the no-checkdmarc fallback."""
from __future__ import annotations

import json
import re
import shutil

from ..context import Ctx
from ...runner import StageFailed
from ..intake import _clear, _finding, _rotate
from ._common import _load_json_any


def _tag(dmarc: dict, name: str):
    t = (dmarc.get("tags") or {}).get(name)
    return t.get("value") if isinstance(t, dict) else t


def email_findings(r: dict) -> list[tuple[str, str]]:
    """(severity, title) for one checkdmarc domain result."""
    out: list[tuple[str, str]] = []
    mx_hosts = (r.get("mx") or {}).get("hosts") or []
    spf = r.get("spf") or {}
    dmarc = r.get("dmarc") or {}
    rec = str(spf.get("record") or "")
    if not rec:
        out.append(("medium" if mx_hosts else "low",
                    "No SPF record" if mx_hosts else "Domain sends no mail but isn't locked down (v=spf1 -all)"))
    else:
        lookups = spf.get("dns_lookups")
        if isinstance(lookups, int) and lookups > 10:
            out.append(("high", f"SPF needs {lookups} DNS lookups (limit 10): receivers treat it as a permanent error"))
        elif spf.get("valid") is False or spf.get("error"):
            out.append(("medium", f"SPF record is invalid: {str(spf.get('error') or 'parse error')[:160]}"))
        voids = spf.get("dns_void_lookups")
        if isinstance(voids, int) and voids > 2:
            out.append(("low", f"SPF has {voids} void lookups (limit 2)"))
        tail = rec.rstrip().split()[-1].lower() if rec.split() else ""
        if tail in ("+all", "all"):
            out.append(("high", "SPF allows any sender (+all)"))
        elif tail == "?all":
            out.append(("low", "SPF ends with ?all (neutral): it doesn't reject anyone"))
    if not dmarc.get("record"):
        out.append(("high", "No DMARC record: the domain can be spoofed"))
    else:
        p = str(_tag(dmarc, "p") or "").lower()
        sp = str(_tag(dmarc, "sp") or p).lower()
        pct = _tag(dmarc, "pct")
        if dmarc.get("valid") is False or dmarc.get("error"):
            out.append(("medium", f"DMARC record has errors: {str(dmarc.get('error') or 'invalid')[:160]}"))
        if p == "none":
            out.append(("medium", "DMARC policy is p=none (monitoring only)"))
        elif p == "quarantine":
            out.append(("low", "DMARC policy is quarantine, not reject"))
        if p in ("quarantine", "reject") and sp == "none":
            out.append(("medium", "DMARC subdomain policy is sp=none: subdomains can be spoofed"))
        try:
            if pct is not None and int(pct) < 100:
                out.append(("low", f"DMARC applies to only {int(pct)}% of mail (pct={int(pct)})"))
        except (TypeError, ValueError, OverflowError):
            pass
        if not _tag(dmarc, "rua"):
            out.append(("low", "No DMARC aggregate reports (rua): spoofing attempts go unseen"))
    if mx_hosts:
        sts = r.get("mta_sts") or {}
        if not sts.get("valid"):
            out.append(("low", "No valid MTA-STS policy: mail to you can be downgraded to plaintext"))
        elif str((sts.get("policy") or {}).get("mode") or "").lower() == "testing":
            out.append(("low", "MTA-STS policy is in testing mode"))
        rpt = r.get("smtp_tls_reporting") or r.get("tls_rpt") or {}
        if not rpt.get("valid"):
            out.append(("info", "No TLS-RPT record (SMTP TLS failure reports)"))
        for h in mx_hosts:
            if h.get("starttls") is False and "starttls" in h:
                out.append(("medium", f"Mail server doesn't offer STARTTLS: {h.get('hostname')}"))
    return out


def _posture(r: dict) -> dict:
    spf, dmarc = r.get("spf") or {}, r.get("dmarc") or {}
    sts = r.get("mta_sts") or {}
    return {
        "domain": r.get("domain"), "mx": [h.get("hostname") for h in (r.get("mx") or {}).get("hosts") or []],
        "spf": spf.get("record"), "spf_lookups": spf.get("dns_lookups"), "dmarc": dmarc.get("record"),
        "dmarc_policy": (str(_tag(dmarc, "p") or "").lower() or None) if dmarc.get("record") else None,
        "dmarc_sp": (str(_tag(dmarc, "sp") or _tag(dmarc, "p") or "").lower() or None) if dmarc.get("record") else None,
        "mta_sts": bool(sts.get("valid")), "mta_sts_mode": (sts.get("policy") or {}).get("mode"),
        "tls_rpt": bool((r.get("smtp_tls_reporting") or {}).get("valid")), "bimi": bool((r.get("bimi") or {}).get("record")),
        "dnssec": r.get("dnssec"),
    }


async def st_email_checkdmarc(c: Ctx) -> dict:
    out = c.file("email/checkdmarc.json")
    _rotate(out)
    argv = ["checkdmarc", *c.roots, "-f", "json", "-o", str(out)]
    if not c.options.get("email_starttls"):
        argv.append("--skip-tls")      # default: DNS (and the public MTA-STS policy file) only, no SMTP connections
    await c.runner.run("email", argv, c.timeout("email", 10))
    data = _load_json_any(out)
    results = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    if not results:
        raise StageFailed("checkdmarc wrote no results")
    posture, n = [], 0
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "dns-email")
            _clear(db, c.scan_id, "checkdmarc")
            for r in results:
                d = str(r.get("domain") or "").lower()
                if not d:
                    continue
                posture.append(_posture(r))
                for sev, title in email_findings(r):
                    _finding(db, c.scan_id, "email", sev, title, d, "checkdmarc", efile="email/checkdmarc.json")
                    n += 1
    finally:
        db.close()
    c.file("email/posture.json").write_text(json.dumps(posture, indent=2))
    return {"domains": len(posture), "dmarc_reject": sum(p["dmarc_policy"] == "reject" for p in posture),
            "spf_over_limit": sum(1 for p in posture if (p["spf_lookups"] or 0) > 10),
            "mta_sts": sum(p["mta_sts"] for p in posture), "findings": n}


def _dmarc_policy(rec: str) -> str | None:
    m = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", rec.lower())
    return m.group(1) if m else None


async def st_email(c: Ctx) -> dict:
    if shutil.which("checkdmarc"):
        return await st_email_checkdmarc(c)
    posture = []
    db = c.db()
    try:
        _clear(db, c.scan_id, "dns-email")
    finally:
        db.close()
    for d in c.roots:
        mx = await c.providers.records(d, "MX")
        txt = await c.providers.records(d, "TXT")
        dmarc = [t for t in await c.providers.records(f"_dmarc.{d}", "TXT") if t.lower().startswith("v=dmarc1")]
        sts = await c.providers.records(f"_mta-sts.{d}", "TXT")
        spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
        pol = _dmarc_policy(dmarc[0]) if dmarc else None
        posture.append({"domain": d, "mx": mx, "spf": spf, "dmarc": dmarc[0] if dmarc else None, "dmarc_policy": pol, "mta_sts": bool(sts)})
        db = c.db()
        try:
            if not dmarc:
                _finding(db, c.scan_id, "email", "high", "No DMARC record: the domain can be spoofed", d, "dns-email", efile="email/posture.json")
            elif pol == "none":
                _finding(db, c.scan_id, "email", "medium", "DMARC policy is p=none (monitoring only)", d, "dns-email", efile="email/posture.json")
            elif pol == "quarantine":
                _finding(db, c.scan_id, "email", "low", "DMARC policy is quarantine, not reject", d, "dns-email", efile="email/posture.json")
            if not spf:
                _finding(db, c.scan_id, "email", "medium", "No SPF record", d, "dns-email", efile="email/posture.json")
            elif spf.rstrip().endswith("+all"):
                _finding(db, c.scan_id, "email", "high", "SPF allows any sender (+all)", d, "dns-email", efile="email/posture.json")
            if not mx and (not spf or "-all" not in spf):
                _finding(db, c.scan_id, "email", "low", "Domain sends no mail but isn't locked down (v=spf1 -all)", d, "dns-email", efile="email/posture.json")
        finally:
            db.close()
    c.file("email/posture.json").write_text(json.dumps(posture, indent=2))
    return {"domains": len(posture), "dmarc_reject": sum(p["dmarc_policy"] == "reject" for p in posture)}
