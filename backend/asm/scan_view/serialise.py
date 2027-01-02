"""Shaping a scan's rows into the views the API serves: findings, assets, IPs, host evidence and risk, one
build_*_view per endpoint. Routes call these; they don't re-derive anything.
"""
from __future__ import annotations

from .. import confidence
from .. import findings as fmod
from .. import report_refs as refs
from .. import risk
from ..cvefacts import cve_facts
from ..db import DB
from ..scope import is_inventory_ip as is_pub
from ..surface import dedup_tech, is_agent_surface
from datetime import UTC, datetime
from pathlib import Path
import json
import re
from .age import _age_days, urgent_since
from .grouping import SEV_ORDER, affected_hosts, member_facts
from .model import censys_older, compute_overview
from ..db import now
from ..evidence import build_evidence
from ..findings import CLOSED_STATUSES, exploit_tag, open_hosts, p0_floor
from ..findings import STATUSES as FINDING_STATUSES
from ..surface import classify_host, peripheral_role
from .age import _priority_sla, checked, earlier_findings, gone_since, moved_hosts, scan_row, stage_results, stage_statuses, with_tickets
from .grouping import aligned_keys
from . import work as wk
from .model import ScanView

TRIAGE_DECISIONS = {
    "ours_unrecorded": "Ours, not in the CMDB",
    "third_party_ours": "Ours, run by a vendor",
    "should_not_exist": "Shouldn't exist (decommission)",
    "not_ours": "Not ours (wrong match)",
    "investigating": "Investigating",
}
SEV_RANK = {s: len(fmod.SEVERITIES) - 1 - i for i, s in enumerate(fmod.SEVERITIES)}   # critical=4 … info=0


def _norm(s: str) -> str:
    return re.sub(r"[_/\-]+", " ", (s or "").lower())


def _tech_product(t: str) -> str:
    """'Spring Framework 5.3.17' -> 'spring framework': the product a finding names, without its version."""
    return _norm(re.sub(r"\s+v?\d[\w.\-]*$", "", t)).strip()


def _worst(findings: list[dict], match) -> str | None:
    """The worst severity among `findings` that `match(text)` accepts, text being a finding's title and evidence."""
    sev = [f["severity"] for f in findings if match(f"{f['title']} {f.get('evidence_ref') or ''}")]
    return max(sev, key=lambda s: SEV_RANK.get(s, 0)) if sev else None


def _squash(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _cpe_techs(cpe: str, tech: list[str]) -> tuple[list[str], bool]:
    """The technologies a CPE's finding is about (#102): those whose name holds the CPE product, else those that
    share its vendor ('paloaltonetworks' and 'Palo Alto GlobalProtect'), flagged as a vendor match."""
    parts = cpe.split(":")
    if len(parts) < 5:
        return [], False
    vendor, product = _squash(parts[3]), _squash(parts[4])
    hit = [t for t in tech if len(product) >= 3 and product in _squash(t)]
    if hit:
        return hit, False
    n = min(6, len(vendor))
    return [t for t in tech if n >= 3 and _squash(t)[:n] == vendor[:n]], True


def tech_severity(tech: list[str], findings: list[dict]) -> tuple[dict[str, str], list[str]]:
    """Each technology's worst open finding about it, and the technologies coloured only by a vendor match. A CVE
    finding's CPE says which technology it is about; findings without one colour the technologies whose product
    they name, e.g. an nginx CVE colours 'Nginx 1.18.0'."""
    rank = lambda s: SEV_RANK.get(s, 0)  # noqa: E731
    exact: dict[str, str] = {}
    vendor: dict[str, str] = {}
    named = []  # findings without a CPE, or whose CPE matched no technology's product: their text may still name one
    for f in findings:
        hit, by_vendor = _cpe_techs(f["cpe"], tech) if f.get("cpe") else ([], False)
        if not hit or by_vendor:
            named.append(f)
        into = vendor if by_vendor else exact
        for t in hit:
            into[t] = max(into.get(t, f["severity"]), f["severity"], key=rank)
    for t in tech:
        p = _tech_product(t)
        if len(p) >= 3 and (s := _worst(named, lambda txt, p=p: p in _norm(txt))):
            exact[t] = max(exact.get(t, s), s, key=rank)
    out = dict(exact)
    for t, s in vendor.items():
        out[t] = max(out.get(t, s), s, key=rank)
    # flagged only when the vendor match is what sets the colour
    return out, sorted(t for t, s in vendor.items() if rank(s) > rank(exact.get(t, "")))


def port_severity(ports: list, findings: list[dict]) -> dict[str, str]:
    """Each port's worst open finding that names it ('port 5432' in a title, ':5432' in evidence)."""
    out = {}
    for pt in ports:
        rx = re.compile(rf"(?::|\bport\s){re.escape(str(pt))}\b")
        if s := _worst(findings, lambda txt, rx=rx: bool(rx.search(txt))):
            out[str(pt)] = s
    return out


def _evidence_inputs(db: DB, sid: str) -> tuple[dict, dict, dict, dict]:
    """Per host, what host evidence is built from: CNAMEs, PTRs, ASN lines, and open critical/high/medium findings
    (worst first; a finding counts on every host it names, #101)."""
    cname: dict[str, list[str]] = {}
    ptr: dict[str, list[str]] = {}
    for r in db.all("SELECT host, rtype, value FROM dns_records WHERE scan_id = ? AND rtype IN ('CNAME','PTR')", sid):
        (cname if r["rtype"] == "CNAME" else ptr).setdefault(r["host"], []).append(r["value"])
    asn_t: dict[str, list[str]] = {}
    for r in db.all("SELECT host, title FROM findings WHERE scan_id = ? AND source_tool = 'asn'", sid):
        asn_t.setdefault(r["host"], []).append(r["title"])
    found: dict[str, list[dict]] = {}
    for r in db.all(f"SELECT f.id, fh.host, f.severity, f.title, f.evidence_ref, f.cpe FROM findings f "
                    f"JOIN finding_hosts fh ON fh.finding_id = f.id WHERE f.scan_id = ? AND {fmod.OPEN_SQL} AND fh.resolved_at IS NULL "
                    "AND f.severity IN ('critical','high','medium') "
                    "ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, title", sid):
        found.setdefault(r["host"], []).append(dict(r))
    return cname, ptr, asn_t, found


def _host_evidence(ad: dict, h: str, inputs: tuple[dict, dict, dict, dict]) -> dict:
    cname, ptr, asn_t, found = inputs
    return _triage_detail(ad, cname.get(h, []), ptr.get(h, []), asn_t.get(h, []), found.get(h, []))


def _triage_detail(ad: dict, cname: list, ptr: list, asn: list, findings: list) -> dict:
    """The scan evidence about one host, the same in Triage's Evidence and Inventory's asset detail (#99), with
    each technology and port coloured by the worst open finding that names it."""
    tls = json.loads(ad.get("tls") or "{}")
    edge = json.loads(ad.get("edge") or "{}")
    provider = edge.get("cdn") or edge.get("cloud") or edge.get("waf")
    ports = ad.get("ports_confirmed") or ad.get("ports") or "[]"
    tls_out = None
    if tls:
        tls_out = {
            "subject": tls.get("subject_cn"),
            "issuer": tls.get("issuer") or tls.get("issuer_cn") or tls.get("issuer_o"),
            "expires": tls.get("not_after"),
            "san": (tls.get("san") or tls.get("sans") or tls.get("dns_names") or [])[:24],
            "flags": [k for k in ("mismatched", "self_signed", "expired") if tls.get(k)],
        }
    ports = json.loads(ports) if isinstance(ports, str) else (ports or [])
    tech = dedup_tech(json.loads(ad.get("tech") or "[]"))
    tsev, tvendor = tech_severity(tech, findings)
    return {
        "ips": json.loads(ad.get("ips") or "[]"),
        "ports": ports,
        "tech": tech,
        "web_url": ad.get("web_url"),
        "provider": provider,
        "cname": cname,
        "ptr": ptr,
        "asn": asn,
        "tls": tls_out,
        "findings": [{"id": f.get("id"), "severity": f["severity"], "title": f["title"]} for f in findings[:12]],
        "tech_severity": tsev,
        "tech_vendor_match": tvendor,
        "port_severity": port_severity(ports, findings),
    }


def suggest_triage(a, has_takeover: bool) -> dict:
    """A best-guess triage classification for an undecided host, from the scan's own evidence, with a
    confidence level and the plain-English reasons behind it. The analyst confirms or overrides — nothing
    here is applied automatically. `a` is the asset row (or None if the host produced no asset)."""
    if has_takeover:
        return {"decision": "investigating", "confidence": "medium",
                "reasons": ["dangling DNS record (possible takeover) — confirm before keeping or removing"]}
    if a is None:
        return {"decision": "investigating", "confidence": "low", "reasons": ["no asset details were collected for this host"]}
    ips = json.loads(a["ips"] or "[]")
    if not ips:
        return {"decision": "should_not_exist", "confidence": "low",
                "reasons": ["doesn't resolve to any IP — likely a stale DNS record"]}
    live = bool(a["is_live"])
    cdn = bool(a["cdn"])
    third = bool(a["third_party"])
    edge = json.loads(a["edge"] or "{}")
    tls = json.loads(a["tls"] or "{}")
    provider = edge.get("cdn") or edge.get("cloud") or edge.get("waf")
    status = a["http_status"]
    if cdn or third or provider:
        reasons = []
        if provider:
            reasons.append(f"fronted/hosted by {provider}")
        elif cdn:
            reasons.append("sits behind a CDN/WAF edge")
        else:
            reasons.append("resolves onto third-party / SaaS infrastructure")
        return {"decision": "third_party_ours", "confidence": "high" if provider else "medium", "reasons": reasons}
    cn = str(tls.get("subject_cn") or "")
    wildcard = cn.startswith("*.")
    has_cert = bool(tls) and not tls.get("mismatched") and not tls.get("self_signed") and not tls.get("expired")
    if live and wildcard:
        return {"decision": "ours_unrecorded", "confidence": "high",
                "reasons": ["presents your wildcard certificate", f"live{f' ({status})' if status else ''} on your own infrastructure"]}
    if live and has_cert:
        return {"decision": "ours_unrecorded", "confidence": "medium",
                "reasons": ["presents a valid TLS certificate for itself", f"live{f' ({status})' if status else ''}"]}
    if live:
        return {"decision": "ours_unrecorded", "confidence": "medium",
                "reasons": [f"live{f' ({status})' if status else ''} on your own infrastructure"]}
    return {"decision": "investigating", "confidence": "low", "reasons": ["resolves but serves no live web page"]}


def _tls_expiry(tls: dict) -> str | None:
    v = tls.get("not_after")
    return str(v)[:10] if v else None
SCREENSHOT_EXT = (".png", ".jpg", ".jpeg", ".webp")


def _screenshots(run_dir: Path) -> dict[str, str]:
    """host -> screenshot path (relative to the run folder). gowitness names files like http---host-443-.jpeg."""
    out: dict[str, tuple[int, str]] = {}
    base = run_dir / "bbot"
    if not base.exists():
        return {}
    for f in base.rglob("*"):
        if f.suffix.lower() not in SCREENSHOT_EXT or "screenshots" not in f.parts:
            continue
        m = re.match(r"^(https?)---(.+)-(\d{1,5})-(.*)$", f.stem)
        if not m:
            continue
        # prefer HTTPS, then the front page over deeper pages (gowitness also shoots paths like ...-443-pricing-)
        rank = (0 if m.group(1) == "https" else 2) + (0 if m.group(4).strip("-") == "" else 1)
        host = m.group(2)
        if host not in out or rank < out[host][0]:
            out[host] = (rank, str(f.relative_to(run_dir)))
    return {h: p for h, (_, p) in out.items()}


def _tech_detail(run_dir: Path) -> dict[str, list[dict]]:
    """host -> [{name, version, cpe, cve_url}]. Versions come from the fingerprinter (tech/fingerprints.json,
    name -> version) which is authoritative; CPE strings (tech/cpes.json) are merged in where present.
    assets.tech only keeps product names, so this is where real version numbers surface."""
    def _load(p):
        try:
            return json.loads((run_dir / "tech" / p).read_text())
        except Exception:
            return {}
    fp = _load("fingerprints.json")
    cp = _load("cpes.json")
    # host -> {name_lower: (version, cpe)} from CPEs
    cpe_by_host: dict[str, dict[str, tuple]] = {}
    for host, cpes in (cp.items() if isinstance(cp, dict) else []):
        m: dict[str, tuple] = {}
        for cpe in cpes or []:
            parts = str(cpe).split(":")
            if len(parts) < 6:
                continue
            vendor, product, version = parts[3], parts[4], parts[5]
            name = product if product not in ("*", "-", "") else vendor
            ver = version if version not in ("*", "-", "") else None
            if name:
                m[name.lower()] = (ver, str(cpe))
        cpe_by_host[host] = m
    out: dict[str, list[dict]] = {}
    for host, techs in (fp.items() if isinstance(fp, dict) else []):
        if not isinstance(techs, dict):
            continue
        cmap = cpe_by_host.get(host, {})
        seen: set[str] = set()
        items: list[dict] = []
        for name, ver in techs.items():
            key = (name or "").lower()
            if not name or key in seen:
                continue
            seen.add(key)
            cver, cpe = cmap.get(key, (None, None))
            version = (ver or None) or cver
            items.append({"name": name, "version": version, "cpe": cpe,
                          "cve_url": refs.tech_cve_url(name, version) if version else None})
        # CPE-detected components the fingerprinter missed entirely
        for key, (cver, cpe) in cmap.items():
            if key in seen:
                continue
            seen.add(key)
            nm = cpe.split(":")[4] if cpe and len(cpe.split(":")) > 4 and cpe.split(":")[4] not in ("*", "-") else key
            items.append({"name": nm, "version": cver, "cpe": cpe,
                          "cve_url": refs.tech_cve_url(nm, cver) if cver else None})
        if items:
            out[host] = items
    return out


def compute_ips(db: DB, sid: str) -> list[dict]:
    """IP-centric inventory: per public IP, the hosts on it, its netblock/ASN, ports, technologies, PTR names,
    whether it's a shared platform, and how many hosts share it (blast radius)."""
    import ipaddress
    assets = db.all("SELECT host, ips, ports, ports_confirmed, tech, cdn, third_party, is_live FROM assets WHERE scan_id = ?", sid)
    # netblocks from the asn findings (subnet in the title/host)
    nets = []
    for r in db.all("SELECT host, title FROM findings WHERE scan_id = ? AND source_tool = 'asn'", sid):
        try:
            net = ipaddress.ip_network(r["host"], strict=False)
        except ValueError:
            continue
        kind = "own" if "org-owned" in r["title"] else "shared"
        label = r["title"].split("(", 1)[-1].rstrip(")") if "(" in r["title"] else ""
        nets.append((net, kind, label))
    ptr: dict[str, list[str]] = {}
    for r in db.all("SELECT host, value FROM dns_records WHERE scan_id = ? AND rtype = 'PTR'", sid):
        ptr.setdefault(r["host"], []).append(r["value"])

    by_ip: dict[str, dict] = {}
    for a in assets:
        for ip in json.loads(a["ips"] or "[]"):
            if not is_pub(ip):
                continue
            e = by_ip.setdefault(ip, {"ip": ip, "hosts": [], "ports": set(), "ports_confirmed": set(), "tech": [],
                                      "shared": False, "live": False})
            e["hosts"].append(a["host"])
            e["ports"].update(int(p) for p in json.loads(a["ports"] or "[]"))
            if a["ports_confirmed"]:
                e["ports_confirmed"].update(int(p) for p in json.loads(a["ports_confirmed"]))
            e["tech"] += json.loads(a["tech"] or "[]")
            e["shared"] = e["shared"] or bool(a["cdn"]) or bool(a["third_party"])
            e["live"] = e["live"] or bool(a["is_live"])
    out = []
    for ip, e in by_ip.items():
        netblock = asn = owner = None
        best = None
        for net, kind, label in nets:
            if ipaddress.ip_address(ip) in net and (best is None or net.prefixlen > best.prefixlen):
                best, netblock, owner = net, str(net), label
                m = re.search(r"AS(\d+)", label)
                asn = m.group(1) if m else None
                e["net_kind"] = kind
        out.append({
            "ip": ip, "hosts": sorted(e["hosts"]), "host_count": len(e["hosts"]),
            "ports": sorted(e["ports"]), "ports_confirmed": sorted(e["ports_confirmed"]),
            "tech": dedup_tech(e["tech"]), "shared": e["shared"], "live": e["live"],
            "netblock": netblock, "asn": asn, "owner": owner, "net_kind": e.get("net_kind"),
            "ptr": sorted(ptr.get(ip, [])),
            "agent_hosts": sorted(h for h in e["hosts"] if is_agent_surface(h)),
        })
    # your own IPs first (not shared), then by blast radius
    out.sort(key=lambda r: (r["shared"], -r["host_count"], r["ip"]))
    return out


def _risk_weights(db: DB) -> dict:
    """The operator's risk-score weights (#30), defaults filled in."""
    from ..settings_model import Settings
    return Settings.model_validate(db.get_setting("app", {})).risk_weights.model_dump()


def overview_summary(db: DB, sid: str) -> dict:
    """A scan's RAG, values and severity for Home and the trend chart, cached in overview_cache (#120).
    Triggers clear the row when anything the overview reads changes (migration 022)."""
    row = db.one("SELECT summary FROM overview_cache WHERE scan_id = ?", sid)
    if row:
        return json.loads(row["summary"])
    with db.tx():   # holds the write lock, so no change can land between computing and storing
        o = compute_overview(db, sid)
        s = {"rag": o["rag"], "values": o["values"], "severity": o["severity"]}
        db.run("INSERT OR REPLACE INTO overview_cache (scan_id, summary) VALUES (?, ?)", sid, json.dumps(s))
    return s


def _exposure(abh: dict, risky: dict, takeover: set, host: str, w: dict):
    a = abh.get(host)
    if not a:
        return risk.exposure_points(is_live=False, risky_ports=False, is_agent=False, takeover=False, no_tls=False, w=w)
    no_tls = bool(a["is_live"]) and not str(a["web_url"] or "").startswith("https://")
    return risk.exposure_points(is_live=bool(a["is_live"]), risky_ports=bool(risky.get(host)),
                                is_agent=is_agent_surface(host), takeover=host in takeover, no_tls=no_tls, w=w)


_CRIT_ORDER = {"low": 0, "standard": 1, "crown_jewel": 2}


def _issue_risk(members: list[dict], crit: dict, abh: dict, risky: dict, takeover: set, w: dict) -> dict:
    """Risk of an issue (its open findings, or one closed finding alone): the worst severity, the most exposed and most critical host any of
    them is still open on (#428; every host it names, once closed), and the earliest first-seen. The Findings list and the finding drawer both score through here, so
    a row's risk chip matches the drawer it opens (#114)."""
    facts = member_facts(members)
    hosts = affected_hosts(members)
    ep, er = max((_exposure(abh, risky, takeover, h, w) for h in hosts), key=lambda e: e[0], default=(0, []))
    severity = min((m["severity"] for m in members), key=lambda s: SEV_ORDER.get(s, 9))
    criticality = max((crit.get(h) or "standard" for h in hosts), key=lambda v: _CRIT_ORDER.get(v, 1), default="standard")
    first_seen = min((m["first_seen"] for m in members if m.get("first_seen") is not None), default=None)
    return risk.score_finding(severity=severity, exploit=facts["exploit"], exposure_pts=ep, exposure_reasons=er,
                              criticality=criticality, age_days=_age_days(first_seen), w=w,
                              floor=max((fl for m in members if (fl := p0_floor(m))), default=None))


def build_finding_view(db: DB, sid: str, fid: int, run_dir_of, data_dir=None) -> dict:
    """One finding expanded into everything the detail pane needs. Raises LookupError when the scan or finding is missing.
    `data_dir` is where the KEV and NVD caches live: without it the CVE facts (affected versions, KEV due date) are left out."""
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    scan = view.scan
    found = view.issue_of(fid)
    if found is None:
        raise LookupError("finding not found")
    row, members = found
    criticality_by_host = {r["host"]: r["criticality"]
                           for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
    weights = _risk_weights(db)
    group = row["group"]
    facts = member_facts(members)
    hosts, cves, kev, epss = facts["hosts"], facts["cves"], facts["kev"], facts["epss"]
    guide = refs.guidance_for(group, row["area"], row["source_tool"])
    references = refs.finding_references(guide, cves=cves, kev=kev, epss=epss)
    _rk = _issue_risk(members, criticality_by_host, {a["host"]: a for a in view.assets},
                      view.risky_ports_by_host(), view.hosts_tagged("takeover"), weights)
    # raw-output pointer: prefer the exact artifact file the pipeline recorded for this finding
    # (verified to exist); else the tool's run-folder subdir; else the run-folder root.
    run_dir = None
    try:
        run_dir = run_dir_of(scan)
    except Exception:
        run_dir = None
    efile = row["evidence_file"] if "evidence_file" in row.keys() else None
    raw_file = ""
    if efile and run_dir is not None:
        try:
            if (run_dir / efile).is_file():
                raw_file = efile
        except Exception:
            raw_file = ""
    hint = refs.raw_dir_hint(row["source_tool"])
    if raw_file:                                  # browse the artifact's own folder by default
        hint = str(Path(raw_file).parent) if "/" in raw_file else ""
    elif hint and run_dir is not None:
        try:
            if not (run_dir / hint).is_dir():
                hint = ""
        except Exception:
            hint = ""
    else:
        hint = ""
    by_host = hosts_work_rows(db, sid, view, set(hosts))
    host_rows = [by_host[h] for h in hosts]
    return {
        "id": row["id"], "group": group, "area": row["area"], "severity": row["severity"],
        "title": row["title"], "tool": row["source_tool"], "host": row["host"],
        "evidence_ref": row["evidence_ref"], "status": row["status"], "status_reason": row["status_reason"], "note": row["note"],
        "hosts": hosts, "cves": cves, "kev": kev, "epss": epss, "cvss": facts["cvss"],
        # the strongest EPSS score (0..1) and what the KEV and NVD caches say about each CVE: affected versions, fix, due date
        "epss_score": max((m["epss"] for m in members if m.get("epss") is not None), default=None),
        "cve_facts": cve_facts(data_dir, cves),
        # per host (#139): the findings of this issue naming it, and whether it's resolved in every one of them
        "host_findings": (hf := {h: [m["id"] for m in members if h in m["hosts"]] for h in hosts}),
        "hosts_resolved": (hres := [h for h, ids in hf.items() if ids and all(h in m.get("hosts_resolved", []) for m in members if m["id"] in ids)]),
        "hosts_resolved_by": {h: "ticket" if "ticket" in (hby := {m["hosts_resolved_by"].get(h) for m in members}) else "manual" if "manual" in hby else None for h in hres},
        "exploit": facts["exploit"],
        "first_seen": row["first_seen"], "regression": bool(row["regression"]),
        **finding_sla({"hosts": hosts, "hosts_resolved": hres, "status": row["status"]}, by_host),
        "risk": _rk["score"], "risk_band": _rk["band"], "risk_reasons": _rk["reasons"],
        "guidance": {"what": guide.get("what", ""), "why": guide.get("why", ""), "fix": guide.get("fix", "")},
        "references": references,
        "raw": {"evidence": row["evidence_ref"], "tool": row["source_tool"], "files_path": hint, "file": raw_file or None},
        "version_confidence": row["confidence"], "confidence": dict(zip(("level", "why"), confidence.of_finding(row), strict=True)),
        "evidence": build_evidence(row, run_dir),
        "members": [{"id": m["id"], "severity": m["severity"], "title": m["title"],
                     "host": m["host"], "evidence_ref": m.get("evidence_ref"), "top_priority": fmod.top_priority(m)} for m in members],
        "work": {**wk.work_summary(host_rows), "rows": host_rows},
    }


def build_assets_view(db: DB, sid: str, run_dir_of) -> dict:
    """Every asset of a scan with its risk, evidence and triage suggestion. Raises LookupError when the scan is missing."""
    scan = scan_row(db, sid)
    if not scan:
        raise LookupError("scan not found")
    rows = db.all("SELECT * FROM assets WHERE scan_id = ? ORDER BY host", sid)
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    fcount = view.severity_by_host()
    triage = view.triage
    takeover = view.hosts_tagged("takeover")
    risky = view.risky_ports_by_host()
    crit = {r["host"]: r["criticality"] for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
    weights = _risk_weights(db)
    evidence = _evidence_inputs(db, sid)
    run = run_dir_of(scan)
    shots = _screenshots(run)
    techd = _tech_detail(run)
    abh = {a["host"]: a for a in rows}
    worst: dict[str, int] = {}
    for r in view.open:                    # a false positive or resolved finding no longer raises its host's score
        for host in open_hosts(r):         # every host the finding is still open on, not only its first (#101, #423)
            ep, er = _exposure(abh, risky, takeover, host, weights)
            sc = risk.score_finding(severity=r["severity"], exploit=exploit_tag(r), exposure_pts=ep, exposure_reasons=er,
                                    criticality=crit.get(host), age_days=_age_days(r["first_seen"]), w=weights, floor=p0_floor(r))["score"]
            if sc > worst.get(host, 0):
                worst[host] = sc
    out = []
    for a in rows:
        tls = json.loads(a["tls"] or "{}")
        _ep, _er = _exposure(abh, risky, takeover, a["host"], weights)
        arisk = risk.score_asset(exposure_pts=_ep, exposure_reasons=_er, criticality=crit.get(a["host"]),
                                 worst_finding_score=worst.get(a["host"], 0), w=weights)
        out.append({
            "host": a["host"], "ips": json.loads(a["ips"]), "is_live": bool(a["is_live"]), "web_url": a["web_url"],
            "http_status": a["http_status"], "tech": dedup_tech(json.loads(a["tech"])), "ports": json.loads(a["ports"]),
            "tags": classify_host(a["host"]),
            "risky_ports": sorted(risky.get(a["host"], [])), "in_cmdb": bool(a["in_cmdb"]), "cdn": bool(a["cdn"]),
            "third_party": bool(a["third_party"]), "tls_expiry": _tls_expiry(tls), "tls_version": tls.get("tls_version"),
            "tls_flags": [k for k in ("expired", "self_signed", "mismatched") if tls.get(k)],
            "findings": fcount.get(a["host"], {}), "triage": triage.get(a["host"]), "screenshot": shots.get(a["host"]),
            "edge": json.loads(a["edge"] or "{}"), "found_by": json.loads(a["found_by"] or "[]"),
            "ports_confirmed": json.loads(a["ports_confirmed"]) if a["ports_confirmed"] is not None else None,
            # a CMDB host is known: no category to suggest (Triage does the same)
            "suggestion": None if a["in_cmdb"] else suggest_triage(a, a["host"] in takeover),
            "tech_detail": techd.get(a["host"], []),
            "evidence": _host_evidence(dict(a), a["host"], evidence),   # the same as Triage's Evidence (#99)
            "security_txt": a["security_txt"],
            "first_seen": a["first_seen"],
            "criticality": crit.get(a["host"]),
            "risk": arisk["score"], "risk_band": arisk["band"], "risk_reasons": arisk["reasons"],
        })
    return {"assets": out, "decisions": TRIAGE_DECISIONS}


def build_findings_view(db: DB, sid: str) -> dict:
    """Every finding with its issue risk and SLA, plus the issues they group into. Raises LookupError when the scan is missing."""
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    crit = {r["host"]: r["criticality"] for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
    weights = _risk_weights(db)
    rows = hosts_work_rows(db, sid, view, {h for f in view.findings for h in (f.get("hosts") or [f["host"]]) if h}
                           | {h for i in view.issues for h in i["hosts"]})
    keep = ("id", "area", "severity", "title", "group", "issue", "tags", "host", "hosts", "source_tool",
            "evidence_ref", "status", "status_reason", "resolved_by", "note", "status_at", "kev", "epss", "cves", "cvss", "first_seen", "regression",
            "hosts_resolved", "hosts_resolved_by", "on_ticket", "fixed_by")
    abh = {a["host"]: a for a in view.assets}
    risky = view.risky_ports_by_host()
    takeover = view.hosts_tagged("takeover")
    open_by_issue: dict[str, list[dict]] = {}
    for f in view.open:
        open_by_issue.setdefault(f["issue"], []).append(f)
    issue_rk: dict[str, dict] = {}
    urgent = urgent_since(db, view.scan, view.findings)
    reached: dict[int, dict[str, str | None]] = {}
    for h in db.all("SELECT fh.finding_id, fh.host, fh.first_seen FROM finding_hosts fh JOIN findings f ON f.id = fh.finding_id WHERE f.scan_id = ? ORDER BY fh.rowid", sid):
        reached.setdefault(h["finding_id"], {})[h["host"]] = h["first_seen"]
    out = []
    for r in view.findings:
        ex = exploit_tag(r)
        if r["status"] in CLOSED_STATUSES:           # scored on its own, as the drawer does (#439)
            rk = _issue_risk([r], crit, abh, risky, takeover, weights)
        else:
            if r["issue"] not in issue_rk:
                issue_rk[r["issue"]] = _issue_risk(open_by_issue[r["issue"]], crit, abh, risky, takeover, weights)
            rk = issue_rk[r["issue"]]
        out.append({**{k: r[k] for k in keep}, "top_priority": fmod.top_priority(r), "version_confidence": r["confidence"], "confidence": dict(zip(("level", "why"), confidence.of_finding(r), strict=True)), "exploit": ex,
                    "hosts_first_seen": reached.get(r["id"], {}), "urgent_since": urgent.get(r["id"]),
                    "attack": refs.attack_for(r["group"], r["area"], r["source_tool"]),
                    "risk": rk["score"], "risk_band": rk["band"], "risk_reasons": rk["reasons"],
                    **finding_sla(r, rows)})
    out.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), 0 if x["exploit"] == "act_now" else 1 if x["exploit"] == "verify" else 2, x["area"], x["group"], x["host"] or ""))
    issues = [{**{k: i[k] for k in ("key", "title", "area", "severity", "tool", "hosts", "count", "fid", "findings",
                                   "by_severity", "kev", "tags")},
               "work": wk.work_summary([rows[h] for h in i["hosts"]])} for i in view.issues]
    return {"findings": out, "issues": issues, "statuses": FINDING_STATUSES,
            "fp_reasons": [{"key": k, "label": label, "help": text} for k, (label, text) in fmod.FP_REASONS.items()]}


def build_export_view(db: DB, sid: str) -> dict:
    """The machine-readable export: open findings and assets. Raises LookupError when the scan is missing."""
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    scan = view.scan
    risky = view.risky_ports_by_host()
    sev_by_host = view.severity_by_host()
    rows = hosts_work_rows(db, sid, view, {h for f in view.open for h in (f.get("hosts") or [f["host"]]) if h})
    findings = [{
        "id": r["id"], "area": r["area"], "severity": r["severity"], "title": r["title"],
        "host": r["host"], "hosts": r.get("hosts") or ([r["host"]] if r["host"] else []),
        "source_tool": r["source_tool"], "status": r["status"], "cves": r["cves"],
        "kev": bool(r["kev"]), "epss": r["epss"], "cvss": r["cvss"], "exploit": exploit_tag(r),
        "first_seen": r["first_seen"], **finding_sla(r, rows),
    } for r in view.findings if r["status"] not in CLOSED_STATUSES]
    assets = []
    for a in view.assets:
        tls = json.loads(a["tls"] or "{}")
        assets.append({
            "host": a["host"], "ips": json.loads(a["ips"]), "is_live": bool(a["is_live"]),
            "web_url": a["web_url"], "http_status": a["http_status"], "ports": json.loads(a["ports"]),
            "tech": dedup_tech(json.loads(a["tech"])), "risky_ports": sorted(risky.get(a["host"], [])),
            "cdn": bool(a["cdn"]), "third_party": bool(a["third_party"]), "in_cmdb": bool(a["in_cmdb"]),
            "tls_version": tls.get("tls_version"), "tls_expiry": _tls_expiry(tls),
            "tags": classify_host(a["host"]), "first_seen": a["first_seen"],
            "findings": sev_by_host.get(a["host"], {}),
        })
    payload = {
        "scan": {"id": scan["id"], "root_domain": scan.get("root_domain"), "status": scan.get("status"),
                 "created_at": scan.get("created_at"), "finished_at": scan.get("finished_at")},
        "generated_at": now(), "counts": {"assets": len(assets), "findings": len(findings)},
        "assets": assets, "findings": findings,
    }
    return payload


def host_work(db: DB, sid: str, view: ScanView, hosts: list[str]) -> dict[str, dict]:
    """Stage, priority, SLA clock and crown-jewel links for each host (#205), derived from what is stored.
    shortcut: scores every host's findings like the Assets list does; cache it with the overview if Work gets slow."""
    from .. import attackpaths
    from ..graph import build_graph
    weights, sla = _risk_weights(db), _priority_sla(db)
    tri = {r["host"]: r for r in db.all("SELECT * FROM triage WHERE scan_id = ?", sid)}
    crit = {h: r["criticality"] for h, r in tri.items()}
    abh = {a["host"]: a for a in view.assets}
    risky, takeover = view.risky_ports_by_host(), view.hosts_tagged("takeover")
    worst: dict[str, int] = {}
    first: dict[str, str] = {}
    opens: dict[str, int] = {}
    seen = {(r["finding_id"], r["host"]): r["first_seen"] for r in db.all(   # per host (#264): joining an old finding late
        "SELECT fh.finding_id, fh.host, fh.first_seen FROM finding_hosts fh JOIN findings f ON f.id = fh.finding_id "
        "WHERE f.scan_id = ?", sid)}
    for r in view.open:
        for h in open_hosts(r):
            ep, er = _exposure(abh, risky, takeover, h, weights)
            sc = risk.score_finding(severity=r["severity"], exploit=exploit_tag(r), exposure_pts=ep, exposure_reasons=er,
                                    criticality=crit.get(h), age_days=_age_days(r["first_seen"]), w=weights, floor=p0_floor(r))["score"]
            worst[h] = max(worst.get(h, 0), sc)
            opens[h] = opens.get(h, 0) + 1
            fs = seen.get((r["id"], h)) or r.get("first_seen")
            if fs and (h not in first or fs < first[h]):
                first[h] = fs
    crowns = {h for h, c in crit.items() if c == "crown_jewel"}
    links: dict[str, list[str]] = {}
    if crowns:
        g = build_graph(db, sid)
        paths = [p["nodes"] for p in attackpaths.simulate(db, sid)["paths"]]
        links = wk.crown_links(crowns, paths, {c: attackpaths.co_hosting_for(g, c) for c in crowns})
    outcomes = _outcomes(db, view, tri, hosts)
    clocks, starts = {}, {}
    for row in db.all("SELECT host, priority, since, start FROM host_clock WHERE scan_id = ?", sid):
        clocks[row["host"]], starts[row["host"]] = (row["priority"], row["since"]), row["start"] or row["since"]
    moment = datetime.now(UTC)
    out = {}
    for h in hosts:
        t = tri.get(h)
        dec, owner, team, ticket = (t["decision"], t["owner"], t["team"], t["ticket"]) if t else (None, None, None, None)
        in_cmdb = bool(abh.get(h) and abh[h]["in_cmdb"])
        ep, er = _exposure(abh, risky, takeover, h, weights)
        band = risk.score_asset(exposure_pts=ep, exposure_reasons=er, criticality=crit.get(h),
                                worst_finding_score=worst.get(h, 0), w=weights)["band"]
        pri, why = wk.priority_of(band=band, decision=dec, open_issues=opens.get(h, 0),
                                  crown_linked=bool(links.get(h)), is_crown=h in crowns, in_cmdb=in_cmdb,
                                  unowned_role=None if owner or team or in_cmdb else peripheral_role(h))
        since = wk.clock_since(clocks.get(h), pri, first.get(h) if opens.get(h) else None, sla, moment, starts.get(h))
        if since is None and h in clocks:      # nothing open: the clock stops, and a new finding starts a new one
            db.run("DELETE FROM host_clock WHERE scan_id = ? AND host = ?", sid, h)
        elif since is not None and clocks.get(h) != (pri, since):
            db.run("INSERT OR REPLACE INTO host_clock (scan_id, host, priority, since, start) VALUES (?, ?, ?, ?, ?)", sid, h, pri, since, starts.get(h, since))
        out[h] = {"stage": wk.stage_of(dec, owner, team, ticket, in_cmdb), "priority": pri, "why": why,
                  "crown_links": links.get(h, []), "first_seen": first.get(h),
                  "sla": wk.sla_of(pri, since, sla), "outcome": outcomes.get(h)}
    return out


def finding_sla(f: dict, rows: dict[str, dict]) -> dict:
    """A finding's SLA is its hosts' priority clocks (#264): the one with the fewest days left among the hosts it is
    still open on. A closed finding is never overdue."""
    hosts = f.get("hosts") or ([f["host"]] if f.get("host") else [])
    done = set(f.get("hosts_resolved") or ())
    c = min((rows[h]["sla"] for h in hosts if h not in done and h in rows and rows[h]["sla"]),
            key=lambda x: x["left_days"], default=None)
    if c is None:
        return {"age_days": None, "sla_days": None, "overdue": False}
    return {"age_days": c["age_days"], "sla_days": c["target_days"], "overdue": c["overdue"] and f.get("status") not in CLOSED_STATUSES}


def _outcomes(db: DB, view: ScanView, tri: dict, hosts: list[str]) -> dict[str, str | None]:
    """work.outcome per host: the findings of a closed-ticket host, each from the last scan that checked for it, against this
    scan's open ones."""
    closed = [h for h in hosts if tri.get(h) and tri[h]["ticket_state"] == "closed"]
    if not closed:
        return {}
    past = earlier_findings(db, view.scan)
    def on_ticket(f: dict, h: str) -> bool:      # its ticket's to fix there: still open on the host, or resolved there by the ticket (#423)
        is_open = f["status"] not in CLOSED_STATUSES
        if h not in f["hosts"] or not (is_open or f["status"] == "resolved"):
            return False
        if h in f["hosts_resolved"]:
            return f["hosts_resolved_by"].get(h) == "ticket"
        return is_open or f["resolved_by"] == "ticket"
    covered = [f for f in past if any(on_ticket(f, h) for h in closed)]
    # this scan's findings in the covered ones' keys: a host joining a finding doesn't make it a different one
    here = [f for f in view.findings if f["status"] not in CLOSED_STATUSES or f["status"] == "resolved"]
    ck = aligned_keys(covered)
    ok = aligned_keys(here, zip(covered, ck, strict=True))
    ran = stage_results(view.stages)
    out = {}
    for h in closed:
        mine = {k for f, k in zip(covered, ck, strict=True) if on_ticket(f, h)}
        still = {k for f, k in zip(here, ok, strict=True) if f["status"] not in CLOSED_STATUSES and h in open_hosts(f)}
        found = {k for f, k in zip(here, ok, strict=True) if h in f["hosts"]}      # resolved since this scan found it: nothing has looked again
        out[h] = wk.outcome_of("closed", mine, still, bool(mine & found) or any(on_ticket(f, h) and not checked(f, ran, f["moved"]) for f in covered))
    return out


def scan_history(db: DB, scan: dict) -> list[dict]:
    """New versus fixed for the last four scans of the target, ending at `scan` (the overview's `history`)."""
    rows = db.all("SELECT s.id, s.finished_at, s.created_at FROM scans s JOIN metrics m ON m.scan_id = s.id "
                  "WHERE s.root_domain = ? AND s.rowid <= (SELECT rowid FROM scans WHERE id = ?) "
                  "ORDER BY s.rowid DESC LIMIT 5", scan["root_domain"], scan["id"])[::-1]   # one extra: the first shown needs the scan before it
    snaps: list = []
    prev = ""
    before: list = []   # each scan's open findings keyed as the scan before keys the ones they match (see aligned_keys)
    for r in rows:
        every = with_tickets(db, r["id"])
        cur = [f for f in every if f["status"] not in CLOSED_STATUSES]
        ks = aligned_keys(cur, before)
        fixed, _ = gone_since(before, set(ks), [f for f in every if f["status"] in CLOSED_STATUSES], stage_statuses(db, r["id"]), moved_hosts(db, prev, r["id"]),
                              older=censys_older(db, {"id": r["id"], "root_domain": scan["root_domain"]}))
        snaps.append((r["id"], r["finished_at"] or r["created_at"], set(ks), [by for _, by in fixed],
                      len({k for f, k in zip(cur, ks, strict=True) if f["on_ticket"]})))
        before, prev = list(zip(cur, ks, strict=True)), r["id"]
    return wk.history_of(snaps)

def hosts_work_rows(db: DB, sid: str, view: ScanView, hosts: set[str]) -> dict[str, dict]:
    """host -> its work row (stage, owner, ticket, SLA), for the findings that name it (#214). One scoring pass for all of them."""
    hw = host_work(db, sid, view, sorted(hosts))
    tri = {r["host"]: r for r in db.all("SELECT host, owner, team, ticket, ticket_state FROM triage WHERE scan_id = ?", sid)}
    return {h: wk.host_row(h, hw[h], tri.get(h)) for h in hw}


def build_triage_view(db: DB, sid: str) -> dict:
    """Every in-scope host with its triage decision, ticket, evidence and a suggested category. Raises LookupError when the scan is missing."""
    scan = scan_row(db, sid)
    if not scan:
        raise LookupError("scan not found")
    items = {r["value"]: r for r in db.all("SELECT value, grp, sources, reasons FROM scope_items WHERE scan_id = ? "
                                            "AND kind IN ('root','subdomain') AND decision = 'included' AND value NOT LIKE '*.%'", sid)}
    assets = {r["host"]: r for r in db.all("SELECT * FROM assets WHERE scan_id = ?", sid)}
    decisions = {r["host"]: r for r in db.all("SELECT * FROM triage WHERE scan_id = ?", sid)}
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    fcount = {h: sum(n for s, n in by.items() if s in ("critical", "high", "medium"))
              for h, by in view.severity_by_host().items()}
    takeover = view.hosts_tagged("takeover")
    evidence = _evidence_inputs(db, sid)
    hosts = sorted(set(items) | {scan["root_domain"]})
    work = host_work(db, sid, view, hosts)
    out = []
    for h in hosts:
        a = assets.get(h)
        # CMDB hosts are listed too, marked, so their tickets and notes can be seen (#94); being known,
        # they never count as undecided and get no category suggestion
        cmdb = bool(a and a["in_cmdb"])
        it = items.get(h)
        d = decisions.get(h)
        out.append({
            "host": h, "group": it["grp"] if it else "root", "reasons": json.loads(it["reasons"]) if it else [],
            "is_live": bool(a and a["is_live"]), "http_status": a["http_status"] if a else None,
            "ips": json.loads(a["ips"])[:6] if a else [], "third_party": bool(a and a["third_party"]),
            "cdn": bool(a and a["cdn"]), "in_cmdb": cmdb, "issues": fcount.get(h, 0),
            "decision": d["decision"] if d else None, "note": d["note"] if d else None, "decided_at": d["decided_at"] if d else None,
            "owner": d["owner"] if d else None, "team": d["team"] if d else None, "ticket": d["ticket"] if d else None, "ticket_state": d["ticket_state"] if d else None,
            "ticket_at": d["ticket_at"] if d else None,
            "criticality": d["criticality"] if d else None, "work": work[h],
            "suggestion": None if cmdb else suggest_triage(a, h in takeover),
            "detail": _host_evidence(dict(a) if a else {}, h, evidence),
        })
    return {"hosts": out, "decisions": TRIAGE_DECISIONS, "fixes": _fixes(view, out)}


def _fixes(view: ScanView, rows: list[dict]) -> list[dict]:
    """The same per-host fixes the brief lists (owner_actions), grouped across the hosts in `rows` (#212)."""
    issues: dict[str, dict[str, dict]] = {}
    for f in view.open:
        for h in open_hosts(f):
            guide = refs.guidance_for(f["group"], f["area"], f["source_tool"])
            issues.setdefault(h, {}).setdefault(f["issue"], {"title": f["group"], "tool": f["source_tool"], "guidance": {"fix": guide.get("fix", "")}})
    by_host = {r["host"]: r for r in rows}
    return wk.fix_groups(
        {h: [a for a in wk.owner_actions(list(issues.get(h, {}).values()), decision=r["decision"], due=None)[:-1] if a["text"] != wk.COPY_REMAINS]
         for h, r in by_host.items()},
        {h: {"stage": r["work"]["stage"], "priority": r["work"]["priority"], "owner": r["owner"], "team": r["team"], "ticket": r["ticket"],
             "ticket_state": r["ticket_state"], "sla": r["work"]["sla"]} for h, r in by_host.items()})


def build_ips_view(db: DB, sid: str) -> dict:
    """Every IP the scan's hosts resolve to, with a summary. Raises LookupError when the scan is missing."""
    if not scan_row(db, sid):
        raise LookupError("scan not found")
    rows = compute_ips(db, sid)
    own = [r for r in rows if not r["shared"]]
    return {"ips": rows, "summary": {"total": len(rows), "own": len(own),
                                     "shared": len(rows) - len(own), "multi_host": sum(1 for r in rows if r["host_count"] > 1)}}
