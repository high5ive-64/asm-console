"""Milestone 5 routes: results overview (RAG, metric cards with trend, top risks), assets, findings with
analyst status, unknown-host triage, and a read-only browser of the run folder.

Everything here is computed from the database at request time, so a finding marked as a false positive or a
triage decision changes the RAG and the counts straight away.
"""
from __future__ import annotations

import json
import logging
import mimetypes
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from .db import DB, now
from .surface import AGENT_TAGS, classify_host, dedup_tech, is_agent_surface
from .graph import build_graph, graph_summary, to_payload
from .attackpaths import simulate
from . import report_refs as refs
from . import findings as fmod
from .findings import CLOSED_STATUSES, exploit_tag
from .findings import STATUSES as FINDING_STATUSES
from . import risk
from .evidence import build_evidence
from . import eol as eolmod
from .scan_view import (  # noqa: F401  (compute_* , group_title, scan_row, _previous_scan are re-exported)
    SEV_ORDER, ScanView, _previous_scan, compute_changes, compute_overview, group_title,
    load_with_previous, member_facts, scan_row,
)

TRIAGE_DECISIONS = {
    "ours_unrecorded": "Ours, not in the CMDB",
    "third_party_ours": "Ours, run by a vendor",
    "should_not_exist": "Shouldn't exist (decommission)",
    "not_ours": "Not ours (wrong match)",
    "investigating": "Investigating",
}
SCREENSHOT_EXT = (".png", ".jpg", ".jpeg", ".webp")
TEXT_EXT = {".txt", ".log", ".json", ".yaml", ".yml", ".csv", ".tsv", ".md", ".xml", ".nmap", ".gnmap", ".conf", ""}
MAX_PREVIEW = 2 * 1024 * 1024




log = logging.getLogger("asm.results")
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


def _harvested_emails(run_dir) -> list[dict]:
    """Emails BBOT extracted (EMAIL_ADDRESS events), deduped. Read-time from the run folder."""
    from pathlib import Path as _P
    base = _P(run_dir) / "bbot"
    if not base.exists():
        return []
    seen: dict[str, dict] = {}
    for oj in base.glob("*/output.json"):
        try:
            for line in oj.read_text(encoding="utf-8", errors="replace").splitlines():
                if '"EMAIL_ADDRESS"' not in line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("type") != "EMAIL_ADDRESS":
                    continue
                email = str(ev.get("data") or "").strip().lower()
                if "@" not in email:
                    continue
                e = seen.setdefault(email, {"email": email, "host": ev.get("host"), "sources": set()})
                if ev.get("module"):
                    e["sources"].add(str(ev["module"]))
        except Exception:
            continue
    return sorted(({"email": e["email"], "host": e["host"], "sources": sorted(e["sources"])} for e in seen.values()),
                  key=lambda x: x["email"])


def _email_breaches(obj) -> list[str]:
    """Breach names from an XposedOrNot check-email response, whatever nesting it uses."""
    if not isinstance(obj, dict) or obj.get("Error"):
        return []
    out: list[str] = []
    b = obj.get("breaches")
    if isinstance(b, list):
        for item in b:
            if isinstance(item, list):
                out += [str(x) for x in item]
            elif isinstance(item, str):
                out.append(item)
    return out


def _xon_check_emails(emails: list[str]) -> list[dict]:
    """On-demand per-email breach check via XposedOrNot (free, rate-limited). Best-effort."""
    import time as _t
    import urllib.parse as _up
    import urllib.request as _ur
    out = []
    for em in emails:
        res = {"email": em, "breaches": [], "ok": True}
        try:
            url = "https://api.xposedornot.com/v1/check-email/" + _up.quote(em)
            req = _ur.Request(url, headers={"User-Agent": "outsider-asm/1.0", "Accept": "application/json"})
            with _ur.urlopen(req, timeout=15) as r:
                data = json.loads(r.read().decode("utf-8", "replace") or "null")
            res["breaches"] = _email_breaches(data)
        except Exception as exc:
            res["ok"] = False
            res["error"] = str(exc)[:120]
        out.append(res)
        _t.sleep(0.6)      # stay under the 2/sec cap
    return out


def _host_eq(a: str, b: str) -> bool:
    a, b = (a or '').lower().strip('.'), (b or '').lower().strip('.')
    return bool(a) and (a == b or a.endswith('.' + b) or b.endswith('.' + a))


def _tls_expiry(tls: dict) -> str | None:
    v = tls.get("not_after")
    return str(v)[:10] if v else None


def _email_posture(run_dir: Path) -> list[dict]:
    """Per-domain email-auth posture the email stage writes to email/posture.json."""
    p = run_dir / "email" / "posture.json"
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text())
    except Exception:
        return []
    return data if isinstance(data, list) else []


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

    def is_pub(ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
            return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast)
        except ValueError:
            return False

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


def _age_days(iso: str | None) -> int | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - dt).days)


def _sla_days(db: DB) -> dict[str, int]:
    from .settings_model import Settings
    return Settings.model_validate(db.get_setting("app", {})).sla_days


def _risk_weights(db: DB) -> dict:
    """The operator's risk-score weights (#30), defaults filled in."""
    from .settings_model import Settings
    return Settings.model_validate(db.get_setting("app", {})).risk_weights.model_dump()


def _overview_summary(db: DB, sid: str) -> dict:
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


def sla_status(severity: str, first_seen: str | None, status: str | None, sla: dict[str, int]) -> dict:
    """Age against the severity's remediation target (#28). Overdue only past the target day, never for info
    findings, false positives or a finding with no first-seen date. Derived at read time: no stored state."""
    age = _age_days(first_seen)
    target = sla.get(severity)
    overdue = age is not None and target is not None and status not in CLOSED_STATUSES and age > target
    return {"age_days": age, "sla_days": target, "overdue": overdue}


def _exposure(abh: dict, risky: dict, takeover: set, host: str, w: dict):
    a = abh.get(host)
    if not a:
        return risk.exposure_points(is_live=False, risky_ports=False, is_agent=False, takeover=False, no_tls=False, w=w)
    no_tls = bool(a["is_live"]) and not str(a["web_url"] or "").startswith("https://")
    return risk.exposure_points(is_live=bool(a["is_live"]), risky_ports=bool(risky.get(host)),
                                is_agent=is_agent_surface(host), takeover=host in takeover, no_tls=no_tls, w=w)


_CRIT_ORDER = {"low": 0, "standard": 1, "crown_jewel": 2}


def _issue_risk(members: list[dict], crit: dict, abh: dict, risky: dict, takeover: set, w: dict) -> dict:
    """Risk of an issue (its open findings): the worst severity, the most exposed and most critical host any of
    them names, and the earliest first-seen. The Findings list and the finding drawer both score through here, so
    a row's risk chip matches the drawer it opens (#114)."""
    facts = member_facts(members)
    hosts = facts["hosts"]
    ep, er = max((_exposure(abh, risky, takeover, h, w) for h in hosts), key=lambda e: e[0], default=(0, []))
    severity = min((m["severity"] for m in members), key=lambda s: SEV_ORDER.get(s, 9))
    criticality = max((crit.get(h) or "standard" for h in hosts), key=lambda v: _CRIT_ORDER.get(v, 1), default="standard")
    first_seen = min((m["first_seen"] for m in members if m.get("first_seen") is not None), default=None)
    return risk.score_finding(severity=severity, exploit=facts["exploit"], exposure_pts=ep, exposure_reasons=er,
                              criticality=criticality, age_days=_age_days(first_seen), w=w)


def routes(state) -> list[Route]:
    from .app import err

    def _run_dir(scan) -> Path:
        base = state.cfg.runs_dir.resolve()
        d = (state.cfg.runs_dir / Path(scan["run_dir"]).name).resolve()
        if base not in d.parents:
            raise PermissionError("run folder outside the data folder")
        return d

    async def overview(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            view, prev = load_with_previous(db, sid)
            if view is None:
                return err(404, "scan not found")
            return JSONResponse(view.headline(prev))
        finally:
            db.close()

    async def graph_view(request: Request) -> Response:
        sid = request.path_params["id"]
        full = request.query_params.get("full") == "1"
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            g = build_graph(db, sid)
            body = {"summary": graph_summary(g)}
            if full:
                body["graph"] = to_payload(g)
        finally:
            db.close()
        return JSONResponse(body)

    async def attack_paths(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            out = simulate(db, sid)
        finally:
            db.close()
        # attach canonical reference URLs so the UI links MITRE techniques and category framing
        # without constructing any URL itself
        for p in out.get("paths", []):
            p["framing"] = refs.path_framing(p.get("category", ""), p.get("likelihood", ""))
            p["tag_refs"] = refs.agent_tag_refs(p.get("agent_tags", []))
            p["mitre_links"] = refs.mitre_links(p.get("mitre", []))
            for step in p.get("steps", []):
                step["mitre_links"] = refs.mitre_links(step.get("mitre", []))
        return JSONResponse(out)

    async def finding_detail(request: Request) -> Response:
        """One finding, expanded into everything the detail pane needs: the grouped siblings (the same
        issue on other hosts), curated what/why/fix guidance, every authoritative reference as a ready
        link (NIST/CWE/OWASP/CVE/KEV/EPSS — all built backend-side), and a pointer to the raw tool
        output in the run folder. No URL is constructed in the browser."""
        sid = request.path_params["id"]
        fid = request.path_params["fid"]
        db = state.db()
        try:
            view = ScanView.load(db, sid)
            if view is None:
                return err(404, "scan not found")
            scan = view.scan
            found = view.issue_of(fid)
            if found is None:
                return err(404, "finding not found")
            row, members = found
            criticality_by_host = {r["host"]: r["criticality"]
                                   for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
            sla = _sla_days(db)
            weights = _risk_weights(db)
        finally:
            db.close()
        group = row["group"]
        facts = member_facts(members)
        hosts, cves, kev, epss = facts["hosts"], facts["cves"], facts["kev"], facts["epss"]
        guide = refs.guidance_for(group, row["area"], row["source_tool"])
        references = refs.finding_references(guide, cves=cves, kev=kev, epss=epss)
        _severity = min((m["severity"] for m in members), key=lambda s: SEV_ORDER.get(s, 9), default=row["severity"])
        _first_seen = min((m["first_seen"] for m in members if m.get("first_seen") is not None), default=None)
        _rk = _issue_risk(members, criticality_by_host, {a["host"]: a for a in view.assets},
                          view.risky_ports_by_host(), view.hosts_tagged("takeover"), weights)
        # raw-output pointer: prefer the exact artifact file the pipeline recorded for this finding
        # (verified to exist); else the tool's run-folder subdir; else the run-folder root.
        run_dir = None
        try:
            run_dir = _run_dir(scan)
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
        return JSONResponse({
            "id": row["id"], "group": group, "area": row["area"], "severity": row["severity"],
            "title": row["title"], "tool": row["source_tool"], "host": row["host"],
            "evidence_ref": row["evidence_ref"], "status": row["status"],
            "hosts": hosts, "cves": cves, "kev": kev, "epss": epss, "cvss": facts["cvss"],
            # per host (#139): the findings of this issue naming it, and whether it's resolved in every one of them
            "host_findings": (hf := {h: [m["id"] for m in members if h in m["hosts"]] for h in hosts}),
            "hosts_resolved": [h for h, ids in hf.items() if ids and all(h in m.get("hosts_resolved", []) for m in members if m["id"] in ids)],
            "exploit": facts["exploit"],
            "first_seen": row["first_seen"], "regression": bool(row["regression"]),
            **sla_status(_severity, _first_seen, row["status"], sla),
            "risk": _rk["score"], "risk_band": _rk["band"], "risk_reasons": _rk["reasons"],
            "guidance": {"what": guide.get("what", ""), "why": guide.get("why", ""), "fix": guide.get("fix", "")},
            "references": references,
            "raw": {"evidence": row["evidence_ref"], "tool": row["source_tool"], "files_path": hint, "file": raw_file or None},
            "version_confidence": row["confidence"],
            "evidence": build_evidence(row, run_dir),
            "members": [{"id": m["id"], "severity": m["severity"], "title": m["title"],
                         "host": m["host"], "evidence_ref": m.get("evidence_ref")} for m in members],
        })

    async def finding_paths(request: Request) -> Response:
        """Which modelled kill chains include this finding (or any host in its group). Lazily
        fetched by the finding detail so the simulation only runs when a finding is open."""
        sid = request.path_params["id"]; fid = request.path_params["fid"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            found = ScanView.load(db, sid).issue_of(fid)
            if not found:
                return err(404, "finding not found")
            members = {f["id"] for f in found[1]} | {fid}      # the same issue the detail and the list show
            sim = simulate(db, sid)
        finally:
            db.close()
        out = []
        for pth in sim["paths"]:
            step_fids = {s.get("evidence", {}).get("finding_id") for s in pth["steps"]}
            if members & {x for x in step_fids if x is not None}:
                out.append({"id": pth["id"], "title": pth["title"], "category": pth["category"],
                            "severity": pth["severity"], "likelihood": pth["likelihood"], "score": pth["score"]})
        return JSONResponse({"paths": out})

    async def ips_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            rows = compute_ips(db, sid)
        finally:
            db.close()
        own = [r for r in rows if not r["shared"]]
        return JSONResponse({"ips": rows, "summary": {"total": len(rows), "own": len(own),
                             "shared": len(rows) - len(own), "multi_host": sum(1 for r in rows if r["host_count"] > 1)}})

    async def assets(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            rows = db.all("SELECT * FROM assets WHERE scan_id = ? ORDER BY host", sid)
            view = ScanView.load(db, sid)
            fcount = view.severity_by_host()
            triage = view.triage
            takeover = view.hosts_tagged("takeover")
            risky = view.risky_ports_by_host()
            crit = {r["host"]: r["criticality"] for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
            weights = _risk_weights(db)
            evidence = _evidence_inputs(db, sid)
        finally:
            db.close()
        run = _run_dir(scan)
        shots = _screenshots(run)
        techd = _tech_detail(run)
        abh = {a["host"]: a for a in rows}
        worst: dict[str, int] = {}
        for r in view.open:                    # a false positive or resolved finding no longer raises its host's score
            for host in r["hosts"] or [r["host"]]:     # every host the finding names, not only its first (#101)
                ep, er = _exposure(abh, risky, takeover, host, weights)
                sc = risk.score_finding(severity=r["severity"], exploit=exploit_tag(r), exposure_pts=ep, exposure_reasons=er,
                                        criticality=crit.get(host), age_days=_age_days(r["first_seen"]), w=weights)["score"]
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
        return JSONResponse({"assets": out, "decisions": TRIAGE_DECISIONS})

    async def findings(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            view = ScanView.load(db, sid)
            if view is None:
                return err(404, "scan not found")
            crit = {r["host"]: r["criticality"] for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
            sla = _sla_days(db)
            weights = _risk_weights(db)
        finally:
            db.close()
        keep = ("id", "area", "severity", "title", "group", "issue", "tags", "host", "hosts", "source_tool",
                "evidence_ref", "status", "resolved_by", "note", "status_at", "kev", "epss", "cves", "cvss", "first_seen", "regression",
                "hosts_resolved")
        abh = {a["host"]: a for a in view.assets}
        risky = view.risky_ports_by_host()
        takeover = view.hosts_tagged("takeover")
        open_by_issue: dict[str, list[dict]] = {}
        for f in view.open:
            open_by_issue.setdefault(f["issue"], []).append(f)
        issue_rk: dict[str, dict] = {}
        out = []
        for r in view.findings:
            ex = exploit_tag(r)
            members = open_by_issue.get(r["issue"])      # the same members ScanView.issue_of gives the drawer
            if members:
                if r["issue"] not in issue_rk:
                    issue_rk[r["issue"]] = _issue_risk(members, crit, abh, risky, takeover, weights)
                rk = issue_rk[r["issue"]]
            else:
                rk = _issue_risk([r], crit, abh, risky, takeover, weights)
            out.append({**{k: r[k] for k in keep}, "version_confidence": r["confidence"], "exploit": ex,
                        "attack": refs.attack_for(r["group"], r["area"], r["source_tool"]),
                        "risk": rk["score"], "risk_band": rk["band"], "risk_reasons": rk["reasons"],
                        **sla_status(r["severity"], r["first_seen"], r["status"], sla)})
        out.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), 0 if x["exploit"] == "act_now" else 1 if x["exploit"] == "verify" else 2, x["area"], x["group"], x["host"] or ""))
        issues = [{k: i[k] for k in ("key", "title", "area", "severity", "tool", "hosts", "count", "fid", "findings",
                                     "by_severity", "kev", "tags")} for i in view.issues]
        return JSONResponse({"findings": out, "issues": issues, "statuses": FINDING_STATUSES})

    async def export_json(request: Request) -> Response:
        """Machine-readable JSON of a scan (assets + findings) for external tooling."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            view = ScanView.load(db, sid)
            if view is None:
                return err(404, "scan not found")
            scan = view.scan
            risky = view.risky_ports_by_host()
            sev_by_host = view.severity_by_host()
            sla = _sla_days(db)
        finally:
            db.close()
        findings = [{
            "id": r["id"], "area": r["area"], "severity": r["severity"], "title": r["title"],
            "host": r["host"], "hosts": r.get("hosts") or ([r["host"]] if r["host"] else []),
            "source_tool": r["source_tool"], "status": r["status"], "cves": r["cves"],
            "kev": bool(r["kev"]), "epss": r["epss"], "cvss": r["cvss"], "exploit": exploit_tag(r),
            "first_seen": r["first_seen"], **sla_status(r["severity"], r["first_seen"], r["status"], sla),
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
        return JSONResponse(payload, headers={"content-disposition": f'attachment; filename="outsider-asm-{sid}.json"'})

    async def findings_patch(request: Request) -> Response:
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        ids = data.get("ids")
        status = data.get("status")
        note = data.get("note")
        if not isinstance(ids, list) or not ids or len(ids) > 5000 or not all(isinstance(i, int) for i in ids):
            return err(422, "ids must be a non-empty list of finding ids")
        if status is not None and status not in FINDING_STATUSES:
            return err(422, f"status must be one of {', '.join(FINDING_STATUSES)}")
        if note is not None and (not isinstance(note, str) or len(note) > 2000):
            return err(422, "note must be text up to 2000 characters")
        if status is None and note is None:
            return err(422, "nothing to change")
        db = state.db()
        try:
            marks = ",".join("?" * len(ids))
            with db.tx():
                if status is not None:
                    was_resolved = [r["id"] for r in db.all(f"SELECT id FROM findings WHERE scan_id = ? AND id IN ({marks}) "
                                                            "AND status = 'resolved'", sid, *ids)]
                    # a manual status clears any ticket link, so a reopened ticket never overrides a person's call
                    db.run(f"UPDATE findings SET status = ?, status_at = ?, resolved_by = ?, resolved_from = NULL "
                           f"WHERE scan_id = ? AND id IN ({marks})", status, now(), "manual" if status == "resolved" else None, sid, *ids)
                    # keep the per-host marks in step (#139): resolved resolves every host; a resolved finding set back to
                    # open reopens them; any other change (verified, false positive) keeps the progress made so far
                    if status == "resolved":
                        fmod.set_all_hosts_resolved(db, sid, ids, True)
                    elif status not in fmod.CLOSED_STATUSES and was_resolved:
                        fmod.set_all_hosts_resolved(db, sid, was_resolved, False)
                if note is not None:
                    db.run(f"UPDATE findings SET note = ? WHERE scan_id = ? AND id IN ({marks})", note.strip() or None, sid, *ids)
            n = db.one(f"SELECT COUNT(*) AS n FROM findings WHERE scan_id = ? AND id IN ({marks})", sid, *ids)["n"]
        finally:
            db.close()
        return JSONResponse({"updated": n})

    async def finding_host_patch(request: Request) -> Response:
        """Resolve or reopen one host of a multi-host finding by hand (#139): {"host": ..., "resolved": bool}."""
        sid, fid = request.path_params["id"], request.path_params["fid"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        host, resolved = data.get("host"), data.get("resolved")
        if not isinstance(host, str) or not host or len(host) > 253 or not isinstance(resolved, bool):
            return err(422, "host (text) and resolved (true or false) are required")
        db = state.db()
        try:
            out = fmod.set_host_resolved(db, sid, fid, host, resolved)
        finally:
            db.close()
        return err(404, "this finding doesn't cover that host") if out is None else JSONResponse(out)

    async def triage_list(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            items = {r["value"]: r for r in db.all("SELECT value, grp, sources, reasons FROM scope_items WHERE scan_id = ? "
                                                    "AND kind IN ('root','subdomain') AND decision = 'included' AND value NOT LIKE '*.%'", sid)}
            assets = {r["host"]: r for r in db.all("SELECT * FROM assets WHERE scan_id = ?", sid)}
            decisions = {r["host"]: r for r in db.all("SELECT * FROM triage WHERE scan_id = ?", sid)}
            view = ScanView.load(db, sid)
            fcount = {h: sum(n for s, n in by.items() if s in ("critical", "high", "medium"))
                      for h, by in view.severity_by_host().items()}
            takeover = view.hosts_tagged("takeover")
            evidence = _evidence_inputs(db, sid)
        finally:
            db.close()
        hosts = sorted(set(items) | {scan["root_domain"]})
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
                "criticality": d["criticality"] if d else None,
                "suggestion": None if cmdb else suggest_triage(a, h in takeover),
                "detail": _host_evidence(dict(a) if a else {}, h, evidence),
            })
        return JSONResponse({"hosts": out, "decisions": TRIAGE_DECISIONS})

    async def triage_put(request: Request) -> Response:
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        hosts = data.get("hosts")
        if not isinstance(hosts, list) or not hosts or len(hosts) > 5000 or not all(isinstance(h, str) for h in hosts):
            return err(422, "hosts must be a non-empty list")
        has_decision, has_note = "decision" in data, "note" in data
        decision, note = data.get("decision"), data.get("note")
        if has_decision and decision is not None and decision not in TRIAGE_DECISIONS:
            return err(422, "unknown decision")
        if has_note and note is not None and (not isinstance(note, str) or len(note) > 2000):
            return err(422, "note must be text up to 2000 characters")
        for fld in ("owner", "team", "ticket"):
            v = data.get(fld)
            if fld in data and v is not None and (not isinstance(v, str) or len(v) > 200):
                return err(422, f"{fld} must be text up to 200 characters")
        crit_v = data.get("criticality")
        if "criticality" in data and crit_v is not None and crit_v not in risk.CRITICALITIES:
            return err(422, "unknown criticality")
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            allowed = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ? AND kind IN ('root','subdomain')", sid)}
            allowed.add(scan["root_domain"])
            bad = [h for h in hosts if h not in allowed]
            if bad:
                return err(422, f"not in this scan's scope: {', '.join(bad[:5])}")
            def _txt(present, raw, cur_val):
                if not present:
                    return cur_val
                return (raw.strip() or None) if isinstance(raw, str) else (None if raw is None else raw)
            with db.tx():
                for h in hosts:
                    cur = db.one("SELECT decision, note, owner, team, ticket, criticality FROM triage WHERE scan_id = ? AND host = ?", sid, h)
                    dec = decision if has_decision else (cur["decision"] if cur else None)
                    nt = _txt(has_note, note, cur["note"] if cur else None)
                    ow = _txt("owner" in data, data.get("owner"), cur["owner"] if cur else None)
                    tm = _txt("team" in data, data.get("team"), cur["team"] if cur else None)
                    tk = _txt("ticket" in data, data.get("ticket"), cur["ticket"] if cur else None)
                    cv = _txt("criticality" in data, data.get("criticality"), cur["criticality"] if cur else None)
                    db.run("INSERT INTO triage (scan_id, host, decision, note, owner, team, ticket, criticality, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                           "ON CONFLICT(scan_id, host) DO UPDATE SET decision = excluded.decision, note = excluded.note, "
                           "owner = excluded.owner, team = excluded.team, ticket = excluded.ticket, "
                           "ticket_state = CASE WHEN triage.ticket IS excluded.ticket THEN triage.ticket_state END, "
                           "criticality = excluded.criticality, decided_at = excluded.decided_at", sid, h, dec, nt, ow, tm, tk, cv, now())
        finally:
            db.close()
        return JSONResponse({"updated": len(hosts)})

    async def triage_cmdb(request: Request) -> Response:
        """Record hosts as known assets in the CMDB (and mark them so in this scan)."""
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        hosts = data.get("hosts")
        if not isinstance(hosts, list) or not hosts or len(hosts) > 5000 or not all(isinstance(h, str) for h in hosts):
            return err(422, "hosts must be a non-empty list")
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            allowed = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ? AND kind IN ('root','subdomain')", sid)}
            allowed.add(scan["root_domain"])
            hosts = [h for h in hosts if h in allowed]
            with db.tx():
                for h in hosts:
                    db.run("INSERT INTO cmdb_entries (value, kind, imported_at) VALUES (?, 'host', ?) ON CONFLICT(value) DO NOTHING", h, now())
                    db.run("UPDATE assets SET in_cmdb = 1 WHERE scan_id = ? AND host = ?", sid, h)
        finally:
            db.close()
        return JSONResponse({"added": len(hosts)})

    creating: set[tuple[str, str]] = set()   # (scan, host) with a create in flight; shortcut: one process only

    async def create_ticket(request: Request) -> Response:
        """Mobilize: open a ticket (GitHub, Jira or ServiceNow) summarising a host's findings; link it on triage.ticket."""
        from . import tickets
        from .secrets_store import SecretStore
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        host = data.get("host")
        if not isinstance(host, str) or not host:
            return err(422, "host is required")
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            allowed = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ? AND kind IN ('root','subdomain')", sid)}
            allowed.add(scan["root_domain"])
            if host not in allowed:
                return err(422, "not in this scan's scope")
            creds = tickets.load_creds(SecretStore(db, state.master_key))
            provider = tickets.get_provider(creds)
            if not provider:
                return err(409, "Add a GitHub, Jira or ServiceNow connection in Settings \u2192 Ticketing first")
            linked = db.one("SELECT ticket FROM triage WHERE scan_id = ? AND host = ?", sid, host)
            if linked and linked["ticket"]:      # a retry or double click must not open a second external ticket
                return err(409, f"{host} already has a ticket: {linked['ticket']}", ticket=linked["ticket"])
            if (sid, host) in creating:
                return err(409, f"A ticket for {host} is already being created")
            fs = db.all(f"SELECT severity, title FROM findings WHERE scan_id = ? AND {fmod.OPEN_SQL} "   # every finding naming the host
                        "AND id IN (SELECT finding_id FROM finding_hosts WHERE host = ?)", sid, host)
        finally:
            db.close()
        fs.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["title"]))
        order = fmod.SEVERITIES
        counts = {sev: sum(1 for f in fs if f["severity"] == sev) for sev in order}
        summary = ", ".join(f"{counts[sev]} {sev}" for sev in order if counts[sev]) or "no open findings"
        title = f"[Outsider ASM] {host} \u2014 {summary}"
        findings = [{"severity": f["severity"], "title": f["title"]} for f in fs]
        creating.add((sid, host))
        try:
            # blocking HTTP (up to the provider timeout): off the event loop so other requests keep flowing
            res = await run_in_threadpool(provider.create_issue, creds, title=title, host=host, summary=summary,
                                          findings=findings, scan_id=sid)
        except tickets.ConnectorError as e:
            return err(e.status, e.message)
        finally:
            creating.discard((sid, host))
        db = state.db()
        try:
            db.run("INSERT INTO triage (scan_id, host, ticket, decided_at) VALUES (?, ?, ?, ?) "
                   "ON CONFLICT(scan_id, host) DO UPDATE SET ticket = excluded.ticket, ticket_state = NULL",
                   sid, host, res["url"], now())
        finally:
            db.close()
        return JSONResponse({"ticket": res["url"], "ref": res["ref"], "provider": res["provider"]}, status_code=201)

    async def ticket_status(request: Request) -> Response:
        """Poll the linked ticket's open/closed state for a host. A change from the last state seen resolves the
        host's open findings (closed) or puts the ticket-resolved ones back (reopened): findings.apply_ticket_state."""
        from . import tickets
        from .secrets_store import SecretStore
        sid = request.path_params["id"]
        host = request.query_params.get("host")
        if not host:
            return err(422, "host is required")
        db = state.db()
        try:
            row = db.one("SELECT ticket FROM triage WHERE scan_id = ? AND host = ?", sid, host)
            url = row["ticket"] if row else None
            creds = tickets.load_creds(SecretStore(db, state.master_key))
        finally:
            db.close()
        if not url:
            return JSONResponse({"state": "none", "ticket": None})
        provider = tickets.get_provider(url=url)
        st = await run_in_threadpool(provider.issue_status, creds, url) if provider else "unknown"
        db = state.db()
        try:
            moved = fmod.apply_ticket_state(db, sid, host, st, expect_ticket=url)   # re-linked meanwhile: ignore
        finally:
            db.close()
        return JSONResponse({"state": st, "ticket": url, **moved})

    def _safe_path(scan, rel: str) -> Path:
        root = _run_dir(scan)
        rel = (rel or "").lstrip("/")
        if "\x00" in rel or any(part == ".." for part in Path(rel).parts):
            raise PermissionError("bad path")
        p = (root / rel).resolve()
        if p != root and root not in p.parents:
            raise PermissionError("outside the run folder")
        return p

    async def files_list(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        try:
            p = _safe_path(scan, request.query_params.get("path", ""))
        except PermissionError as e:
            return err(403, str(e))
        if not p.exists():
            return err(404, "not found")
        if not p.is_dir():
            return err(400, "not a folder")
        root = _run_dir(scan)
        entries = []
        for c in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
            if c.is_symlink():
                continue
            st = c.stat()
            entries.append({"name": c.name, "path": str(c.relative_to(root)), "dir": c.is_dir(), "size": st.st_size if c.is_file() else None,
                            "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds"),
                            "children": sum(1 for _ in c.iterdir()) if c.is_dir() else None})
        return JSONResponse({"path": str(p.relative_to(root)) if p != root else "", "entries": entries})

    async def files_raw(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        try:
            p = _safe_path(scan, request.query_params.get("path", ""))
        except PermissionError as e:
            return err(403, str(e))
        if not p.is_file() or p.is_symlink():
            return err(404, "not found")
        ext = p.suffix.lower()
        download = request.query_params.get("download") == "1"
        headers = {"X-Content-Type-Options": "nosniff",
                   # tool output can contain hostile content from scanned sites: never let it run in this origin
                   "Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'"}
        if ext in SCREENSHOT_EXT and not download:
            return FileResponse(p, media_type=mimetypes.types_map.get(ext, "image/jpeg"), headers=headers)
        if ext in TEXT_EXT and not download:
            if p.stat().st_size > MAX_PREVIEW:
                return err(413, "too large to preview; download it instead")
            return Response(p.read_bytes(), media_type="text/plain; charset=utf-8", headers=headers)
        # anything else (HTML reports, archives…) downloads as an attachment, never renders here
        return FileResponse(p, media_type="application/octet-stream", filename=p.name,
                            headers={**headers, "Content-Disposition": f'attachment; filename="{p.name}"'})

    async def history(request: Request) -> Response:
        """RAG and a few headline numbers for every scan that has results (Home page)."""
        db = state.db()
        try:
            ids = [r["scan_id"] for r in db.all("SELECT scan_id FROM metrics")]
            out = {}
            for sid in ids:
                try:
                    o = _overview_summary(db, sid)
                except Exception:   # one broken scan mustn't blank the Home page, but it must be visible in the log
                    log.exception("history: couldn't build the overview of scan %s", sid)
                    continue
                out[sid] = {"rag": o["rag"], "values": o["values"], "severity": o["severity"]}
        finally:
            db.close()
        return JSONResponse({"scans": out})

    async def series(request: Request) -> Response:
        """Ordered per-target history for the trend chart: oldest-to-newest finished scans of
        the same root domain (this one included), each with its RAG and headline severity counts.
        Read-only; derived from compute_overview so it always matches the overview numbers."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            rows = db.all(   # the newest 12, then oldest-first for the chart
                "SELECT s.id, s.finished_at FROM scans s JOIN metrics m ON m.scan_id = s.id "
                "WHERE s.root_domain = ? ORDER BY s.rowid DESC LIMIT 12", scan["root_domain"])[::-1]
            out = []
            for r in rows:
                try:
                    o = _overview_summary(db, r["id"])
                except Exception:
                    log.exception("series: couldn't build the overview of scan %s", r["id"])
                    continue
                sev = o["severity"] or {}
                out.append({
                    "id": r["id"],
                    "finished_at": r["finished_at"],
                    "rag": o["rag"],
                    "severity": sev,
                    "high_critical": (sev.get("critical", 0) or 0) + (sev.get("high", 0) or 0),
                    "medium": sev.get("medium", 0) or 0,
                    "low": sev.get("low", 0) or 0,
                    "hosts_in_scope": (o["values"] or {}).get("hosts_in_scope", 0) or 0,
                })
        finally:
            db.close()
        return JSONResponse({"root_domain": scan["root_domain"], "series": out})

    async def mitre(request: Request) -> Response:
        """MITRE ATT&CK tactic/technique coverage for this scan: read-only, derived from the
        scan's findings via report_refs.attack_coverage (false positives excluded)."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            rows = db.all("SELECT area, severity, title, source_tool FROM findings "
                          f"WHERE scan_id = ? AND {fmod.OPEN_SQL}", sid)
            cov = refs.attack_coverage([dict(r) for r in rows])
        finally:
            db.close()
        return JSONResponse(cov)

    async def changes(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            options = [dict(r) for r in db.all(
                "SELECT s.id, s.finished_at, s.status FROM scans s JOIN metrics m ON m.scan_id = s.id "
                "WHERE s.root_domain = ? AND s.id != ? ORDER BY s.rowid DESC", scan["root_domain"], sid)]
            against = request.query_params.get("against") or _previous_scan(db, scan)
            if against and against not in {o["id"] for o in options}:
                return err(422, "can only compare with another finished scan of the same domain")
            if not against:
                return JSONResponse({"against": None, "options": options})
            out = compute_changes(db, sid, against)
        finally:
            db.close()
        return JSONResponse(out | {"options": options})

    async def search(request: Request) -> Response:
        sid = request.path_params["id"]
        q = (request.query_params.get("q") or "").strip().lower()
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            if len(q) < 2:
                return JSONResponse({"q": q, "hosts": [], "ips": [], "findings": []})
            assets = db.all("SELECT host, ips, is_live FROM assets WHERE scan_id = ?", sid)
            hosts, ipset = [], {}
            for a in assets:
                ips = json.loads(a["ips"] or "[]")
                if q in a["host"].lower():
                    hosts.append({"host": a["host"], "live": bool(a["is_live"]),
                                  "agent": is_agent_surface(a["host"])})
                for ip in ips:
                    if q in ip.lower():
                        ipset.setdefault(ip, {"ip": ip, "hosts": []})["hosts"].append(a["host"])
            hosts.sort(key=lambda h: (not h["live"], h["host"]))
            ips = sorted(ipset.values(), key=lambda e: (-len(e["hosts"]), e["ip"]))
            fseen, findings = set(), []
            for r in db.all("SELECT area, severity, title, host, source_tool FROM findings "
                            f"WHERE scan_id = ? AND {fmod.OPEN_SQL}", sid):
                g = group_title(r["title"])
                if q in g.lower() or q in (r["host"] or "").lower():
                    key = (r["severity"], g)
                    if key in fseen:
                        continue
                    fseen.add(key)
                    findings.append({"severity": r["severity"], "group": g, "area": r["area"], "host": r["host"]})
            findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["group"]))
        finally:
            db.close()
        return JSONResponse({"q": q, "hosts": hosts[:8], "ips": ips[:8], "findings": findings[:8],
                             "more": {"hosts": max(0, len(hosts) - 8), "ips": max(0, len(ips) - 8), "findings": max(0, len(findings) - 8)}})

    async def report_preview(request: Request) -> Response:
        from . import reports
        sid = request.path_params["id"]
        kind = request.query_params.get("kind", "master")
        against = request.query_params.get("against") or None
        if kind not in reports.REPORT_KINDS:
            return err(422, f"unknown report kind: {kind}")
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            body = reports.preview(db, sid, kind, against, data_dir=state.cfg.data_dir)
        finally:
            db.close()
        return JSONResponse({**body, "kinds": [{"kind": k, "title": reports.KIND_TITLES[k]} for k in reports.REPORT_KINDS]})

    async def report_build(request: Request) -> Response:
        from . import reports
        sid = request.path_params["id"]
        kind = request.query_params.get("kind", "master")
        redacted = request.query_params.get("redacted") in ("1", "true", "yes")
        against = request.query_params.get("against") or None
        if kind not in reports.REPORT_KINDS:
            return err(422, f"unknown report kind: {kind}")
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            out_dir = _run_dir(scan) / "reports"
            try:
                path = reports.build(db, sid, kind, redacted=redacted, against=against, out_dir=out_dir,
                                     data_dir=state.cfg.data_dir)
            except reports.ReportError as e:
                return err(503, str(e))
        finally:
            db.close()
        media = "application/zip" if kind == "share-zip" else "application/pdf"
        disposition = "attachment" if kind == "share-zip" else "inline"
        return FileResponse(path, media_type=media, filename=path.name,
                            content_disposition_type=disposition)

    async def tech_eol(request: Request) -> Response:
        name = request.query_params.get("name", "")
        version = request.query_params.get("version") or None
        if not name:
            return err(400, "name required")
        res = await run_in_threadpool(eolmod.assess, state.cfg.data_dir, name, version)
        return JSONResponse(res)

    async def emails_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            flagged = db.one("SELECT COUNT(*) AS n FROM findings WHERE scan_id = ? AND source_tool IN ('xposedornot', 'hibp')", sid)["n"] > 0
        finally:
            db.close()
        emails = _harvested_emails(_run_dir(scan))
        return JSONResponse({"emails": emails, "count": len(emails), "flagged": bool(flagged)})

    async def emails_check(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        emails = [e["email"] for e in _harvested_emails(_run_dir(scan))][:20]   # cap for the daily rate limit
        if not emails:
            return JSONResponse({"results": [], "checked": 0, "note": "no emails harvested"})
        results = await run_in_threadpool(_xon_check_emails, emails)
        exposed = sum(1 for r in results if r.get("breaches"))
        return JSONResponse({"results": results, "checked": len(emails), "exposed": exposed})

    async def email_posture_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        posture = _email_posture(_run_dir(scan))
        return JSONResponse({"domains": posture, "count": len(posture)})

    async def agents_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            view = ScanView.load(db, sid)
            if view is None:
                return err(404, "scan not found")
            assets = view.assets
            sev_by_host = view.severity_by_host()
            risky = view.risky_ports_by_host()
        finally:
            db.close()
        inv = []
        for a in assets:
            kinds = [t for t in classify_host(a["host"]) if t in AGENT_TAGS]
            if not kinds:
                continue
            tls = json.loads(a["tls"] or "{}")
            https = bool(a["web_url"]) and str(a["web_url"]).startswith("https://")
            tls_state = ("none" if a["is_live"] and not https
                         else "weak" if https and (tls.get("expired") or tls.get("self_signed") or tls.get("mismatched"))
                         else "ok" if https else "n/a")
            inv.append({
                "host": a["host"], "kinds": kinds, "web_url": a["web_url"],
                "is_live": bool(a["is_live"]), "http_status": a["http_status"],
                "tls": tls_state, "behind_edge": bool(a["cdn"]),
                "risky_ports": sorted(risky.get(a["host"], [])),
                "findings": sev_by_host.get(a["host"], {}),
            })
        inv.sort(key=lambda x: (not x["is_live"], -sum(x["findings"].values()), x["host"]))
        return JSONResponse({"agents": inv, "count": len(inv)})

    async def dns_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            rows = db.all("SELECT host, rtype, value FROM dns_records WHERE scan_id = ? ORDER BY host, rtype, value", sid)
        finally:
            db.close()
        recs = [dict(r) for r in rows]
        types: dict[str, int] = {}
        for r in recs:
            types[r["rtype"]] = types.get(r["rtype"], 0) + 1
        return JSONResponse({"records": recs, "types": types, "total": len(recs),
                             "hosts": sorted({r["host"] for r in recs})})

    async def endpoints_view(request: Request) -> Response:
        sid = request.path_params["id"]
        host = request.query_params.get("host")
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        from urllib.parse import urlsplit
        run_dir = _run_dir(scan)
        sources = [("interesting", "urls/interesting.txt"),
                   ("url", "urls/historical.txt"), ("url", "urls/gau_inscope.txt")]
        by_host: dict[str, dict] = {}
        total = 0
        for kind, rel in sources:
            p = run_dir / rel
            if not p.exists():
                continue
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for u in lines:
                u = u.strip()
                if not u.startswith("http"):
                    continue
                try:
                    h = (urlsplit(u).hostname or "").lower()
                except Exception:
                    continue
                if not h:
                    continue
                if host and not _host_eq(h, host):
                    continue
                d = by_host.setdefault(h, {"interesting": [], "urls": [], "_seen": set()})
                if u in d["_seen"]:
                    continue
                d["_seen"].add(u)
                total += 1
                (d["interesting"] if kind == "interesting" else d["urls"]).append(u)
                if total > 60000:
                    break
        # ZAP's spider surfaces deep endpoints (exposed backups, admin paths, .git/.env) that gau/BBOT miss.
        zpath = run_dir / "zap" / "zap-estate.json"
        if zpath.exists():
            _SENS = re.compile(r"\.(sql|bak|backup|old|csv|xls[xm]?|zip|tar|gz|tgz|7z|env|git|pem|key|p12|pfx|log|dump|sqlite)(\?|$)"
                               r"|/(admin|backup|private|internal|secret|config|\.git|\.env|\.svn|phpinfo)", re.I)
            try:
                z = json.loads(zpath.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                z = None
            for site in ((z or {}).get("site") or []):
                for al in site.get("alerts", []) or []:
                    for ins in al.get("instances", []) or []:
                        u = (ins.get("uri") or "").strip()
                        if not u.startswith("http"):
                            continue
                        try:
                            h = (urlsplit(u).hostname or "").lower()
                        except Exception:
                            continue
                        if not h or (host and not _host_eq(h, host)):
                            continue
                        d = by_host.setdefault(h, {"interesting": [], "urls": [], "_seen": set()})
                        if u in d["_seen"]:
                            continue
                        d["_seen"].add(u)
                        total += 1
                        (d["interesting"] if _SENS.search(u) else d["urls"]).append(u)
        # robots.txt paths (written by the webfiles stage): their own recon-worthy bucket
        rpath = run_dir / "urls" / "robots.txt"
        if rpath.exists():
            try:
                for u in rpath.read_text(encoding="utf-8", errors="replace").splitlines():
                    u = u.strip()
                    if not u.startswith("http"):
                        continue
                    try:
                        h = (urlsplit(u).hostname or "").lower()
                    except Exception:
                        continue
                    if not h or (host and not _host_eq(h, host)):
                        continue
                    d = by_host.setdefault(h, {"interesting": [], "urls": [], "robots": [], "_seen": set()})
                    rb = d.setdefault("robots", [])
                    if u not in rb:
                        rb.append(u)
                        total += 1
            except Exception:
                pass
        if host:
            d = by_host.get(host.lower()) or next((v for k, v in by_host.items() if _host_eq(k, host)), {"interesting": [], "urls": [], "robots": []})
            return JSONResponse({"host": host,
                                 "interesting": d["interesting"][:200], "urls": d["urls"][:500], "robots": d.get("robots", [])[:200],
                                 "counts": {"interesting": len(d["interesting"]), "urls": len(d["urls"]), "robots": len(d.get("robots", []))}})
        summary = [{"host": h, "total": len(v["interesting"]) + len(v["urls"]) + len(v.get("robots", [])), "interesting": len(v["interesting"]), "robots": len(v.get("robots", []))}
                   for h, v in by_host.items()]
        summary.sort(key=lambda x: -x["total"])
        return JSONResponse({"hosts": summary[:500], "total": total})

    return [

        Route("/api/scans/{id:str}/search", search, methods=["GET"]),
        Route("/api/tech/eol", tech_eol, methods=["GET"]),
        Route("/api/scans/{id:str}/emails", emails_view, methods=["GET"]),
        Route("/api/scans/{id:str}/emails/check", emails_check, methods=["POST"]),
        Route("/api/scans/{id:str}/email-posture", email_posture_view, methods=["GET"]),
        Route("/api/scans/{id:str}/agents", agents_view, methods=["GET"]),
        Route("/api/scans/{id:str}/dns", dns_view, methods=["GET"]),
        Route("/api/scans/{id:str}/endpoints", endpoints_view, methods=["GET"]),
        Route("/api/scans/{id:str}/report/preview", report_preview, methods=["GET"]),
        Route("/api/scans/{id:str}/report", report_build, methods=["GET"]),
        Route("/api/scans/{id:str}/changes", changes, methods=["GET"]),
        Route("/api/scans/{id:str}/overview", overview, methods=["GET"]),
        Route("/api/scans/{id:str}/assets", assets, methods=["GET"]),
        Route("/api/scans/{id:str}/ips", ips_view, methods=["GET"]),
        Route("/api/scans/{id:str}/graph", graph_view, methods=["GET"]),
        Route("/api/scans/{id:str}/attack-paths", attack_paths, methods=["GET"]),
        Route("/api/scans/{id:str}/findings", findings, methods=["GET"]),
        Route("/api/scans/{id:str}/export.json", export_json, methods=["GET"]),
        Route("/api/scans/{id:str}/findings", findings_patch, methods=["PATCH"]),
        Route("/api/scans/{id:str}/findings/{fid:int}", finding_detail, methods=["GET"]),
        Route("/api/scans/{id:str}/findings/{fid:int}/hosts", finding_host_patch, methods=["PATCH"]),
        Route("/api/scans/{id:str}/findings/{fid:int}/paths", finding_paths, methods=["GET"]),
        Route("/api/scans/{id:str}/triage", triage_list, methods=["GET"]),
        Route("/api/scans/{id:str}/triage", triage_put, methods=["PUT"]),
        Route("/api/scans/{id:str}/triage/cmdb", triage_cmdb, methods=["POST"]),
        Route("/api/scans/{id:str}/triage/ticket", create_ticket, methods=["POST"]),
        Route("/api/scans/{id:str}/triage/ticket-status", ticket_status, methods=["GET"]),
        Route("/api/scans/{id:str}/files", files_list, methods=["GET"]),
        Route("/api/scans/{id:str}/files/raw", files_raw, methods=["GET"]),
        Route("/api/scans/{id:str}/series", series, methods=["GET"]),
        Route("/api/scans/{id:str}/mitre", mitre, methods=["GET"]),
        Route("/api/history", history, methods=["GET"]),
    ]
