"""Milestone 6: the comprehensive master report.

One end-to-end technical report, assembled from the database at request time and rendered to PDF with
Typst (baked into the image). It carries embedded evidence plus run-folder pointers, authoritative deep
links (NVD, CISA KEV, FIRST EPSS, MITRE ATT&CK, CWE, OWASP Top 10, NIST SP 800-53), curated remediation
guidance per finding class, and full kill-chain attack paths.

Two outputs:
  master      The full report (optionally redacted).
  share-zip   The redacted report + a README, zipped for sending outside the team.

Redaction replaces host names and IPs with stable pseudonyms (asset-01, ip-07). Severities, CVE ids,
counts, MITRE ids, control mappings and recommendations are kept — they carry the message.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import json
import zipfile
from datetime import datetime, UTC
from pathlib import Path

from .cvefacts import load_kev as _load_kev_cache, load_nvd as _load_nvd
from .db import DB
from .findings import open_hosts
from .hunts import HARDENING, HUNTS, SOURCES
from .redaction import Redactor, SHARE_PACK, for_scan
from .scan_view import FINISHED, FIXED_BY, SEV_ORDER, fixed_between, group_title, load_with_previous, look_back
from .stages import STAGES, tool_folder, tool_label
from .graph import build_graph, graph_summary
from .attackpaths import simulate, CATEGORIES
from . import report_refs as kb

REPORT_KINDS = ("master", "share-zip")
KIND_TITLES = {"master": "Comprehensive report", "share-zip": "Redacted share pack"}
RAG_WORD = {"red": "RED", "amber": "AMBER", "green": "GREEN"}
RAG_RGB = {"red": "#c0392b", "amber": "#c87f0a", "green": "#1e8449"}
SEV_RGB = {"critical": "#7b241c", "high": "#c0392b", "medium": "#c87f0a", "low": "#2471a3", "info": "#566573"}
AREA_LABEL = {
    "tls": "TLS / certificates", "email": "Email authentication", "brand": "Brand / lookalikes",
    "web": "Web application", "dns": "DNS", "exposure": "Exposed services", "vulns": "Vulnerabilities",
    "leak": "Leaks", "surface": "Attack surface", "intel": "Threat intel",
}
LIK_WORD = {"observed": "Observed", "plausible": "Plausible", "theoretical": "Theoretical"}
# where each tool's raw artifacts live in the run folder (shown in the Files tab)


# --------------------------------------------------------------------------- redaction

# The redactor lives in asm.redaction; re-exported here for existing callers.


# --------------------------------------------------------------------------- data

def _cve_register(findings: list[dict], kev_cache: dict, data_dir=None) -> dict:
    """CVE -> {hosts, kev, epss, product, vuln_name, kev_meta, cvss, severity, cwes}."""
    reg: dict[str, dict] = {}
    for f in findings:
        if f["source_tool"] != "intel-cve":
            continue
        ev = f.get("evidence_ref") or ""
        product = vuln = ""
        if "·" in ev:                       # "ip · vendor product: vulnName"
            tail = ev.split("·", 1)[1]
            if ":" in tail:
                product, vuln = tail.split(":", 1)
            else:
                product = tail
        for cve in f["cves"]:
            r = reg.setdefault(cve, {"cve": cve, "hosts": set(), "kev": False, "epss": None,
                                     "product": "", "vuln_name": "", "kev_meta": None,
                                     "cvss": None, "severity": None, "cwes": []})
            r["hosts"].update(open_hosts(f))
            r["kev"] = r["kev"] or f["kev"]
            if f["epss"] is not None and r["epss"] is None:
                r["epss"] = f["epss"]
            if product.strip() and not r["product"]:
                r["product"] = product.strip()
            if vuln.strip() and not r["vuln_name"]:
                # the evidence may carry a trailing " · CVSS …/CWE …" tail — keep only the vuln name
                r["vuln_name"] = vuln.split(" · CVSS")[0].replace(" · used in ransomware", "").strip()
            k = kev_cache.get(cve)
            if k:
                r["kev"] = True
                r["kev_meta"] = k
                r["product"] = r["product"] or f"{k.get('vendorProject','')} {k.get('product','')}".strip()
                r["vuln_name"] = r["vuln_name"] or k.get("vulnerabilityName", "")
    for cve, r in reg.items():                 # authoritative CVSS / CWE from the cached NVD record
        e = _load_nvd(data_dir, cve)
        if e:
            r["cvss"], r["severity"], r["cwes"] = e.get("cvss"), e.get("severity"), e.get("cwes", [])
            r["v4"] = str(e.get("vector") or "").startswith("CVSS:4")
    return reg


def collect(db: DB, sid: str, against: str | None = None, data_dir=None) -> dict:
    view, prev = load_with_previous(db, sid, against)
    if view is None:
        raise KeyError(sid)
    scan = view.scan
    overview = view.headline(prev)               # includes "previous": the scan it is compared with
    changes = view.changes(prev, fixed_between(db, prev.scan, view.scan), past=look_back(db, view.scan, prev.scan)) if prev else None
    try:
        paths = simulate(db, sid)
    except Exception:
        paths = {"paths": [], "summary": {"total": 0, "agent_related": 0, "by_category": {}, "by_agent_tag": {}}}
    try:
        gsummary = graph_summary(build_graph(db, sid))
    except Exception:
        gsummary = {"nodes": {}, "edges": 0}
    # `host` is what the tables name: the first still open, not one already resolved (#430)
    findings = [{**f, "host": next(iter(open_hosts(f)), f["host"])} for f in view.open]
    assets = view.assets
    assets_by_host = {a["host"]: a for a in assets}
    dns = {}
    for h, rtype, value in sorted(view.dns):
        dns.setdefault((h, rtype), []).append(value)
    stages = [{"stage_key": k, "status": r["status"]} for k, r in view.stages.items()]
    kev_cache = _load_kev_cache(data_dir)
    cves = _cve_register(findings, kev_cache, data_dir)
    email = sorted((x for x in findings if x["area"] == "email"),
                   key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["host"] or ""))
    brand = sorted((x for x in findings if x["area"] == "brand"),
                   key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["title"]))
    try:
        ai_out = {r["feature"]: r["content"] for r in db.all(
            "SELECT feature, content FROM ai_outputs WHERE scan_id = ? AND approved = 1", sid)}
    except Exception:
        ai_out = {}
    return {
        "ai": ai_out,
        "scan": dict(scan), "overview": overview, "changes": changes, "paths": paths, "graph": gsummary,
        "findings": findings, "issues": view.issues, "assets": assets, "assets_by_host": assets_by_host, "dns": dns,
        "stages": stages, "cves": cves, "agent_hosts": overview.get("agent_hosts", []),
        "email": email, "brand": brand, "generated_at": datetime.now(UTC),
    }


def preview(db: DB, sid: str, kind: str, against: str | None = None, data_dir=None) -> dict:
    d = collect(db, sid, against, data_dir)
    ov, ch = d["overview"], d["changes"]
    scan = d["scan"]
    mats = [x for x in d["findings"] if x["severity"] in ("critical", "high", "medium")]
    kev_n = sum(1 for c in d["cves"].values() if c["kev"])
    sections = [
        f"Executive summary — status {RAG_WORD[ov['rag']]}, {len(ov['reasons'])} reason(s)",
        f"What changed: {ch['headline'][0] if ch else 'first scan, no baseline'}",
        f"Detailed findings: {len(mats)} material (with evidence, references and remediation)",
        f"CVE register: {len(d['cves'])} CVEs ({kev_n} on CISA KEV) with NVD / KEV / EPSS links",
        f"Attack paths: {d['paths']['summary']['total']} full kill-chains ({d['paths']['summary']['agent_related']} agent-related)",
        f"AI-agent / MCP surface: {len(d['agent_hosts'])} hosts",
        "Appendices: asset inventory, email & brand, evidence index, framework coverage (NIST/OWASP/MITRE), hunting in your own logs",
    ]
    return {
        "kind": kind, "title": KIND_TITLES[kind], "root_domain": scan["root_domain"],
        "finished_at": scan["finished_at"], "rag": ov["rag"],
        "against": {"id": ch["against"]["id"], "finished_at": ch["against"]["finished_at"]} if ch else None,
        "sections": sections, "redacted_by_default": kind == "share-zip",
    }


# --------------------------------------------------------------------------- Typst helpers

def _s(v) -> str:
    s = "" if v is None else str(v)
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
    return f'"{s}"'


def _sml(v) -> str:
    """String literal preserving newlines (for raw code blocks)."""
    s = "" if v is None else str(v)
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "\\n")
    return f'"{s}"'


def _t(v) -> str:
    return "#" + _s(v)


_MARKUP_SPECIAL = re.compile(r"([#*_`$\\@<>\[\]])")


def _em(s) -> str:
    return _MARKUP_SPECIAL.sub(r"\\\1", str(s or ""))


def _lnk(url: str, label: str) -> str:
    """A Typst link expression for use inside a content block: #link("url")[label]."""
    return f'#link({_s(url)})[{_em(label)}]'


def _code(text: str) -> str:
    """A monospace evidence block."""
    if not text.strip():
        return ""
    return f'#block(width: 100%, fill: rgb("#f4f6f8"), inset: 7pt, radius: 3pt, breakable: true)[#raw(block: true, {_sml(text)})]\n'


def _chips(items) -> str:
    if not items:
        return ""
    return "#stack(dir: ltr, spacing: 5pt, " + " ".join(f'chip({_s(x)}),' for x in items) + ")\n"


# --------------------------------------------------------------------------- preamble & shared blocks

def _preamble(d: dict, redacted: bool) -> str:
    rag = d["overview"]["rag"]
    accent = RAG_RGB.get(rag, "#2c3e50")
    fin = (d["scan"]["finished_at"] or "")[:16].replace("T", " ")
    gen = d["generated_at"].strftime("%Y-%m-%d %H:%M UTC")
    sub = f"{d['scan']['root_domain']} · scan finished {fin} · generated {gen}" + (" · REDACTED" if redacted else "")
    return f"""#set document(title: "External Attack Surface Report — {_em(d['scan']['root_domain'])}", author: "Outsider ASM")
#set page(paper: "a4", margin: (x: 2cm, y: 2.2cm), numbering: "1 / 1", number-align: center,
  footer: context [
    #set text(size: 8pt, fill: rgb("#7f8c8d"))
    #line(length: 100%, stroke: 0.5pt + rgb("#dfe4ea"))
    #v(2pt)
    #grid(columns: (1fr, 1fr),
      align(left)[Outsider ASM · 88Zero Labs], align(right)[Confidential · page #counter(page).display()])
  ])
#set text(font: ("Liberation Sans", "DejaVu Sans"), size: 9.7pt, fill: rgb("#2c3e50"))
#set par(justify: true, leading: 0.62em)
#show link: it => text(fill: rgb("#1f6feb"))[#underline(it)]
#show heading.where(level: 1): it => block(above: 1.2em, below: 0.6em)[#set text(size: 15pt, fill: rgb("{accent}")); #counter(heading).display() #h(4pt) #it.body]
#show heading.where(level: 2): it => block(above: 0.9em, below: 0.35em)[#set text(size: 12pt, fill: rgb("#2c3e50")); #it.body]
#show heading.where(level: 3): it => block(above: 0.6em, below: 0.25em)[#set text(size: 10.5pt, fill: rgb("#34495e")); #it.body]
#let sev_badge(sev, rgbhex) = box(fill: rgb(rgbhex), inset: (x: 5pt, y: 2pt), radius: 2pt)[#text(fill: white, size: 8pt, weight: "bold")[#upper(sev)]]
#let chip(s) = box(fill: rgb("#eef2f7"), inset: (x: 5pt, y: 2pt), radius: 3pt)[#text(size: 8pt, fill: rgb("#34495e"))[#s]]

// ---- cover ----
#v(3cm)
#align(center)[
  #text(size: 26pt, weight: "bold", fill: rgb("{accent}"))[External Attack Surface Report]
  #v(6pt)
  #text(size: 16pt)[{_em(d['scan']['root_domain'])}]
  #v(2pt)
  #text(size: 10pt, fill: rgb("#7f8c8d"))[{_em(sub)}]
  #v(10pt)
  #box(fill: rgb("{accent}1a"), stroke: 1pt + rgb("{accent}"), inset: 10pt, radius: 4pt)[
    #text(size: 15pt, weight: "bold", fill: rgb("{accent}"))[Overall exposure: {RAG_WORD[rag]}]
  ]
]
#v(1fr)
#align(center)[#text(size: 8.5pt, fill: rgb("#95a5a6"))[Prepared with Outsider ASM. Passive and light-touch collection unless an active stage was explicitly authorised. #linebreak() This report is confidential and intended only for the named organisation.]]
#pagebreak()

// ---- contents ----
#outline(title: "Contents", depth: 2, indent: auto)
#pagebreak()
#set heading(numbering: "1.1")
"""


def _rag_box(d: dict, R: Redactor) -> str:
    ov = d["overview"]
    rag = ov["rag"]
    hexc = RAG_RGB[rag]
    lines = "".join(f'[#text(size: 9pt)[• {_t(R.text(r["text"]))}]],\n' for r in ov["reasons"][:10]) \
        or '[#text(size: 9pt, fill: rgb("#1e8449"))[No material issues found in what this scan checked.]],'
    return f"""#block(width: 100%, fill: rgb("{hexc}1a"), stroke: (left: 3pt + rgb("{hexc}")), inset: 10pt, radius: 3pt)[
  #text(size: 13pt, weight: "bold", fill: rgb("{hexc}"))[Overall status: {RAG_WORD[rag]}]
  #v(4pt)
  #stack(spacing: 4pt, {lines})
]
#v(8pt)
"""


def _metric_grid(d: dict, R: Redactor) -> str:
    values = d["overview"]["values"]
    deltas = (d["changes"] or {}).get("metrics", {})
    rows = [
        ("hosts_in_scope", "Hosts in scope"), ("live_web_hosts", "Live web hosts"),
        ("agent_surface", "AI-agent / MCP surface"), ("high_findings", "High / critical findings"),
        ("medium_findings", "Medium findings"), ("takeover_risks", "Takeover risks"),
        ("risky_services", "Risky services"), ("kev_cves", "Known-exploited CVEs"),
        ("dmarc_missing", "Domains w/o DMARC reject"), ("expiring_certs", "Certs expired / expiring"),
        ("open_ports", "Open ports (yours)"), ("own_public_ips", "Your public IPs"),
    ]
    cells = []
    for key, label in rows:
        v = values.get(key, 0)
        dmeta = deltas.get(key)
        arrow = ""
        if dmeta and dmeta.get("before") is not None:
            diff = (dmeta["after"] or 0) - (dmeta["before"] or 0)
            if diff > 0:
                arrow = f' #text(size:8pt, fill: rgb("#c0392b"))[(+{diff})]'
            elif diff < 0:
                arrow = f' #text(size:8pt, fill: rgb("#1e8449"))[({diff})]'
        cells.append(f'box(width: 100%, fill: rgb("#f7f9fb"), inset: 8pt, radius: 3pt)['
                     f'#text(size: 17pt, weight: "bold")[{v}]{arrow} #linebreak() '
                     f'#text(size: 8pt, fill: rgb("#7f8c8d"))[{_em(label)}]],')
    return f'#grid(columns: (1fr, 1fr, 1fr), gutter: 6pt, {" ".join(cells)})\n#v(6pt)\n'


# --------------------------------------------------------------------------- evidence extraction

def _evidence_lines(g: dict, d: dict, R: Redactor) -> list[str]:
    """Structured, embeddable evidence for a grouped finding."""
    out: list[str] = []
    hosts = sorted(g["hosts"])
    tool = g["tool"]
    area = g["area"]
    abh = d["assets_by_host"]
    if tool == "intel-cve":
        for cve, r in sorted(d["cves"].items()):
            if not (r["hosts"] & set(hosts)):
                continue
            tag = "KEV" if r["kev"] else (f"EPSS {int(r['epss']*100)}%" if r["epss"] else "banner")
            prod = f" — {r['product'].strip()}" if r["product"].strip() else ""
            out.append(f"{cve}  [{tag}]{prod}")
    elif "takeover" in g["group"].lower() or tool in ("dnsreaper", "bbot:baddns", "baddns-live"):
        for h in hosts:
            cname = d["dns"].get((h, "CNAME"))
            tgt = cname[0] if cname else None
            if not tgt:
                m = re.search(r"\bto\s+([a-z0-9.-]+\.[a-z]{2,})", g["group"], re.I)
                tgt = m.group(1) if m else "(target in finding title)"
            out.append(f"{R.host(h)}  CNAME →  {R.text(tgt)}")
    elif area == "tls":
        for h in hosts[:12]:
            a = abh.get(h)
            tls = {}
            try:
                tls = json.loads(a["tls"]) if a and a["tls"] else {}
            except Exception:
                tls = {}
            na = str(tls.get("not_after", ""))[:10]
            iss = tls.get("issuer") or tls.get("issuer_cn") or ""
            out.append(f"{R.host(h)}  expires {na or '?'}  issuer {iss or '?'}")
    elif area == "email":
        for h in hosts[:8]:
            rec = g.get("ev") or ""
            out.append(f"{R.host(h)}  {R.text(rec) if rec else '(record in finding detail)'}")
    elif tool in ("internetdb", "internetdb-extra", "censys", "naabu") or area == "exposure":
        for h in hosts[:12]:
            a = abh.get(h)
            try:
                ports = json.loads(a["ports"]) if a and a["ports"] else []
            except Exception:
                ports = []
            out.append(f"{R.host(h)}  open ports: {', '.join(str(p) for p in ports) or '(see services/)'}")
    else:
        ev = g.get("ev")
        if ev:
            out.append(R.text(str(ev)))
    return out[:14]


def _run_ref(tool: str) -> str:
    return (tool_folder(tool) + "/") if tool_folder(tool) else "report/"


# --------------------------------------------------------------------------- sections

RESOLVED_SHOWN = 30


STOPPED = {"cancelled": "was cancelled", "interrupted": "was interrupted", "failed": "failed"}


def _not_seen(d: dict) -> str:
    """What a green summary doesn't cover. Stage titles and fixed words only: a stage's reason can hold the scan's own words."""
    ov, status = d["overview"], d["scan"]["status"]
    titles = {s.key: s.title for s in STAGES}
    failed = [titles.get(k, "a stage the app no longer has") for k in ov.get("failed_stages") or []]
    off = [x["title"] for x in ov.get("didnt_run") or []]
    out = []
    if status in STOPPED:
        out.append(f"The scan {STOPPED[status]} before it finished, so parts of it were never checked.")
    elif status not in FINISHED:    # a report can be made at any time, a stage being retried included
        so_far = "was still running" if status == "running" else "hadn't finished"
        out.append(f"The scan {so_far} when this report was made, so its results are partial.")
    if failed:
        out.append(f"{len(failed)} stage{'s' if len(failed) != 1 else ''} failed, so {'their' if len(failed) != 1 else 'its'} results may be missing "
                   f"or incomplete: {_t('; '.join(failed))}.")
    elif ov.get("partial"):
        out.append("Some stages didn't complete, so their results may be missing or incomplete.")
    if off:
        out.append(f"{len(off)} check{'s' if len(off) != 1 else ''} didn't run, so what {'they look' if len(off) != 1 else 'it looks'} "
                   f"for is unknown: {_t('; '.join(off))}.")
    if gone := [x["name"] for x in ov.get("sources") or [] if not x["ok"] and not x["active"]]:
        out.append(f"{len(gone)} source{'s' if len(gone) != 1 else ''} {'weren' if len(gone) != 1 else 'wasn'}'t collected: {_t('; '.join(gone))}.")
    if ov.get("not_collected"):
        out.append("Some information wasn't collected: Scope & methodology lists it.")
    return " ".join(out)


def _sec_exec(d: dict, R: Redactor) -> str:
    ov, ch = d["overview"], d["changes"]
    out = ["= Executive summary\n", _rag_box(d, R)]
    # posture statement
    rag = ov["rag"]
    posture = {
        "red": "The external attack surface has at least one issue that warrants prompt action.",
        "amber": "The external attack surface has issues that should be scheduled and tracked, but none rated critical in this scan.",
        "green": "No material external exposure was identified in this scan.",
    }[rag]
    if rag == "green" and (missed := _not_seen(d)):
        posture += f" {missed}\n\n"
    out.append(f'{posture} The sections below give the full evidence, authoritative references and remediation for each item, '
               f'then the modelled attack paths and supporting appendices.\n\n')
    out.append("== What changed since the last scan\n")
    if ch:
        for line in ch["headline"]:
            out.append(f'{_t(R.text(line))}\n\n')
        gone = ch["findings"]["resolved"]
        if gone:
            cells = ["[*Sev*], [*Resolved finding*], [*Host*], [*How*],"]
            for f in gone[:RESOLVED_SHOWN]:
                cells.append(f'[{_t(f["severity"])}], [{_t(R.text(f["title"]))}], [#text(size: 8pt)[{_t(", ".join(R.hosts([f["host"]])) if f["host"] else "—")}]], '
                             f'[{_t(FIXED_BY[f["fixed_by"]] + (" (still open)" if f["ticket_open"] else ""))}],')
            out.append(f'#table(columns: (auto, 1.7fr, 1.2fr, 0.9fr), stroke: 0.5pt + rgb("#dfe4ea"), inset: 6pt, '
                       f'align: (left, left, left, left), {" ".join(cells)})\n')
            if len(gone) > RESOLVED_SHOWN:
                out.append(f"{len(gone) - RESOLVED_SHOWN} more are in the Changes tab.\n\n")
    else:
        out.append("This is the first scan on record; there is no previous baseline to compare against.\n\n")
    out.append("== Top risks\n")
    top = ov["top_risks"]
    if top:
        cells = ['[*Sev*], [*Issue*], [*Area*], [*Hosts*],']
        for gp in top:
            hs = R.hosts(gp.get("hosts", []))
            shown = ", ".join(hs[:5]) + (f" +{len(hs) - 5}" if len(hs) > 5 else "")
            cells.append(f'[#sev_badge({_s(gp["severity"])}, {_s(SEV_RGB.get(gp["severity"], "#566573"))})], '
                         f'[{_t(R.text(gp["title"]))}], [{_t(AREA_LABEL.get(gp["area"], gp["area"]))}], '
                         f'[#text(size: 8pt)[{_t(shown or "—")}]],')
        out.append(f'#table(columns: (auto, 1.7fr, 0.9fr, 1.2fr), stroke: 0.5pt + rgb("#dfe4ea"), inset: 6pt, '
                   f'align: (horizon, left, left, left), {" ".join(cells)})\n#v(4pt)\n')
    else:
        out.append('#text(fill: rgb("#7f8c8d"))[No critical, high or medium issues to list.]\n')
    out.append("== Posture at a glance\n")
    out.append(_metric_grid(d, R))
    return "".join(out)


def _sec_scope(d: dict, R: Redactor) -> str:
    ov = d["overview"]
    scan = d["scan"]
    done = [s["stage_key"] for s in d["stages"] if s["status"] == "done"]
    out = ["= Scope & methodology\n"]
    out.append(f'*Target:* {_t(scan["root_domain"])}  ·  *Scan window finished:* {_t((scan["finished_at"] or "")[:16].replace("T"," "))}\n\n')
    out.append(f'Outsider ASM enumerates the organisation\'s internet-facing estate from the outside and reasons over what it finds. '
               f'Collection is passive and light-touch by default; active stages only run when explicitly authorised. '
               f'This scan covered {ov["values"]["hosts_in_scope"]} in-scope host(s), of which {ov["values"]["live_web_hosts"]} were live, '
               f'across {ov["values"]["own_public_ips"]} of your public IP(s).\n\n')
    out.append("== Stages run\n")
    out.append(_chips([group_title(s).replace("_", " ") for s in done]) or "No stages recorded.\n")
    out.append("\n== Data sources\n")
    out.append("Shodan InternetDB, CISA KEV, FIRST EPSS, Certificate Transparency, BBOT (passive modules), dnsx, tlsx, "
               "checkdmarc, dnsReaper / baddns, dnstwist / openSquat, urlscan.io, and — where enabled — LeakIX, Netlas, "
               "SpiderFoot and cloudlist. Active web testing (ZAP) and active scanning run only when authorised.\n\n")
    if ov.get("not_collected"):
        out.append("== Not collected\n")
        out.append(f'#text(size: 9pt, fill: rgb("#7f8c8d"))[{_t("; ".join(ov["not_collected"]))}]\n\n')
    out.append('#block(fill: rgb("#eef2f7"), inset: 9pt, radius: 3pt)[#text(size: 8.5pt, fill: rgb("#34495e"))'
               '[*A note on confidence.* CVE matches are derived from version banners and page fingerprints and are '
               'marked unverified — confirm the running version before treating a CVE as present. Attack paths are a '
               'defensive model reasoned from collected exposure: nothing in this assessment sent attack traffic or '
               'attempted exploitation.]]\n')
    return "".join(out)


def _sec_findings(d: dict, R: Redactor) -> str:
    by_id = {x["id"]: x for x in d["findings"]}
    order = [{"severity": i["severity"], "area": i["area"], "group": i["title"], "tool": i["tool"],
              "hosts": set(i["hosts"]), "done": set(i["hosts_resolved"]), "ev": (by_id.get(i["fid"]) or {}).get("evidence_ref")}
             for i in d["issues"] if i["severity"] in ("critical", "high", "medium")]
    out = ["= Detailed findings\n",
           f'{len(order)} distinct issue(s) across {sum(len(g["hosts"]) for g in order)} host-instance(s), '
           f'critical/high/medium, false positives excluded. Each entry carries embedded evidence, a run-folder '
           f'pointer, authoritative references and remediation.\n\n']
    cur = None
    n = 0
    for g in order:
        if g["severity"] != cur:
            cur = g["severity"]
            out.append(f'== {cur.capitalize()} severity\n')
        n += 1
        gd = kb.guidance_for(g["group"], g["area"], g["tool"])
        hosts = sorted(R.hosts(g["hosts"] | g["done"]))
        still = sorted(R.hosts(g["hosts"]))
        shown = ", ".join(still[:30]) + (f" … (+{len(still) - 30})" if len(still) > 30 else "")
        done = sorted(R.hosts(g["done"]))
        tooln = tool_label(g["tool"])
        out.append(f'=== {_em(R.text(g["group"]))}\n')
        out.append(f'#sev_badge({_s(g["severity"])}, {_s(SEV_RGB.get(g["severity"], "#566573"))}) '
                   f'#chip({_s(AREA_LABEL.get(g["area"], g["area"]))}) #chip({_s(tooln)}) '
                   f'#chip({_s(f"{len(hosts)} host(s)")})\n#v(3pt)\n')
        if gd.get("what"):
            out.append(f'*What it is.* {_t(gd["what"])}\n\n')
        if gd.get("why"):
            out.append(f'*Why it matters.* {_t(gd["why"])}\n\n')
        out.append(f'*Affected{" (still open)" if done else ""}.* #text(size: 8.5pt)[{_t(shown or "—")}]\n\n')
        if done:
            out.append(f'*Already resolved on* {len(done)} of {len(hosts)} host(s): #text(size: 8.5pt)[{_t(", ".join(done[:30]))}]\n\n')
        ev = _evidence_lines(g, d, R)
        if ev:
            out.append("*Evidence.*\n")
            out.append(_code("\n".join(ev)))
        out.append(f'#text(size: 8.5pt, fill: rgb("#7f8c8d"))[Raw artifacts: run folder #raw({_s(_run_ref(g["tool"]))}) (Files tab).]\n\n')
        # references
        refs = []
        if g["tool"] == "intel-cve":
            for cve in sorted({c for c in d["cves"] if d["cves"][c]["hosts"] & g["hosts"]})[:8]:
                refs.append(_lnk(kb.nvd_url(cve), cve))
        for cwe in gd.get("cwe", []):
            num = str(cwe).upper().replace("CWE-", "")
            refs.append(_lnk(kb.cwe_url(num), f"CWE-{num}"))
        if gd.get("owasp"):
            title, url = kb.owasp_url(gd["owasp"])
            refs.append(_lnk(url, title))
        for label, url in gd.get("refs", []):
            refs.append(_lnk(url, label))
        if refs:
            out.append("*References.* " + "  ·  ".join(refs) + "\n\n")
        # NIST controls
        if gd.get("nist"):
            ctl = []
            for cid in gd["nist"]:
                cid2, title, url = kb.nist_control(cid)
                ctl.append(_lnk(url, f"{cid2} {title}".strip()))
            out.append("*NIST SP 800-53.* " + "  ·  ".join(ctl) + "\n\n")
        if gd.get("fix"):
            out.append(f'#block(fill: rgb("#eafaf1"), inset: 7pt, radius: 3pt)[#text(size: 9pt)[*Remediation.* {_t(gd["fix"])}]]\n\n')
    if not order:
        out.append('#text(fill: rgb("#1e8449"))[No material findings.]\n')
    return "".join(out)


def _sec_attack_paths(d: dict, R: Redactor) -> str:
    ap = d["paths"]
    out = ["= Attack paths\n",
           '#block(fill: rgb("#eef2f7"), inset: 9pt, radius: 3pt)[#text(size: 9pt, fill: rgb("#34495e"))'
           '[*Defensive model.* Every path is reasoned from exposure already collected. Nothing here sent traffic or '
           'attempted anything. Likelihood — observed / plausible / theoretical — states how much evidence supports the chain.]]\n#v(6pt)\n']
    s = ap["summary"]
    if s.get("by_category"):
        cells = ['[*Category*], [*Paths*],']
        for c in CATEGORIES:
            nn = s["by_category"].get(c, 0)
            if nn:
                cells.append(f'[{_t(c)}], [{nn}],')
        out.append(f'#table(columns: (1fr, auto), stroke: 0.5pt + rgb("#dfe4ea"), inset: 5pt, {" ".join(cells)})\n#v(4pt)\n')
    for i, p in enumerate(ap["paths"][:24], 1):
        sevhex = SEV_RGB.get(p["severity"], "#566573")
        cat = p["category"]
        pre, impact, cat_refs = kb.PATH_CATEGORY.get(cat, ("", "", []))
        out.append(f'== {i}. {_em(R.text(p["title"]))}\n')
        out.append(f'#sev_badge({_s(p["severity"])}, {_s(sevhex)}) '
                   f'#chip({_s(LIK_WORD.get(p["likelihood"], p["likelihood"]))}) #chip({_s(cat)})\n#v(3pt)\n')
        if pre:
            out.append(f'*Preconditions.* {_t(pre)}\n\n')
        if p.get("nodes"):
            out.append(f'*Assets involved.* #text(size: 8.5pt)[{_t(", ".join(R.hosts(p["nodes"][:12])))}]\n\n')
        out.append("*Kill chain.*\n")
        for j, st in enumerate(p["steps"], 1):
            mitre = "  ".join(_lnk(kb.mitre_url(m), m) for m in st.get("mitre", []))
            tags = " ".join(f'#chip({_s(t)})' for t in st.get("agent_tags", []))
            evtxt = ""
            if st.get("evidence"):
                ev_items = "; ".join(f"{k}={R.text(str(v))}" for k, v in st["evidence"].items())
                evtxt = f' #text(size: 8pt, fill: rgb("#7f8c8d"))[— evidence: {_t(ev_items)}]'
            out.append(f'{j}. {_t(R.text(st["description"]))} {mitre} {tags}{evtxt}\n')
        out.append("\n")
        out.append(f'*Likelihood.* {_t(kb.LIKELIHOOD_REASON.get(p["likelihood"], ""))}\n\n')
        if impact:
            out.append(f'*Business impact.* {_t(impact)}\n\n')
        reduce_refs = "  ·  ".join(_lnk(u, l) for l, u in cat_refs)
        out.append(f'#block(fill: rgb("#eafaf1"), inset: 7pt, radius: 3pt)[#text(size: 9pt)[*Reduce it.* {_t(R.text(p["recommendation"]))}'
                   + (f' #linebreak() References: {reduce_refs}' if reduce_refs else "") + ']]\n\n')
    if not ap["paths"]:
        out.append("No attack paths were modelled from the current exposure.\n")
    return "".join(out)


def _sec_appendices(d: dict, R: Redactor) -> str:
    out = ["= Appendix A — CVE register\n"]
    if d["cves"]:
        cells = ['[*CVE*], [*CVSS*], [*Exploitation*], [*Product*], [*Hosts*], [*Links*],']
        for cve, r in sorted(d["cves"].items(),
                             key=lambda kv: (not kv[1]["kev"], -(kv[1]["epss"] or 0), -(kv[1].get("cvss") or 0), kv[0])):
            exploit = "CISA KEV" if r["kev"] else (f'EPSS {int(r["epss"]*100)}%' if (r["epss"] or 0) >= 0.10 else "banner")
            cvss = f'{r["cvss"]}' + (f' {r["severity"][:4]}' if r.get("severity") else "") + (" v4" if r.get("v4") else "") if r.get("cvss") is not None else "—"
            hs = R.hosts(sorted(r["hosts"]))
            links = _lnk(kb.nvd_url(cve), "NVD")
            if r["kev"]:
                links += "  " + _lnk(kb.KEV_CATALOG_URL, "KEV")
            cells.append(f'[#raw({_s(cve)})], [{_t(cvss)}], [{_t(exploit)}], [#text(size:8pt)[{_t(R.text(r["product"]) or "—")}]], '
                         f'[#text(size:8pt)[{_t(", ".join(hs[:4]) + (" …" if len(hs) > 4 else "") or "—")}]], [#text(size:8pt)[{links}]],')
        out.append(f'#table(columns: (auto, auto, auto, 1.3fr, 1.2fr, auto), stroke: 0.5pt + rgb("#dfe4ea"), inset: 5pt, '
                   f'align: (left, left, left, left, left, left), {" ".join(cells)})\n')
        if any(r["kev"] and r["kev_meta"] for r in d["cves"].values()):
            out.append("\n== KEV catalogue detail\n")
            for cve, r in sorted(d["cves"].items()):
                k = r["kev_meta"]
                if not (r["kev"] and k):
                    continue
                rw = " · known ransomware use" if str(k.get("knownRansomwareCampaignUse", "")).lower() == "known" else ""
                out.append(f'• #raw({_s(cve)}) — {_t(k.get("vulnerabilityName",""))}. Added {_t(k.get("dateAdded","?"))}, '
                           f'remediate by {_t(k.get("dueDate","?"))}{_em(rw)}.\n\n')
    else:
        out.append("No CVEs were matched to service versions in this scan.\n")

    # Appendix B — asset inventory
    out.append("= Appendix B — asset inventory\n")
    live = [a for a in d["assets"] if a["is_live"]]
    cells = ['[*Host*], [*Live*], [*CDN/3P*], [*Status*], [*Technologies*],']
    for a in sorted(live, key=lambda a: a["host"])[:80]:
        try:
            tech = ", ".join(json.loads(a["tech"] or "[]")[:6])
        except Exception:
            tech = ""
        tag = "CDN" if a["cdn"] else ("3P" if a["third_party"] else "own")
        cells.append(f'[#text(size:8pt)[{_t(R.host(a["host"]))}]], [{"✓" if a["is_live"] else ""}], [{_t(tag)}], '
                     f'[{_t(a["http_status"] or "")}], [#text(size:8pt)[{_t(R.text(tech))}]],')
    out.append(f'#table(columns: (1.6fr, auto, auto, auto, 1.8fr), stroke: 0.5pt + rgb("#dfe4ea"), inset: 4pt, {" ".join(cells)})\n')
    if len(live) > 80:
        out.append(f'#text(size: 8pt, fill: rgb("#7f8c8d"))[… and {len(live) - 80} more live host(s); see the Assets tab.]\n')

    # Appendix C — AI-agent surface
    out.append("= Appendix C — AI-agent & MCP surface\n")
    if d["agent_hosts"]:
        out.append(f'{len(d["agent_hosts"])} live host(s) match agent / MCP / model / digital-twin naming. '
                   f'Each should enforce consistent authentication, per-caller tool authorisation and rate limits.\n\n')
        out.append(_chips(R.hosts(d["agent_hosts"])))
    else:
        out.append("No hosts matched the agent / MCP naming patterns.\n")

    # Appendix D — email & brand
    out.append("\n= Appendix D — email & brand\n")
    if d["email"]:
        out.append("== Email authentication\n")
        cells = ['[*Sev*], [*Issue*], [*Domain*],']
        for x in d["email"]:
            cells.append(f'[#sev_badge({_s(x["severity"])}, {_s(SEV_RGB.get(x["severity"], "#566573"))})], '
                         f'[{_t(R.text(group_title(x["title"])))}], [#text(size:8pt)[{_t(R.host(x["host"]))}]],')
        out.append(f'#table(columns: (auto, 2fr, 1.1fr), stroke: 0.5pt + rgb("#dfe4ea"), inset: 5pt, {" ".join(cells)})\n')
    if d["brand"]:
        out.append("== Lookalike & brand domains\n")
        cells = ['[*Sev*], [*What was seen*], [*Domain*],']
        for x in d["brand"][:40]:
            dom = x["title"].rsplit(": ", 1)[-1] if ": " in x["title"] else x["host"]
            cells.append(f'[#sev_badge({_s(x["severity"])}, {_s(SEV_RGB.get(x["severity"], "#566573"))})], '
                         f'[{_t(R.text(group_title(x["title"])))}], [#text(size:8pt)[{_t(R.text(dom))}]],')
        out.append(f'#table(columns: (auto, 2fr, 1.1fr), stroke: 0.5pt + rgb("#dfe4ea"), inset: 5pt, {" ".join(cells)})\n')
    if not d["email"] and not d["brand"]:
        out.append("No email-authentication or lookalike issues were found.\n")

    # Appendix E — framework coverage
    out.append("\n= Appendix E — framework coverage\n")
    nist_seen: dict[str, str] = {}
    owasp_seen: set[str] = set()
    for x in d["findings"]:
        if x["severity"] not in ("critical", "high", "medium"):
            continue
        gd = kb.guidance_for(x["group"], x["area"], x["source_tool"])
        for cid in gd.get("nist", []):
            cid2, title, _ = kb.nist_control(cid)
            nist_seen[cid2] = title
        if gd.get("owasp"):
            owasp_seen.add(gd["owasp"])
    mitre_seen = sorted({m for p in d["paths"]["paths"] for m in p.get("mitre", [])})
    out.append("== NIST SP 800-53 controls implicated\n")
    if nist_seen:
        items = [_lnk(kb.nist_control(c)[2], f"{c} {t}") for c, t in sorted(nist_seen.items())]
        out.append("  ·  ".join(items) + "\n\n")
    else:
        out.append("None mapped.\n\n")
    out.append("== OWASP Top 10 (2021) categories implicated\n")
    if owasp_seen:
        out.append("  ·  ".join(_lnk(kb.owasp_url(c)[1], kb.owasp_url(c)[0]) for c in sorted(owasp_seen)) + "\n\n")
    else:
        out.append("None mapped.\n\n")
    out.append("== MITRE ATT&CK techniques referenced\n")
    if mitre_seen:
        out.append("  ·  ".join(_lnk(kb.mitre_url(m), m) for m in mitre_seen) + "\n")
    else:
        out.append("None referenced.\n")

    # Appendix F — evidence index
    out.append("\n= Appendix F — evidence index\n")
    out.append("Where to find the raw artifacts behind each tool's findings, in the scan's run folder (Files tab).\n\n")
    tools = sorted({x["source_tool"] for x in d["findings"] if x["severity"] in ("critical", "high", "medium")})
    cells = ['[*Tool*], [*Run-folder location*],']
    for t in tools:
        cells.append(f'[{_t(t)}], [#raw({_s(_run_ref(t))})],')
    if tools:
        out.append(f'#table(columns: (1fr, 1fr), stroke: 0.5pt + rgb("#dfe4ea"), inset: 5pt, {" ".join(cells)})\n')
    return "".join(out)


def _sec_hunts() -> str:
    """Fixed text, the same in every report: it names nothing from the scan, so there is nothing to redact."""
    out = ["\n= Appendix G — hunting in your own logs\n",
           "An outside scan can't see an intruder who is already in. These hunts cover behaviour the FBI and Cisco Talos report for ARTEX and "
           "similar AI-driven attack tools. *Nothing in this appendix was run*: the queries are for you to run in your own Microsoft Sentinel or "
           "Defender XDR. A match is a lead to investigate, not proof of a compromise.\n\n"]
    for h in HUNTS:
        out.append(f'== {_em(h["title"])}\n*Logs:* {_t(h["logs"])}\n\n{_t(h["look_for"])}\n\n{_code(h.get("query", ""))}')
        out.append(f'#text(size: 8pt)[Source: {_lnk(SOURCES[h["source"]][1], SOURCES[h["source"]][0])}'
                   + "".join("  ·  " + _lnk(kb.mitre_url(t), t) for t in h["attack"]) + "]\n\n")
    out.append("== Hardening an outside scan can't fully check\n")
    out += [f'- {_t(m["step"])} #text(size: 8pt)[({_lnk(SOURCES[m["source"]][1], m["source"])})]\n' for m in HARDENING]
    return "".join(out)


def _incomplete_banner(d: dict) -> str:
    """A loud banner when the scan did not finish cleanly, so a (shared) report never implies a clean
    bill it didn't earn. Driven by the recorded stage failures, not a guess."""
    ov = d.get("overview") or {}
    failed = ov.get("failed_stages") or []
    if not failed and (d.get("scan") or {}).get("status") != "completed_with_errors":
        return ""
    names = ", ".join(_em(s.replace("_", " ")) for s in failed) or "one or more stages"
    return ('#block(width: 100%, fill: rgb("#fdecea"), inset: 8pt, radius: 3pt, stroke: 0.5pt + rgb("#c0392b"))'
            '[#text(fill: rgb("#922b21"))[*Incomplete scan.* ' + names + ' did not complete, so the findings '
            'and the rating below may understate risk. Re-run the failed stage(s) for a complete picture.]]\n#v(6pt)\n')


def _sec_ai(d: dict, R: Redactor) -> str:
    """Approved, AI-assisted executive narrative (local model, human-reviewed). Board narrative only;
    the appendix and triage hints stay in-app. Redaction still applies for the share pack."""
    nar = (d.get("ai") or {}).get("board_narrative")
    if not nar:
        return ""
    out = ["== AI-assisted summary\n",
           '#text(size: 8pt, fill: rgb("#7f8c8d"))[Drafted by a local model from this scan\u2019s own data and '
           'reviewed before inclusion. Advisory; the evidence-backed sections below are authoritative.]\n#v(4pt)\n']
    for para in [x.strip() for x in nar.split("\n\n") if x.strip()]:
        out.append(f'{_t(R.text(para))}\n\n')
    return "".join(out)


def master_typ(d: dict, R: Redactor) -> str:
    parts = [
        _preamble(d, R.on),
        _incomplete_banner(d),
        _sec_exec(d, R),
        _sec_ai(d, R),
        _sec_scope(d, R),
        _sec_findings(d, R),
        _sec_attack_paths(d, R),
        _sec_appendices(d, R),
        _sec_hunts(),
    ]
    return "".join(parts)


# --------------------------------------------------------------------------- render

class ReportError(RuntimeError):
    pass


def _typst_bin() -> str:
    exe = shutil.which("typst")
    if not exe:
        raise ReportError("typst is not installed in this image; cannot render PDF")
    return exe


def render_pdf(typ_source: str, out_pdf: Path) -> Path:
    exe = _typst_bin()
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "report.typ"
        src.write_text(typ_source, encoding="utf-8")
        proc = subprocess.run([exe, "compile", "--root", tmp, str(src), str(out_pdf)],
                              capture_output=True, text=True, timeout=180)
        if proc.returncode != 0 or not out_pdf.exists():
            raise ReportError(f"typst compile failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return out_pdf


def build(db: DB, sid: str, kind: str, redacted: bool = False, against: str | None = None,
          out_dir: Path | None = None, data_dir=None) -> Path:
    if kind not in REPORT_KINDS:
        raise ReportError(f"unknown report kind: {kind}")
    d = collect(db, sid, against, data_dir)
    out_dir = out_dir or Path(tempfile.mkdtemp())
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = d["generated_at"].strftime("%Y%m%d-%H%M")
    if kind == "share-zip":
        return _share_zip(d, out_dir, stamp)
    pdf = out_dir / (f"outsider-asm-report-redacted-{stamp}.pdf" if redacted else
                     f"{re.sub(r'[^a-z0-9.-]+', '-', d['scan']['root_domain'].lower())}-report-{stamp}.pdf")
    render_pdf(redacted_typ(d) if redacted else master_typ(d, Redactor(None)), pdf)
    return pdf


def redacted_typ(d: dict) -> str:
    """The report source under the share-pack policy, sealed: no known host, IP or the root domain survives."""
    R = for_scan(SHARE_PACK, d)
    return R.seal(master_typ(d, R))


def share_readme(d: dict) -> str:
    R = for_scan(SHARE_PACK, d)
    return R.document(
        "Outsider ASM — redacted share pack\n"
        f"Target: {d['scan']['root_domain']}\n"
        f"Scan finished: {d['scan']['finished_at']}\n"
        f"Generated: {d['generated_at'].strftime('%Y-%m-%d %H:%M UTC')}\n\n"
        "Host names and IP addresses are replaced with stable pseudonyms (asset-01, ip-07).\n"
        "CVE ids, severities, counts, MITRE/NIST/OWASP mappings and recommendations are unchanged.\n"
        "The attack paths are a defensive model: no traffic was sent and nothing was attempted.\n")


def _share_zip(d, out_dir, stamp) -> Path:
    tmp = Path(tempfile.mkdtemp())
    report = tmp / "attack-surface-report.pdf"
    render_pdf(redacted_typ(d), report)
    readme = tmp / "README.txt"
    readme.write_text(share_readme(d), encoding="utf-8")
    zpath = out_dir / f"outsider-asm-share-pack-{stamp}.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(report, "attack-surface-report.pdf")
        z.write(readme, "README.txt")
    shutil.rmtree(tmp, ignore_errors=True)
    return zpath


# ---------------------------------------------------------------- AI export
def ai_digest(d: dict, fmt: str = "md", preamble: bool = True, detail: str = "full") -> str:
    """A structured export of a scan for an internal AI security agent to correlate, enrich and
    reason over. fmt: 'md' (Markdown) or 'json'. detail: 'full' (observed signals, DNS, TLS, tech,
    ports, per-finding evidence and pre-computed infrastructure correlations) or 'core' (verdict +
    grouped summary only). Redaction is applied by the caller on the returned string."""
    from .surface import dedup_tech

    def _j(val, default):
        try:
            return json.loads(val) if val else default
        except Exception:
            return default

    full = (detail or "full") != "core"
    ov = d.get("overview", {}) or {}
    v = ov.get("values", {}) or {}
    sev = ov.get("severity", {}) or {}
    scan = d.get("scan", {}) or {}
    target = scan.get("root_domain", "")
    prev = ov.get("previous")
    ch = d.get("changes")
    cves = d.get("cves", {}) or {}
    paths = (d.get("paths", {}) or {}).get("paths", [])
    assets = d.get("assets", []) or []
    dns = d.get("dns", {}) or {}
    graph = d.get("graph", {}) or {}
    agent_hosts = d.get("agent_hosts", []) or []

    all_findings = d.get("findings", []) or []
    material = [i for i in d.get("issues", []) if i["severity"] in ("critical", "high", "medium")]

    def sev_rank(c):
        return SEV_ORDER.get(c, 9)

    cve_list = sorted(
        ({"cve": c, "hosts": sorted(r.get("hosts", set())), "kev": bool(r.get("kev")),
          "epss": r.get("epss"), "cvss": r.get("cvss"), "severity": r.get("severity"),
          "product": (r.get("product") or "").strip() or None} for c, r in cves.items()),
        key=lambda r: (not r["kev"], -(r["cvss"] or 0), r["cve"]))

    def _step_detail(s):
        ev = s.get("evidence") or {}
        return {"step": s.get("description", ""), "technique": s.get("technique"),
                "mitre": s.get("mitre", []), "agent_tags": s.get("agent_tags", []),
                "host": ev.get("host") or None, "finding_id": ev.get("finding_id")}

    path_list = [{"title": p.get("title"), "category": p.get("category"), "severity": p.get("severity"),
                  "likelihood": p.get("likelihood"), "mitre": p.get("mitre", []),
                  "agent_tags": p.get("agent_tags", []),
                  "chain": [s.get("description", "") for s in p.get("steps", [])],
                  "steps": [_step_detail(s) for s in p.get("steps", [])],
                  "recommendation": p.get("recommendation")} for p in paths]

    mitre_techs = sorted({m for p in paths for m in p.get("mitre", [])})

    D = {
        "target": target,
        "rating": ov.get("rag"),
        "rating_reasons": [r.get("text") for r in ov.get("reasons", [])],
        "scan_finished_at": str(scan.get("finished_at") or ""),
        "compared_with": str(prev.get("finished_at")) if prev else None,
        "scope": {"hosts_in_scope": v.get("hosts_in_scope", 0), "live_web_hosts": v.get("live_web_hosts", 0),
                  "unknown_hosts": v.get("unknown_hosts", 0), "own_public_ips": v.get("own_public_ips", 0),
                  "open_ports": v.get("open_ports", 0), "risky_services": v.get("risky_services", 0),
                  "agent_surface": v.get("agent_surface", 0)},
        "finding_counts": {"critical": sev.get("critical", 0), "high": sev.get("high", 0),
                           "medium": sev.get("medium", 0), "low": sev.get("low", 0)},
        "kev_cves": v.get("kev_cves", 0),
        "changed": ({"headline": ch.get("headline", []),
                     "new": len(ch.get("findings", {}).get("new", [])),
                     "resolved": len(ch.get("findings", {}).get("resolved", []))} if ch else None),
        "top_risks": [{"severity": t.get("severity"), "title": t.get("title"), "area": t.get("area")}
                      for t in ov.get("top_risks", [])[:10]],
        "material_findings": sorted(
            ({"severity": i["severity"], "finding": i["title"], "area": i["area"],
              "hosts": i["hosts"][:12], "host_count": len(i["hosts"])}
             for i in material),
            key=lambda r: (sev_rank(r["severity"]), -r["host_count"], r["finding"])),
        "cves": cve_list,
        "attack_paths": path_list,
        "frameworks": {"mitre_techniques": mitre_techs, "attack_paths": len(path_list)},
    }

    # ---- observation layer: the raw signals an agent correlates over (detail='full') ----
    assets_out: list[dict] = []
    dns_capped: dict[str, dict] = {}
    correlations: dict = {}
    findings_out: list[dict] = []
    email_out: list[dict] = []
    brand_out: list[dict] = []
    if full:
        def _asset_row(a):
            tls = _j(a.get("tls"), {})
            edge = _j(a.get("edge"), {})
            provider = edge.get("cdn") or edge.get("cloud") or edge.get("waf")
            klass = "third_party" if a.get("third_party") else ("cdn" if a.get("cdn") else "own")
            tls_out = None
            if tls:
                tls_out = {"issuer": tls.get("issuer") or tls.get("issuer_cn") or tls.get("issuer_o"),
                           "subject": tls.get("subject_cn"),
                           "expires": (str(tls.get("not_after"))[:10] if tls.get("not_after") else None),
                           "san": (tls.get("san") or tls.get("sans") or tls.get("dns_names") or [])[:12],
                           "flags": [k for k in ("mismatched", "self_signed", "expired") if tls.get(k)]}
            pc = a.get("ports_confirmed")
            return {"host": a.get("host"), "live": bool(a.get("is_live")), "class": klass,
                    "provider": provider or None, "http_status": a.get("http_status") or None,
                    "web_url": a.get("web_url") or None, "ips": _j(a.get("ips"), []),
                    "ports": _j(a.get("ports"), []), "ports_confirmed": (_j(pc, []) if pc else []),
                    "tech": dedup_tech(_j(a.get("tech"), []))[:16], "tls": tls_out}

        assets_sorted = sorted(assets, key=lambda a: (0 if a.get("is_live") else 1, a.get("host") or ""))
        ASSET_CAP = 400
        assets_out = [_asset_row(a) for a in assets_sorted[:ASSET_CAP]]
        assets_trunc = max(0, len(assets_sorted) - ASSET_CAP)

        dns_by_host: dict[str, dict] = {}
        for key, vals in dns.items():
            try:
                h, rt = key
            except Exception:
                continue
            dns_by_host.setdefault(h, {})[rt] = list(vals)[:12]
        for h in sorted(dns_by_host)[:300]:
            dns_capped[h] = dns_by_host[h]

        tech_hosts: dict[str, set] = {}
        for a in assets:
            for t in dedup_tech(_j(a.get("tech"), [])):
                tech_hosts.setdefault(t, set()).add(a.get("host"))
        shared_tech = sorted(
            ({"tech": t, "host_count": len(hs), "hosts": sorted(x for x in hs if x)[:12]}
             for t, hs in tech_hosts.items() if len(hs) > 1),
            key=lambda r: -r["host_count"])[:30]
        ext_deps = sorted(
            ({"host": a.get("host"),
              "class": ("third_party" if a.get("third_party") else "cdn"),
              "provider": (lambda e: e.get("cdn") or e.get("cloud") or e.get("waf"))(_j(a.get("edge"), {})) or None}
             for a in assets if (a.get("third_party") or a.get("cdn"))),
            key=lambda r: r["host"] or "")[:80]
        correlations = {
            "co_hosting": graph.get("co_hosting", []),
            "shared_certs": graph.get("shared_certs", []),
            "shared_tech": shared_tech,
            "external_dependencies": ext_deps,
        }

        FIND_CAP = 800
        findings_sorted = sorted(all_findings,
                                 key=lambda f: (sev_rank(f.get("severity")), f.get("area") or "", f.get("host") or ""))
        findings_out = [{"id": f.get("id"), "severity": f.get("severity"), "area": f.get("area"),
                         "title": f.get("title"), "host": f.get("host") or None,
                         "tool": f.get("source_tool"), "status": f.get("status"),
                         "evidence_ref": f.get("evidence_ref") or None, "note": (f.get("note") or None)}
                        for f in findings_sorted[:FIND_CAP]]
        findings_trunc = max(0, len(findings_sorted) - FIND_CAP)

        email_out = [{"severity": x.get("severity"), "issue": group_title(x.get("title", "")),
                      "host": x.get("host") or None, "evidence_ref": x.get("evidence_ref") or None}
                     for x in d.get("email", [])]

        def _brand_dom(x):
            t = x.get("title", "")
            return t.rsplit(": ", 1)[-1] if ": " in t else (x.get("host") or "")
        brand_out = [{"severity": x.get("severity"), "observed": group_title(x.get("title", "")),
                      "domain": _brand_dom(x)} for x in d.get("brand", [])[:60]]

        D["entity_graph"] = {"nodes": graph.get("nodes", {}), "edges": graph.get("edges", 0)}
        D["agent_surface_hosts"] = sorted(agent_hosts)
        D["assets"] = assets_out
        if assets_trunc:
            D["assets_truncated"] = assets_trunc
        D["dns"] = dns_capped
        D["correlations"] = correlations
        D["findings"] = findings_out
        if findings_trunc:
            D["findings_truncated"] = findings_trunc
        D["email_auth"] = email_out
        D["brand"] = brand_out

    PRE = (f"You are an internal security analysis agent. Below is a structured export of an external "
           f"attack-surface scan of {target or 'the target'}, produced by a passive/light-touch ASM platform. "
           f"It carries the platform's observed signals (assets, DNS, TLS, technologies, open ports), the "
           f"findings and CVEs it raised, pre-computed infrastructure correlations (co-hosting, shared certs, "
           f"shared tech), the AI-agent/MCP surface, and theoretical attack paths. Correlate and enrich this "
           f"data and form your own hypotheses — but ground every claim in the data below: never invent hosts, "
           f"IPs, CVEs or counts, and cite the host (and finding id or CVE) behind each conclusion. Findings "
           f"carry ids so attack-path steps can be traced back to the evidence that supports them.\n\n---\n\n")

    if fmt == "json":
        import json as _json
        body = _json.dumps(D, indent=2, default=str)
        return (PRE + body) if preamble else body

    # ---- Markdown ----
    L: list[str] = []
    L.append(f"# Attack-surface scan export — {target}")
    comp = f"; compared with {D['compared_with']}" if D["compared_with"] else ""
    L.append(f"*Rating: {str(D['rating']).upper()} · scan {D['scan_finished_at']}{comp}*\n")
    if D["rating_reasons"]:
        L.append("## Why this rating")
        L += [f"- {r}" for r in D["rating_reasons"]]
        L.append("")
    sc = D["scope"]; fc = D["finding_counts"]
    L.append("## Scope and counts")
    L.append(f"- Hosts in scope: {sc['hosts_in_scope']} (live {sc['live_web_hosts']}); "
             f"not in CMDB / untriaged: {sc['unknown_hosts']}")
    L.append(f"- Own public IPs: {sc['own_public_ips']}; open ports: {sc['open_ports']}; "
             f"risky services: {sc['risky_services']}; AI-agent/MCP surface: {sc['agent_surface']}")
    L.append(f"- Findings: critical {fc['critical']} · high {fc['high']} · medium {fc['medium']} "
             f"· low {fc['low']}; KEV CVEs: {D['kev_cves']}")
    if full and D.get("entity_graph"):
        n = D["entity_graph"]["nodes"]
        L.append(f"- Entity graph: {n.get('host', 0)} hosts · {n.get('ip', 0)} IPs · {n.get('cert', 0)} certs "
                 f"· {n.get('tech', 0)} technologies · {n.get('lookalike', 0)} lookalikes · "
                 f"{D['entity_graph']['edges']} edges")
    L.append("")
    if D["changed"]:
        L.append("## What changed since the previous scan")
        L += [f"- {h}" for h in D["changed"]["headline"]]
        L.append("")
    if D["top_risks"]:
        L.append("## Top risks")
        L += [f"- [{t['severity']}] {t['title']} ({t['area']})" for t in D["top_risks"]]
        L.append("")
    if D["material_findings"]:
        L.append(f"## Material findings ({len(D['material_findings'])})")
        L.append("| Severity | Finding | Hosts |")
        L.append("|---|---|---|")
        for r in D["material_findings"]:
            hosts = ", ".join(r["hosts"]) + (f" +{r['host_count']-len(r['hosts'])}" if r["host_count"] > len(r["hosts"]) else "")
            L.append(f"| {r['severity']} | {r['finding']} | {hosts or '—'} |")
        L.append("")
    if D["cves"]:
        L.append(f"## CVE register ({len(D['cves'])})")
        L.append("| CVE | KEV | EPSS | CVSS | Product | Hosts |")
        L.append("|---|---|---|---|---|---|")
        for r in D["cves"]:
            epss = f"{round(r['epss']*100)}%" if r["epss"] is not None else "—"
            L.append(f"| {r['cve']} | {'yes' if r['kev'] else '—'} | {epss} | {r['cvss'] or '—'}{' v4' if r.get('v4') else ''} | "
                     f"{r['product'] or '—'} | {', '.join(r['hosts'][:8]) or '—'} |")
        L.append("")
    if full and D.get("assets"):
        total = len(D["assets"]) + D.get("assets_truncated", 0)
        head = f"{len(D['assets'])} of {total}" if D.get("assets_truncated") else str(len(D["assets"]))
        L.append(f"## Observed assets ({head})")
        L.append("| Host | Class | Status | IPs | Ports | Tech | TLS exp |")
        L.append("|---|---|---|---|---|---|---|")
        for a in D["assets"][:120]:
            ips = ", ".join(a["ips"][:3]) + ("…" if len(a["ips"]) > 3 else "")
            ports = ", ".join(str(p) for p in a["ports"][:8]) or "—"
            tech = ", ".join(a["tech"][:5]) or "—"
            exp = a["tls"]["expires"] if (a.get("tls") and a["tls"].get("expires")) else "—"
            cls = a["class"] + (f"/{a['provider']}" if a.get("provider") else "")
            L.append(f"| {a['host']} | {cls} | {a['http_status'] or '—'} | {ips or '—'} | {ports} | {tech} | {exp} |")
        if len(D["assets"]) > 120:
            L.append(f"\n_+{len(D['assets']) - 120} more assets in this export — see JSON for the full list._")
        L.append("")
    if full and D.get("dns"):
        L.append("## DNS records")
        for h in list(D["dns"])[:80]:
            recs = D["dns"][h]
            parts = []
            for rt in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
                if rt in recs:
                    parts.append(f"{rt}: {'; '.join(recs[rt][:4])}")
            if parts:
                L.append(f"- **{h}** — " + " · ".join(parts))
        L.append("")
    if full and D.get("correlations"):
        co = D["correlations"]["co_hosting"]; cert = D["correlations"]["shared_certs"]
        st = D["correlations"]["shared_tech"]; ed = D["correlations"]["external_dependencies"]
        if co or cert or st or ed:
            L.append("## Infrastructure correlations")
            if co:
                L.append("**Co-hosted names (shared IP):**")
                for c in co[:12]:
                    ah = f" — agent hosts: {', '.join(c['agent_hosts'])}" if c.get("agent_hosts") else ""
                    L.append(f"- {c['ip']} → {c['host_count']} hosts: {', '.join(c['hosts'][:8])}{ah}")
            if cert:
                L.append("**Shared certificates:**")
                for c in cert[:10]:
                    L.append(f"- {c.get('cert')} → {c['host_count']} hosts: {', '.join(c['hosts'][:8])}")
            if st:
                L.append("**Shared technologies:**")
                for t in st[:12]:
                    L.append(f"- {t['tech']} → {t['host_count']} hosts: {', '.join(t['hosts'][:8])}")
            if ed:
                L.append("**External / third-party dependencies:**")
                L.append(", ".join(f"{e['host']} ({e['provider'] or e['class']})" for e in ed[:30]))
            L.append("")
    if full and D.get("email_auth"):
        L.append("## Email authentication")
        L += [f"- [{x['severity']}] {x['issue']} — {x['host'] or '—'}" for x in D["email_auth"]]
        L.append("")
    if full and D.get("brand"):
        L.append("## Lookalike & brand domains")
        L += [f"- [{x['severity']}] {x['observed']} — {x['domain']}" for x in D["brand"][:30]]
        L.append("")
    if D["attack_paths"]:
        L.append(f"## Attack paths ({len(D['attack_paths'])})")
        for p in D["attack_paths"]:
            L.append(f"### [{p['severity']} · {p['likelihood']}] {p['title']} ({p['category']})")
            if p["mitre"]:
                L.append(f"- MITRE: {', '.join(p['mitre'])}")
            if p["agent_tags"]:
                L.append(f"- Agent risk: {', '.join(p['agent_tags'])}")
            if p.get("steps"):
                L.append("- Chain:")
                for s in p["steps"]:
                    refs = []
                    if s.get("host"):
                        refs.append(s["host"])
                    if s.get("finding_id"):
                        refs.append(f"finding #{s['finding_id']}")
                    reftxt = f"  [{', '.join(refs)}]" if refs else ""
                    tech = f" ({s['technique']})" if s.get("technique") else ""
                    L.append(f"  - {s['step']}{tech}{reftxt}")
            elif p.get("chain"):
                L.append(f"- Chain: {' → '.join(s for s in p['chain'] if s)}")
            if p["recommendation"]:
                L.append(f"- Fix: {p['recommendation']}")
            L.append("")
    if full and D.get("findings"):
        shown = D["findings"][:200]
        extra = "+" if D.get("findings_truncated") else ""
        L.append(f"## All findings ({len(D['findings'])}{extra}) — ids for correlation")
        L.append("| ID | Sev | Area | Host | Finding | Tool |")
        L.append("|---|---|---|---|---|---|")
        for f in shown:
            L.append(f"| {f['id']} | {f['severity']} | {f['area']} | {f['host'] or '—'} | {f['title']} | {f['tool']} |")
        if len(D["findings"]) > 200:
            L.append(f"\n_+{len(D['findings']) - 200} more findings — see JSON for the full list._")
        L.append("")
    if mitre_techs:
        L.append("## Framework signals")
        L.append(f"- MITRE ATT&CK/ATLAS techniques observed: {', '.join(mitre_techs)}")
        L.append("")
    body = "\n".join(L).rstrip() + "\n"
    return (PRE + body) if preamble else body
