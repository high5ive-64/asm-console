"""Everything a ticket for one host should carry (#169), as plain data: the ticket composer turns it into text.

The host's open issues (with the same risk score the Findings list shows), its triage details, the ATT&CK tactics
and techniques its findings map to (the kill chain), the attack paths through it and the hosts sharing its servers.
"""
from __future__ import annotations

import json

from .. import attackpaths
from .. import report_refs as refs
from ..db import DB
from ..findings import open_hosts
from ..graph import build_graph
from .grouping import SEV_ORDER, affected_hosts, member_facts
from .model import ScanView
from .serialise import _issue_risk, _risk_weights
from .work import parse_choices

MAX_ISSUES = 40           # a ticket body has a size limit; the rest are counted, not listed
MAX_EVIDENCE = 3          # evidence lines per issue on this host


def _attack(ids: list[str]) -> list[dict]:
    out = []
    for t in ids:
        name, tactic, tactic_name = refs.ATTACK.get(t, ("", "", ""))
        out.append({"id": t, "name": name, "tactic": tactic, "tactic_name": tactic_name, "url": refs.mitre_url(t)})
    return out


def build_ticket_context(db: DB, sid: str, host: str) -> dict:
    """One host's ticket facts. Raises LookupError when the scan is missing."""
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    tri = db.one("SELECT decision, owner, team, criticality, note, actions FROM triage WHERE scan_id = ? AND host = ?", sid, host)
    crit = {r["host"]: r["criticality"] for r in db.all("SELECT host, criticality FROM triage WHERE scan_id = ?", sid)}
    weights = _risk_weights(db)
    abh = {a["host"]: a for a in view.assets}
    risky = view.risky_ports_by_host()
    takeover = view.hosts_tagged("takeover")

    on_host = [f for f in view.open if host in open_hosts(f)]
    on_ids = {f["id"] for f in on_host}
    by_issue: dict[str, list[dict]] = {}
    for f in view.open:
        by_issue.setdefault(f["issue"], []).append(f)
    issues = []
    for key in dict.fromkeys(f["issue"] for f in on_host):
        members = by_issue[key]
        mine = [m for m in members if m["id"] in on_ids]
        first = min(mine, key=lambda m: (SEV_ORDER.get(m["severity"], 9), m["id"]))
        facts = member_facts(members)
        rk = _issue_risk(members, crit, abh, risky, takeover, weights)
        guide = refs.guidance_for(first["group"], first["area"], first["source_tool"])
        issues.append({
            "fid": first["id"], "title": first["group"], "area": first["area"], "tool": first["source_tool"],
            "severity": min((m["severity"] for m in mine), key=lambda s: SEV_ORDER.get(s, 9)),
            "risk": rk["score"], "risk_band": rk["band"], "risk_reasons": rk["reasons"],
            "cves": facts["cves"], "kev": facts["kev"], "epss": max((m["epss"] for m in members if m.get("epss") is not None), default=None),
            "cvss": facts["cvss"], "exploit": facts["exploit"], "confidence": first.get("confidence"),
            "first_seen": min((m["first_seen"] for m in mine if m.get("first_seen")), default=None),
            "regression": any(m.get("regression") for m in mine),
            "evidence": list(dict.fromkeys(str(m["evidence_ref"]) for m in mine if m.get("evidence_ref")))[:MAX_EVIDENCE],
            "attack": _attack(guide.get("attack") or []),
            "guidance": {k: guide.get(k, "") for k in ("what", "why", "fix")},
            "references": refs.finding_references(guide, cves=facts["cves"], kev=facts["kev"], epss=facts["epss"]),
            "other_hosts": sorted(affected_hosts(members) - {host}),
        })
    issues.sort(key=lambda i: (-i["risk"], SEV_ORDER.get(i["severity"], 9), i["title"]))

    counts: dict[str, int] = {}
    for i in issues:
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    kill_chain = refs.attack_coverage([{"group": f["group"], "area": f["area"], "source_tool": f["source_tool"]} for f in on_host])

    paths = [{"id": p["id"], "title": p["title"], "category": p["category"], "severity": p["severity"], "likelihood": p["likelihood"],
              "steps": [{"technique": s["technique"], "description": s["description"], "mitre": refs.mitre_links(s["mitre"])}
                        for s in p["steps"]],
              "recommendation": p["recommendation"], **refs.path_framing(p["category"], p["likelihood"])}
             for p in attackpaths.simulate(db, sid)["paths"] if host in p["nodes"]]

    sev_by_host = view.severity_by_host()
    co_hosted = [{"host": h, "counts": sev_by_host.get(h, {})}
                 for h in attackpaths.co_hosting_for(build_graph(db, sid), host)]   # shortcut: builds the graph again after simulate; share it if tickets get slow

    a = abh.get(host)
    asset = None if a is None else {
        "is_live": bool(a["is_live"]), "http_status": a["http_status"], "web_url": a["web_url"],
        "ips": json.loads(a["ips"] or "[]"), "ports": json.loads(a["ports"] or "[]"), "tech": json.loads(a["tech"] or "[]"),
        "cdn": bool(a["cdn"]), "third_party": bool(a["third_party"]), "in_cmdb": bool(a["in_cmdb"]),
    }
    return {
        "host": host,
        "scan": {"id": sid, "root_domain": view.scan["root_domain"], "finished_at": view.scan.get("finished_at")},
        "asset": asset,
        "triage": {**{k: (tri[k] if tri else None) for k in ("decision", "owner", "team", "criticality", "note")},
                   "actions": parse_choices(tri["actions"] if tri else None)},
        "counts": counts, "issues": issues[:MAX_ISSUES], "more_issues": max(len(issues) - MAX_ISSUES, 0),
        "kill_chain": kill_chain["tactics"], "paths": paths, "co_hosted": co_hosted,
    }
