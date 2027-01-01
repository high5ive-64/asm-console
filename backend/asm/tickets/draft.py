"""The ticket draft for one host (#169): Description, Triage and Remediation, in the Markdown subset compose.py renders.

Input is `scan_view.build_ticket_context`; nothing here touches the database. The operator sees these sections in
the preview, may edit them, and Create sends what they approved. Scan-derived values are escaped (compose.esc/code).
"""
from __future__ import annotations

from ..findings import exposes_secret
from ..scan_view import COPY_REMAINS, TAKEDOWN, TRIAGE_DECISIONS
from .compose import code, esc

SEVERITIES = ("critical", "high", "medium", "low", "info")
CRITICALITY = {"crown_jewel": "crown jewel", "standard": "standard", "low": "low"}
# the current answers, then the wording kept for "investigating" and the answers of old scans
DECISION = {**TRIAGE_DECISIONS, "investigating": "under investigation", "known": "known (expected)",
            "unknown": "unknown", "third_party": "third party", "decommission": "to decommission", "ignore": "ignored"}
FALLBACK_FIX = "Review the evidence, then remove the exposure, restrict access to it, or patch it; re-scan to confirm."


def summary_of(counts: dict) -> str:
    return ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts.get(s)) or "no open findings"


def title_of(ctx: dict) -> str:
    return f"[Outsider ASM] {ctx['host']} — {summary_of(ctx['counts'])}"


def _link(label: str, url: str) -> str:
    return f"[{esc(label)}]({url})" if url else esc(label)


def _techniques(attack: list[dict]) -> str:
    return ", ".join(_link(f"{t['id']} {t['name']}".strip(), t["url"]) + (f" ({esc(t['tactic_name'])})" if t.get("tactic_name") else "")
                     for t in attack)


def description(ctx: dict) -> str:
    host, scan, a = ctx["host"], ctx["scan"], ctx["asset"]
    n = sum(ctx["counts"].values())
    when = f", {scan['finished_at'][:10]}" if scan.get("finished_at") else ""
    out = ["## Description", "",
           f"**{esc(host)}** is on the external attack surface of {esc(scan['root_domain'])} "
           f"(Outsider ASM scan {code(scan['id'])}{when}). It has {n} open issue{'s' if n != 1 else ''}: {summary_of(ctx['counts'])}."]
    if a:
        facts = ["live" if a["is_live"] else "not answering on the web"]
        if a.get("http_status"):
            facts.append(f"HTTP {a['http_status']}")
        if a.get("web_url"):
            facts.append(code(a["web_url"]))
        if a.get("cdn"):
            facts.append("behind a CDN")
        if a.get("third_party"):
            facts.append("hosted by a third party")
        out += ["", "**Exposure:** " + ", ".join(facts) + "."]
        if a.get("ips"):
            out.append("**Addresses:** " + ", ".join(code(ip) for ip in a["ips"][:8]))
        ports = [str(p.get("port", p) if isinstance(p, dict) else p) for p in a.get("ports") or []]
        if ports:
            out.append("**Open ports:** " + ", ".join(code(p) for p in ports[:20]))
        if a.get("tech"):
            out.append("**Technology:** " + ", ".join(esc(t) for t in a["tech"][:12]))
    out += ["", "### Findings"]
    if not ctx["issues"]:
        out += ["", "No open findings on this host."]
    for i, f in enumerate(ctx["issues"], 1):
        across = " across every host it's on" if f["other_hosts"] else ""
        out += ["", f"**{i}. {esc(f['title'])}**", f"- Severity: {f['severity']}; risk {f['risk']} ({f['risk_band']}){across}"
                + (" — " + esc("; ".join(f["risk_reasons"][:4])) if f.get("risk_reasons") else "")]
        if f["cves"]:
            signals = [s for s in ("on CISA KEV" if f["kev"] else "",
                                   f"EPSS {f['epss']:.2f}" if f.get("epss") is not None else "",
                                   f"CVSS {f['cvss']}" if f.get("cvss") is not None else "") if s]
            out.append("- CVEs: " + ", ".join(_link(c, f"https://nvd.nist.gov/vuln/detail/{c}") for c in f["cves"][:10])
                       + (f" ({', '.join(signals)})" if signals else ""))
        if f.get("confidence"):
            out.append(f"- Version match: {esc(f['confidence'])}")
        if f.get("attack"):
            out.append("- ATT&CK: " + _techniques(f["attack"]))
        seen = [f"first seen {f['first_seen'][:10]}"] if f.get("first_seen") else []
        if f.get("regression"):
            seen.append("back after being resolved (regression)")
        if seen:
            out.append("- " + "; ".join(seen).capitalize())
        if f["evidence"]:
            out.append("- Evidence: " + ", ".join(code(e[:200]) for e in f["evidence"]))
        if f["other_hosts"]:
            more = len(f["other_hosts"]) - 8
            out.append("- Also on: " + ", ".join(esc(h) for h in f["other_hosts"][:8]) + (f" and {more} more" if more > 0 else ""))
    if ctx.get("more_issues"):
        out += ["", f"...and {ctx['more_issues']} lower-risk issues, listed in the console."]
    return "\n".join(out)


def triage(ctx: dict) -> str:
    t = ctx["triage"]
    out = ["## Triage", "",
           f"- Decision: {DECISION.get(t.get('decision') or '', 'not decided yet')}",
           f"- Owner: {esc(t['owner']) if t.get('owner') else 'not assigned'}",
           f"- Team: {esc(t['team']) if t.get('team') else 'not assigned'}",
           f"- Business criticality: {CRITICALITY.get(t.get('criticality') or 'standard', 'standard')}"]
    if t.get("note"):
        out.append(f"- Triage note: {esc(t['note'])}")
    if ctx["kill_chain"]:
        out += ["", "### Kill chain (MITRE ATT&CK)", ""]
        for k in ctx["kill_chain"]:
            techs = ", ".join(_link(f"{x['id']} {x['name']}", x["url"]) + (f" ×{x['count']}" if x["count"] > 1 else "")
                              for x in k["techniques"])
            out.append(f"1. {_link(k['name'], k['url'])} ({k['id']}): {techs}")
    if ctx["paths"]:
        out += ["", "### Attack paths through this host"]
        for p in ctx["paths"]:
            out += ["", f"**{esc(p['title'])}** — attack type: {p['category']}; {p['severity']} severity, {p['likelihood']}"]
            if p.get("precondition"):
                out.append(f"Precondition: {p['precondition']}")
            out.append("")
            for s in p["steps"]:
                ids = ", ".join(_link(m["id"], m["url"]) for m in s["mitre"])
                out.append(f"1. {esc(s['technique'])}: {esc(s['description'])}" + (f" ({ids})" if ids else ""))
            if p.get("impact"):
                out += ["", f"Impact: {p['impact']}"]
    if ctx["co_hosted"]:
        out += ["", "### Hosts sharing its servers", ""]
        for c in ctx["co_hosted"][:15]:
            out.append(f"- {esc(c['host'])}" + (f" ({summary_of(c['counts'])})" if c["counts"] else ""))
    return "\n".join(out)


def remediation(ctx: dict) -> str:
    gone = ctx["triage"].get("decision") == "should_not_exist"      # taken down, not patched (#564): the same steps as the brief's, work.owner_actions
    out = ["## Remediation"] + ([] if gone else ["", "Recommended next steps, highest risk first."])
    steps: dict[str, list[dict]] = {}          # issues sharing one fix are one step (e.g. several missing headers)
    for f in ctx["issues"]:
        if gone and not exposes_secret(f["tool"], f["title"]):
            continue
        steps.setdefault(f["guidance"].get("fix") or f"#{f['fid']}", []).append(f)
    choice = ctx["triage"].get("actions") or {}
    off = set(choice.get("off") or [])             # fixes the person ticked off on the Triage page (same text as owner_actions)
    n = 0
    if gone and TAKEDOWN not in off:
        n = 1
        out += ["", f"### 1. {TAKEDOWN}", "", "This host shouldn't exist, so take it down."]
    for group in steps.values():
        g, top = group[0]["guidance"], group[0]
        if (g.get("fix") or f"Review and fix: {top['title']}") in off:
            continue
        n += 1
        titles = "; ".join(esc(f["title"]) for f in group)
        out += ["", f"### {n}. {titles} ({top['severity']}, risk {top['risk']})", "", g.get("fix") or FALLBACK_FIX]
        if g.get("why"):
            out += ["", f"Why it matters: {g['why']}"]
        refs = list({r["url"]: r for f in group for r in f["references"]}.values())
        if refs:
            out += ["", "References:", ""] + [f"- {_link(r['label'], r['url'])}" for r in refs[:12]]
    if gone and ctx["issues"]:
        out += ["", COPY_REMAINS]
    if choice.get("extra"):
        out += ["", "### Additional actions from the team", ""] + [f"- {esc(t)}" for t in choice["extra"]]
    recs = [] if gone else [p for p in ctx["paths"] if p.get("recommendation")]
    if recs:
        out += ["", "### Break the attack paths", ""] + [f"- {esc(p['title'])}: {p['recommendation']}" for p in recs]
    out += ["", "### Verify", "",
            "- Re-scan after the fix to confirm the exposure has gone.",
            "- Closing this ticket marks these findings resolved in Outsider ASM; reopening it puts them back."]
    return "\n".join(out)


def build(ctx: dict) -> dict:
    """Title, one-line summary and the three editable sections."""
    return {"title": title_of(ctx), "summary": summary_of(ctx["counts"]),
            "sections": {"description": description(ctx), "triage": triage(ctx), "remediation": remediation(ctx)}}


def notes_block(notes: str, links: list[dict]) -> str:
    """The operator's own notes and links, as typed (their @mentions are theirs to make); links must be http(s)."""
    out = [notes.strip()] if notes and notes.strip() else []
    items = [f"- {_link(l.get('label') or l['url'], l['url'])}" for l in links if str(l.get("url", "")).startswith(("http://", "https://"))]
    if items:
        out += (["", "Links:", ""] if out else ["Links:", ""]) + items
    return "\n".join(out)


def document(sections: dict, notes: str = "", links: list[dict] | None = None) -> str:
    """The whole ticket body: the three sections, then the operator's notes and links."""
    parts = [sections.get(k, "").strip() for k in ("description", "triage", "remediation")]
    extra = notes_block(notes, links or [])
    if extra:
        parts.append("## Notes\n\n" + extra)
    parts.append("Opened from Outsider ASM.")
    return "\n\n".join(p for p in parts if p)
