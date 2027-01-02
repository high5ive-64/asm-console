"""A host's surroundings for the finding's Triage page: what the asset is, what it relies on and what relies on it.

Every line says how well it is known, so a guess is never mistaken for a fact:
  fact      a DNS, ASN or TLS record the scan read
  shared    shares infrastructure with it: the same server, certificate or attack path (shared fate, not a dependency)
  web       what its front page refers to, or which front pages refer to it (a reference, not a confirmed dependency)
  declared  recorded by a person, a CSV import or the ServiceNow CMDB (host_links)
Read-only: nothing here is stored or fetched.
"""
from __future__ import annotations

import ipaddress
import json

from ..db import DB
from ..domains import registrable_domain
from .serialise import _evidence_inputs, _host_evidence

WEB_PHRASE = {"redirect": "Redirects to", "script": "Loads scripts from", "style": "Loads styles from",
              "frame": "Embeds", "form": "Posts a form to", "mention": "Mentions"}
WEB_ORDER = tuple(WEB_PHRASE)
MAX_WEB = 12


def _line(kind: str, label: str, **extra) -> dict:
    return {"kind": kind, "label": label, **{k: v for k, v in extra.items() if v is not None}}


def _zone(dns: set, host: str, rtype: str) -> tuple[str | None, list[str]]:
    """The records of one type at the closest name above the host that has any (usually the zone apex)."""
    labels = host.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        vals = sorted({v.rstrip(".").lower() for h, t, v in dns if h == name and t == rtype})
        if vals:
            return name, vals
    return None, []


def _netblocks(db: DB, sid: str, ips: list[str]) -> list[str]:
    out: list[str] = []
    for r in db.all("SELECT host, title FROM findings WHERE scan_id = ? AND source_tool = 'asn'", sid):
        try:
            net = ipaddress.ip_network(r["host"], strict=False)
        except ValueError:
            continue
        for ip in ips:
            try:
                hit = ipaddress.ip_address(ip) in net
            except ValueError:
                continue
            if hit:
                who = r["title"].split("(", 1)[-1].rstrip(")") if "(" in r["title"] else ""
                out.append(f"{net}" + (f" ({who})" if who else ""))
                break
    return out


def _summary(a: dict | None, ev: dict | None, hosting: str) -> str:
    if a is None or ev is None:
        return "The scan collected no details about this host."
    kind = f"A live web host (HTTP {a['http_status']})" if a["is_live"] and a["http_status"] else (
        "A live host" if a["is_live"] else "A host that does not answer on the web")
    bits = [kind]
    if hosting:
        bits.append(f"on {hosting}")
    if ev["tech"]:
        bits.append("running " + ", ".join(ev["tech"][:3]))
    if ev["ports"]:
        bits.append(f"with {len(ev['ports'])} open port{'s' if len(ev['ports']) != 1 else ''}")
    return " ".join(bits) + "."


def build_context(db: DB, sid: str, host: str, view, *, co_hosted: list[dict], paths: list[dict], crown: set[str]) -> dict:
    a = next((x for x in view.assets if x["host"] == host), None)
    known = {x["host"] for x in view.assets}
    ev = _host_evidence(a, host, _evidence_inputs(db, sid)) if a else None
    ips = ev["ips"] if ev else []
    third = lambda t: registrable_domain(t) != registrable_domain(host)   # noqa: E731
    up: list[dict] = []
    down: list[dict] = []

    # ---- facts about the asset ------------------------------------------------------------------------------
    nets = _netblocks(db, sid, ips)
    hosting = " · ".join(x for x in ([ev["provider"]] if ev and ev["provider"] else []) + nets[:1] if x)
    facts: list[dict] = []
    if ev and a:
        if ips:
            facts.append({"label": "Address", "value": ", ".join(ips[:4]) + (f" · PTR {ev['ptr'][0]}" if ev["ptr"] else "")})
        if hosting:
            facts.append({"label": "Hosting", "value": hosting + (" · fronted by a CDN or WAF" if a["cdn"] else " · no CDN or WAF seen")})
        if ev["ports"]:
            facts.append({"label": "Services", "value": ", ".join(str(p) for p in ev["ports"][:12])})
        if ev["tech"]:
            facts.append({"label": "Technology", "value": " · ".join(ev["tech"][:6])})
        if ev["tls"]:
            t = ev["tls"]
            facts.append({"label": "TLS", "value": " · ".join(x for x in (
                f"issued by {t['issuer']}" if t["issuer"] else None, f"expires {str(t['expires'])[:10]}" if t["expires"] else None,
                f"{len(t['san'])} names on the certificate" if t["san"] else None, ", ".join(t["flags"]) or None) if x)})
        found = json.loads(a.get("found_by") or "[]")
        if found or a.get("first_seen"):
            facts.append({"label": "Found by", "value": ", ".join(found) + (f"{' · ' if found else ''}first seen {a['first_seen']}" if a.get("first_seen") else "")})

    # ---- upstream: what it relies on ------------------------------------------------------------------------
    if ev:
        if ev["cname"]:
            tgt = ev["cname"][0].rstrip(".")
            up.append(_line("fact", f"DNS: CNAME to {tgt}" + (f", resolving to {ips[0]}" if ips else ""), host=tgt if tgt in known else None))
        elif ips:
            up.append(_line("fact", f"DNS: A {', '.join(ips[:3])}, no CNAME"))
        zone, ns = _zone(view.dns, host, "NS")
        if ns:
            up.append(_line("fact", f"Name servers for {zone}: {', '.join(ns[:4])}"))
        mx = sorted({v.rstrip(".").lower() for h, t, v in view.dns if h == host and t == "MX"})
        if mx:
            up.append(_line("fact", f"Mail handled by {', '.join(mx[:3])}"))
        if hosting:
            up.append(_line("fact", f"Hosting: {hosting}"))
        if ev["tls"] and ev["tls"]["issuer"]:
            up.append(_line("fact", f"Certificate issued by {ev['tls']['issuer']}"))
    refs = db.all("SELECT kind, target FROM web_refs WHERE scan_id = ? AND host = ?", sid, host)
    for r in sorted(refs, key=lambda r: (WEB_ORDER.index(r["kind"]) if r["kind"] in WEB_ORDER else 9, r["target"]))[:MAX_WEB]:
        up.append(_line("web", f"{WEB_PHRASE.get(r['kind'], r['kind'])} {r['target']}", host=r["target"] if r["target"] in known else None,
                        target=r["target"], third_party=third(r["target"])))
    for r in db.all("SELECT relation, target, note, source FROM host_links WHERE host = ? ORDER BY relation, target", host):
        (up if r["relation"] == "depends_on" else down).append(
            _line("declared", f"{'Depends on' if r['relation'] == 'depends_on' else 'Used by'} {r['target']}",
                  target=r["target"], rel=r["relation"], note=r["note"], source=r["source"], host=r["target"] if r["target"] in known else None))

    # ---- downstream: what relies on it or shares its fate ---------------------------------------------------
    for h, t, v in sorted(view.dns):
        if t == "CNAME" and v.rstrip(".").lower() == host:
            down.append(_line("fact", f"{h} has a CNAME pointing to it", host=h if h in known else None))
    for c in co_hosted[:12]:
        down.append(_line("shared", f"Same server: {c['host']}", host=c["host"], crown=True if c["host"] in crown else None))
    cn = json.loads(a["tls"] or "{}").get("subject_cn") if a else None
    if cn:
        for o in view.assets:
            if o["host"] != host and json.loads(o["tls"] or "{}").get("subject_cn") == cn:
                down.append(_line("shared", f"Same certificate ({cn}): {o['host']}", host=o["host"]))
    for p in paths[:5]:
        down.append(_line("shared", f"On the attack path: {p['title']}", path=p["id"]))
    for r in db.all("SELECT host, GROUP_CONCAT(DISTINCT kind) AS kinds FROM web_refs WHERE scan_id = ? AND target = ? AND host != ? "
                    "GROUP BY host ORDER BY host LIMIT ?", sid, host, host, MAX_WEB):
        down.append(_line("web", f"Referenced by {r['host']} ({r['kinds'].replace(',', ', ')})", host=r["host"] if r["host"] in known else None))

    tech = view.stages.get("tech")
    return {"summary": _summary(a, ev, hosting), "facts": facts, "upstream": up, "downstream": down,
            # whether the front-page request that web references come from ran for this scan, so an empty list reads right
            "web_checked": bool(tech and tech["status"] == "done")}
