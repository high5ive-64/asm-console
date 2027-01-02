"""ScanView: every fact derived from one scan's rows, computed once. The overview (RAG verdict, reasons, metric values,
top risks) and what changed since an earlier scan.
"""
from __future__ import annotations

from .. import findings as fmod
from ..db import DB
from ..surface import MANAGEMENT_PORTS, is_agent_surface
import json
from .work import fixed_text
from .age import HOST_CHECKS, NOT_CHECKED, checked, departed, unanswered, earlier_findings, hosted_unvisited, look_back, stage_results, fixed_between, gone_since, is_latest, unchecked_hosts, previous_scan, why_not_checked, scan_row, ticketed_hosts, unvisited, with_tickets
from .grouping import SEV_ORDER, VCONF_ORDER, _SEV_MED_UP, aligned_keys, finding_keys, _tech_display, _tech_name, build_issues, group_title, issue_key, tags_for


TURNED_OFF = "turned off in options"          # the reason scan_run/run.py stores for a stage nobody ticked
# opens exactly the hosts unknown_hosts counts: those under investigation too, which decision=undecided leaves out
UNKNOWN_HOSTS_LINK = {"tab": "triage", "filter": {"stage": "identify", "hide_cmdb": True}}
KNOWN_DECISIONS = {"ours_unrecorded", "third_party_ours", "not_ours", "should_not_exist"}

from ..stages import SOURCE_DEFS, STAGES, StageDef  # noqa: E402  (the coverage card's sources come from the stage registry)


class ScanView:
    """A scan's rows, read once, and everything derived from them. Build with ScanView.load(db, sid)."""

    def __init__(self, scan: dict, stages: dict, findings: list[dict], assets: list[dict], triage: dict,
                 in_scope: set, dns: set, joined: dict | None = None, ticketed: set | None = None, unchecked: set | None = None):
        self.scan = scan
        self.stages = stages                  # stage_key -> {status, summary}
        self.findings = findings              # every finding, closed ones included, facts decoded
        for f in findings:
            f["tags"] = tags_for(f)
            f["issue"] = issue_key(f)
            f["group"] = group_title(f["title"])
        self.open = [f for f in findings if f["status"] not in fmod.CLOSED_STATUSES]
        self.assets = assets
        self.triage = triage
        self.in_scope = in_scope
        self.dns = dns                        # {(host, rtype, value)}
        self.joined = joined or {}            # finding id -> when its newest host was first seen with it
        self.ticketed = ticketed or set()     # hosts with a ticket that is still open
        self.unchecked = unchecked            # hosts with an earlier finding this scan didn\'t check; None: not the latest scan
        self._overview: dict | None = None
        self._issues: list[dict] | None = None
        self.lookups_failed = 0               # included names whose DNS lookup failed at discovery

    @classmethod
    def load(cls, db: DB, sid: str) -> ScanView | None:
        scan = scan_row(db, sid)
        if not scan:
            return None
        stages = {r["stage_key"]: dict(r) for r in db.all("SELECT stage_key, status, summary FROM stages WHERE scan_id = ?", sid)}
        assets = [dict(r) for r in db.all("SELECT * FROM assets WHERE scan_id = ?", sid)]
        triage = {r["host"]: r["decision"] for r in db.all("SELECT host, decision FROM triage WHERE scan_id = ?", sid)}
        in_scope = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ? AND kind IN ('root','subdomain') "
                                               "AND decision = 'included' AND value NOT LIKE '*.%'", sid)}
        in_scope.add(scan["root_domain"])
        dns = {(r["host"], r["rtype"], r["value"]) for r in db.all("SELECT host, rtype, value FROM dns_records WHERE scan_id = ?", sid)}
        joined = {r["id"]: r["at"] for r in db.all("SELECT f.id, max(coalesce(fh.first_seen, f.first_seen)) AS at FROM findings f "
                                                   "JOIN finding_hosts fh ON fh.finding_id = f.id WHERE f.scan_id = ? GROUP BY f.id", sid)}
        findings = with_tickets(db, sid)
        # None: a later scan exists, so this one can't say what is left to do on a host
        unchecked = None
        if is_latest(db, scan):
            has_ticket = db.one("SELECT 1 FROM triage t JOIN scans s ON s.id = t.scan_id WHERE s.root_domain = ? AND t.ticket != '' AND COALESCE(t.ticket_state, '') != 'closed'", scan["root_domain"])
            unchecked = unchecked_hosts(db, scan, stage_results(stages), findings) if has_ticket else set()
        view = cls(dict(scan), stages, findings, assets, triage, in_scope, dns, joined, ticketed_hosts(db, sid), unchecked)
        view.lookups_failed = len(db.all("SELECT 1 FROM scope_items WHERE scan_id = ? AND kind = 'subdomain' AND decision = 'included' AND grp = 'no_dns' "
                                     "AND reasons LIKE '%\"DNS lookup failed\"%'", sid))
        return view

    @property
    def issues(self) -> list[dict]:
        if self._issues is None:
            self._issues = build_issues(self.open)
        return self._issues

    @property
    def overview(self) -> dict:
        """Headline RAG with its reasons, the metric values, and top risks. False positives don't count."""
        if self._overview is None:
            self._overview = _overview(self)
        return self._overview

    def tagged(self, tag: str) -> list[dict]:
        return [f for f in self.open if tag in f["tags"]]

    def hosts_tagged(self, tag: str) -> set[str]:
        return {h for f in self.tagged(tag) for h in fmod.open_hosts(f)}

    def severity_by_host(self) -> dict[str, dict[str, int]]:
        """host -> {severity: open findings on it}; a finding on several hosts counts on each, except the hosts
        already resolved within it (#139)."""
        out: dict[str, dict[str, int]] = {}
        for f in self.open:
            for h in fmod.open_hosts(f):
                d = out.setdefault(h, {})
                d[f["severity"]] = d.get(f["severity"], 0) + 1
        return out

    def risky_ports_by_host(self) -> dict[str, set[int]]:
        """host -> ports behind its open risky-service findings (evidence is "ip:port")."""
        out: dict[str, set[int]] = {}
        for f in self.tagged("risky_service"):
            port = str(f["evidence_ref"] or "").rsplit(":", 1)[-1]
            if port.isdigit():
                for h in fmod.open_hosts(f):
                    out.setdefault(h, set()).add(int(port))
        return out

    def changes(self, other: ScanView, between: dict | None = None, past: list[dict] | None = None) -> dict:
        """What changed since `other` (an earlier scan). between: fixed_between() them, when there can be scans in between.
        past: look_back(), for the findings that scan couldn't check either."""
        return _changes(self, other, between, past)

    def headline(self, prev: ScanView | None) -> dict:
        """The overview plus its metric cards, each with a trend against `prev`, and which scan that was."""
        cur = self.overview
        pv = prev.overview if prev else None
        cards = []
        for key, label, better, link in CARDS:
            v = cur["values"][key]
            p = pv["values"][key] if pv else None
            trend = None
            if p is not None and p != v:
                trend = "better" if (better == "lower" and v < p) else "worse" if better == "lower" else "changed"
            cards.append({"key": key, "label": label, "value": v, "previous": p, "trend": trend, "link": link})
        return {**cur, "cards": cards,
                "previous": {"id": prev.scan["id"], "rag": pv["rag"], "finished_at": prev.scan["finished_at"]} if prev and pv else None}

    def issue_of(self, fid: int) -> tuple[dict, list[dict]] | None:
        """A finding and the open findings in its issue; itself alone once it is closed, so its own hosts show (#416)."""
        row = next((f for f in self.findings if f["id"] == int(fid)), None)
        if row is None:
            return None
        members = [row] if row["status"] in fmod.CLOSED_STATUSES else [f for f in self.open if f["issue"] == row["issue"]]
        return row, members


def load_with_previous(db: DB, sid: str, against: str | None = None) -> tuple[ScanView | None, ScanView | None]:
    """A scan's view and the view of the scan to compare it with (`against`, else the previous scan of the target)."""
    view = ScanView.load(db, sid)
    if view is None:
        return None, None
    prev_id = against or previous_scan(db, view.scan)
    return view, (ScanView.load(db, prev_id) if prev_id else None)


def code_secrets_gap(ran: bool, summary: dict) -> str | None:
    if not ran:
        return "leaked secrets in public GitHub repositories (opt-in)"
    return "all of the organisation's GitHub repositories (the leaked-secrets scan is incomplete)" if summary.get("incomplete") else None


def why_missing(row) -> str | None:
    """Why the coverage card can't tick a source (its stage row, or None), or None when it was collected."""
    if row is None:
        return "not part of this scan"
    summary, status = json.loads(row["summary"] or "{}"), row["status"]
    if status == "done":
        return None if summary.get("ct", 1) else "crt.sh didn't answer"
    if status == "failed":
        return "failed"
    if status != "skipped":
        return "didn't finish"
    reason = summary.get("reason")
    return "turned off for this scan" if reason == TURNED_OFF else f"skipped: {reason}" if reason else "skipped"


# A scan with one of these statuses will do no more: a stage it has no record of never ran.
FINISHED = ("completed", "completed_with_errors", "cancelled", "failed", "interrupted")


def unrecorded(stage: StageDef, finished: bool) -> tuple[str, dict]:
    """(status, summary) of a stage this scan has no record of: still to come, or added to the app after it finished."""
    if not finished:
        return "pending", {}
    # an off-by-default stage added later wasn't chosen for this scan: "turned off", not offered as new
    return ("not_run", {"reason": "added after this scan ran"}) if stage.default else ("skipped", {"reason": TURNED_OFF})


def didnt_run(status: str, stages: dict) -> list[dict]:
    """The stages that never looked, with why: the ones the Run step counts as "didn't run". Says nothing of the rating."""
    out = []
    for s in STAGES:
        row = stages.get(s.key)
        if row is None:
            st, summary = unrecorded(s, status in FINISHED)
            row = {"status": st, "summary": json.dumps(summary)}
        if row["status"] in ("skipped", "not_run"):
            out.append({"title": s.title, "why": "added to the app since this scan" if row["status"] == "not_run" else why_missing(row)})
    return out


def coverage_gaps(stages: dict) -> list[str]:
    """What the scan couldn't collect for want of a key, an export, a container or a BBOT module, or because of a limit. Fixed wording: these go in reports."""
    summaries = {k: json.loads(r["summary"] or "{}") for k, r in stages.items()}

    def not_set_up(key: str) -> bool:             # these stages skip themselves for no other reason
        return key in stages and stages[key]["status"] == "skipped" and summaries[key].get("reason") not in (None, TURNED_OFF)
    no_key = {name for s in summaries.values() for name in s.get("no_key", [])}
    if not_set_up("feeds"):
        no_key |= {"LeakIX", "Netlas"}
    if summaries.get("hibp", {}).get("sources") == ["XposedOrNot"]:
        no_key.add("XposedOrNot domain key or HIBP")
    no_certs = summaries.get("new_certs", {}).get("not_checked", 0)
    unread = summaries.get("registration", {}).get("not_checked", 0)
    silent = [(what, unit, len(summaries.get(key, {}).get("no_answer", []))) for key, what, unit in
              (("agent_probe", "AI-agent", "host"), ("service_auth", "data-service", "port"))]
    unheard = len({h for k in HOST_CHECKS for h in summaries.get(k, {}).get("no_answer", [])})
    dropped = {m for s in summaries.values() for m in s.get("modules_dropped", [])}
    limited = [w for k, s in summaries.items() if stages[k]["status"] != "skipped" for w in s.get("over_limit", [])]     # a declined stage checked nothing
    return [*([f"{', '.join(sorted(no_key))} (skipped: no key)"] if no_key else []),
            *(["cloud inventory (skipped: no cloud keys or export)"] if not_set_up("cloudlist") else []),
            *(["SpiderFoot (skipped: its container wasn't reachable)"] if not_set_up("spiderfoot") else []),
            *(["published attacker addresses (the lists shipped with this version have expired)"]
              if "expired" in summaries.get("attacker_ips", {}).get("reason", "") else []),
            *(["new certificates (crt.sh didn't answer)"] if summaries.get("new_certs", {}).get("reason", "").startswith("crt.sh") else []),
            *([f"new certificates for {no_certs} root domain{'s' if no_certs != 1 else ''} (crt.sh didn't answer in time)"] if no_certs else []),
            *(f"the {what} check of {n} {unit}{'s' if n != 1 else ''} (no answer, or not asked)" for what, unit, n in silent if n),
            *([f"the TLS and web checks of {unheard} host{'s' if unheard != 1 else ''} (no answer, or not asked)"] if unheard else []),
            *(["the expiry dates of domain registrations (no registry gave one)"] if summaries.get("registration", {}).get("reason", "").startswith("no registry gave") else []),
            *([f"the expiry date{'s' if unread != 1 else ''} of {unread} domain registration{'s' if unread != 1 else ''} ({'their registries' if unread != 1 else 'its registry'} gave none)"] if unread else []),
            *([f"checks by BBOT modules that didn't load: {', '.join(sorted(dropped))}"] if dropped else []),
            *(["what a BBOT pass that broke off didn't reach"] if any(s.get("partial_passes") for s in summaries.values()) else []),
            *([f"what this scan's limits left out: {', '.join(limited)}"] if limited else [])]


def compute_overview(db: DB, sid: str) -> dict:
    view = ScanView.load(db, sid)
    if view is None:
        raise LookupError("scan not found")
    return view.overview


def _overview(v: ScanView) -> dict:
    scan, stages, f, assets, triage, in_scope = v.scan, v.stages, v.open, v.assets, v.triage, v.in_scope
    summ = lambda k: json.loads(stages[k]["summary"] or "{}") if k in stages else {}
    ran = lambda k: k in stages and stages[k]["status"] == "done"

    def count(tag) -> int:
        return len(v.tagged(tag))

    takeover = len(v.hosts_tagged("takeover"))      # one per host across tools
    kev = len({c for x in v.tagged("kev") for c in x["cves"]})                   # distinct CVEs
    epss = count("likely_exploited")
    spf_broken = count("spf_broken")
    live_lookalikes = count("live_lookalike")
    leaks = count("leak")
    risky = count("risky_service")
    expired = count("cert_expired")
    expiring = count("cert_expiring")
    zap_high = count("zap_high")
    zap_med = count("zap_medium")
    dmarc = len(v.hosts_tagged("dmarc_weak"))
    unknown_hosts = [a["host"] for a in assets if a["host"] in in_scope and not a["in_cmdb"] and triage.get(a["host"]) not in KNOWN_DECISIONS]
    own_ips = {ip for a in assets if not a["cdn"] and not a["third_party"] for ip in json.loads(a["ips"])}
    open_ports = summ("ports").get("open_ports", 0) + summ("cloud").get("open_ports", 0)
    lookalike_mx = count("lookalike_mx")
    regressions = count("regression")
    sev = {s: sum(1 for x in f if x["severity"] == s) for s in SEV_ORDER}
    vuln_matrix = {c: {s: 0 for s in SEV_ORDER} for c in VCONF_ORDER}
    for x in f:
        vc = x["confidence"]
        if vc and x["area"] == "vulns":      # the card and its list are of CVEs (#563)
            vuln_matrix[vc][x["severity"]] += 1
    vuln_act_now = vuln_matrix["confirmed"]["critical"] + vuln_matrix["confirmed"]["high"]
    # AI-agent / MCP surface: live hosts whose name marks them as agent, MCP, model or digital-twin infrastructure
    agent_hosts = sorted({a["host"] for a in assets if a["is_live"] and is_agent_surface(a["host"])})
    # from the findings, not the stage's summary: a stage that fails after saving them has no counts in it (#376)
    netblocks = [x["title"] for x in v.findings if x["source_tool"] == "asn"]
    own_netblocks, all_netblocks = sum(t.startswith("Netblock worth checking") for t in netblocks), len(netblocks)
    # deduped technology breakdown (BBOT double-counts by case: Amazon/amazon, HSTS/hsts)
    tech_counter: dict[str, dict] = {}        # case-insensitive name -> {name, count}
    for a in assets:
        seen: set[str] = set()
        for t in json.loads(a["tech"] or "[]"):
            name = _tech_name(t)
            key = name.lower()
            if not name or key in seen:
                continue
            seen.add(key)
            e = tech_counter.setdefault(key, {"name": name, "count": 0})
            e["count"] += 1
            if name != e["name"] and any(c.isupper() for c in name) and not any(c.isupper() for c in e["name"]):
                e["name"] = name                  # prefer a properly-cased variant
    tech_top = sorted(tech_counter.values(), key=lambda e: (-e["count"], e["name"].lower()))

    F = lambda **kw: {"tab": "findings", "filter": kw}
    reasons = []
    # changing a rule, its tag or p0_floor? Home keeps a copy of each rating, so add a migration that clears overview_cache (see 034)
    rules = []          # every rule, fired or clear: the "why this rating" view shows what was checked, not just what tripped
    def reason(level, n, text, link, label):
        rules.append({"level": level, "count": n, "label": label, "text": text if n else None, "link": link})
        if n:
            reasons.append({"level": level, "count": n, "text": text, "link": link})
    reason("red", risky, f"{risky} risky service{'s' if risky != 1 else ''} exposed (RDP, databases, SSH…)", F(tag="risky_service"), "Risky services exposed (RDP, databases, SSH…)")
    critical = count("always_critical")
    reason("red", critical, f"{critical} finding{'s' if critical != 1 else ''} that always score{'s' if critical == 1 else ''} critical (such as an exposed secret, "
           "an open data service or a known-exploited CVE on a version seen running)", F(tag="always_critical"), "Findings that always score critical (exposed secrets, open data services, known-exploited versions)")
    reason("red", takeover, f"{takeover} dangling DNS record{'s' if takeover != 1 else ''} (possible subdomain takeover)", F(tag="takeover"), "Dangling DNS records (possible subdomain takeover)")
    reason("red", leaks, f"{leaks} high-severity leak{'s' if leaks != 1 else ''} reported by LeakIX / SpiderFoot", F(tag="leak"), "High-severity leaks (LeakIX / SpiderFoot)")
    reason("red", expired, f"{expired} expired certificate{'s' if expired != 1 else ''}", F(tag="cert_expired"), "Expired certificates")
    lapsed, lapsing = count("domain_expired"), count("domain_expiring")
    reason("red", lapsed, f"{lapsed} domain registration{'s' if lapsed != 1 else ''} expired", F(tag="domain_expired"), "Expired domain registrations")
    reason("red", zap_high, f"{zap_high} high-risk web alert{'s' if zap_high != 1 else ''} from ZAP", F(tag="zap_high"), "High-risk web alerts (ZAP)")
    reason("amber", regressions, f"{regressions} regression{'s' if regressions != 1 else ''}: resolved before, found again",
           F(tag="regression"), "Regressions (resolved before, found again)")
    reason("amber", len(unknown_hosts), f"{len(unknown_hosts)} host{'s' if len(unknown_hosts) != 1 else ''} not in the CMDB and not yet triaged",
           UNKNOWN_HOSTS_LINK, "Hosts not in the CMDB and not yet triaged")
    reason("amber", kev, f"{kev} known-exploited CVE{'s' if kev != 1 else ''} (CISA KEV) matched to your service versions: verify",
           F(tag="kev"), "Known-exploited CVEs (CISA KEV) matched to service versions")
    listed = count("attacker_list")
    reason("amber", listed, f"{listed} of your IP addresses {'is' if listed == 1 else 'are'} on a published attacker list: check who holds {'it' if listed == 1 else 'them'}",
           F(tag="attacker_list"), "IP addresses on a published attacker list")
    admin = len(v.hosts_tagged("admin_page"))
    reason("amber", admin, f"{admin} host{'s' if admin != 1 else ''} with an admin sign-in page reachable from the internet", F(tag="admin_page"), "Hosts with an admin sign-in page reachable from the internet")
    js = len(v.hosts_tagged("js_key"))
    reason("amber", js, f"{js} site{'s' if js != 1 else ''} with a key or identity pool in public code: check and rotate", F(tag="js_key"), "Sites with a key or identity pool in public code")
    reason("amber", spf_broken, f"{spf_broken} domain{'s' if spf_broken != 1 else ''} with SPF over the 10-lookup limit", F(tag="spf_broken"), "Domains with SPF over the 10-lookup limit")
    reason("amber", live_lookalikes, f"{live_lookalikes} lookalike domain{'s' if live_lookalikes != 1 else ''} with live pages (phishing risk)",
           F(tag="live_lookalike"), "Lookalike domains with live pages")
    reason("amber", dmarc, f"{dmarc} domain{'s' if dmarc != 1 else ''} without DMARC reject", F(tag="dmarc_weak"), "Domains without DMARC reject")
    reason("amber", zap_med, f"{zap_med} medium web alerts from ZAP", F(tag="zap_medium"), "Medium web alerts (ZAP)")
    reason("amber", expiring, f"{expiring} certificate{'s' if expiring != 1 else ''} expiring within 30 days", F(tag="cert_expiring"), "Certificates expiring within 30 days")
    reason("amber", lapsing, f"{lapsing} domain registration{'s' if lapsing != 1 else ''} expiring within 30 days", F(tag="domain_expiring"), "Domain registrations expiring within 30 days")
    reason("amber", len(agent_hosts), f"{len(agent_hosts)} AI-agent / MCP host{'s' if len(agent_hosts) != 1 else ''} exposed (review auth and rate limits)",
           {"tab": "assets", "filter": {"tag": "agent"}}, "AI-agent / MCP hosts exposed")
    rag = "red" if any(r["level"] == "red" for r in reasons) else "amber" if reasons else "green"
    # what closing the rules that set the rating would change: red goes to amber (or green), amber to green
    top_level = "red" if rag == "red" else "amber"
    setting = [r for r in reasons if r["level"] == top_level]
    below = "amber" if rag == "red" and any(r["level"] == "amber" for r in reasons) else "green"
    what_if = {"level": top_level, "rules": len(setting), "findings": sum(r["count"] for r in setting), "becomes": below} if rag != "green" else None
    not_collected = []
    if not ran("hibp"):
        not_collected.append("breach exposure (XposedOrNot / HIBP)")
    if not ran("buckets"):
        not_collected.append("public cloud storage buckets")
    if gap := code_secrets_gap(ran("code_secrets"), summ("code_secrets")):
        not_collected.append(gap)
    not_collected += coverage_gaps(stages)
    if v.lookups_failed:
        not_collected.append(f"web checks of {v.lookups_failed} name{'s' if v.lookups_failed > 1 else ''} (DNS lookup failed, so DNS checks only)")

    values = {
        "hosts_in_scope": len(in_scope),
        "live_web_hosts": sum(1 for a in assets if a["is_live"]),
        "unknown_hosts": len(unknown_hosts),
        "takeover_risks": takeover,
        "risky_services": risky,
        "open_ports": open_ports,
        "own_public_ips": len(own_ips),
        "high_findings": sev["critical"] + sev["high"],
        "medium_findings": sev["medium"],
        "expiring_certs": expiring + expired,
        "lookalikes_with_mail": lookalike_mx,
        "historical_urls": summ("gau").get("historical_urls", 0),
        "kev_cves": kev,
        "likely_exploited": epss,
        "agent_surface": len(agent_hosts),
        "netblocks_own": own_netblocks,
        "netblocks_all": all_netblocks,
        "dmarc_missing": dmarc,
        "lookalikes_with_mx": lookalike_mx,
        "regressions": regressions,
    }
    material = [i for i in v.issues if i["severity"] in _SEV_MED_UP]
    risk_weight = lambda i: (SEV_ORDER[i["severity"]], -(10 if {"takeover", "risky_service"} & set(i["tags"]) else 0), -len(i["hosts"]))
    top = [{"severity": i["severity"], "title": i["title"], "area": i["area"], "tool": i["tool"], "hosts": i["hosts"],
            "fid": i["fid"], "issue": i["key"], "link": F(issue=i["key"])} for i in sorted(material, key=risk_weight)[:6]]
    failed_stages = sorted(k for k, r in stages.items() if r["status"] == "failed")
    partial = bool(failed_stages) or scan["status"] == "completed_with_errors"
    added = set(json.loads(scan["options"] or "{}").get("stages_added") or ())
    return {**({"added_stages": [s.title for s in STAGES if s.key in added]} if added else {}), "rag": rag, "reasons": reasons, "rules": rules, "what_if": what_if, "values": values, "top_risks": top, "not_collected": not_collected,
            "partial": partial, "failed_stages": failed_stages, "didnt_run": didnt_run(scan["status"], stages),
            "sources": [{"name": n, "short": sh, "ok": not (why := why_missing(stages.get(k))), "why": why, "active": act, "detail": det}
                        for k, n, sh, act, det in SOURCE_DEFS],
            "severity": sev, "status": scan["status"], "finished_at": scan["finished_at"],
            "tech": [{"name": _tech_display(e["name"]), "count": e["count"]} for e in tech_top], "agent_hosts": agent_hosts,
            "vuln_matrix": {"matrix": vuln_matrix, "order": list(VCONF_ORDER), "act_now": vuln_act_now}}


CARDS = [
    ("hosts_in_scope", "Hosts in scope", "neutral", {"tab": "assets", "filter": {}}),
    ("live_web_hosts", "Live web hosts", "neutral", {"tab": "assets", "filter": {"live": True}}),
    ("unknown_hosts", "Unknown hosts", "lower", UNKNOWN_HOSTS_LINK),
    ("takeover_risks", "Takeover risks", "lower", {"tab": "findings", "filter": {"tag": "takeover"}}),
    ("kev_cves", "Known-exploited CVEs (to verify)", "lower", {"tab": "findings", "filter": {"tag": "kev"}}),
    ("agent_surface", "AI-agent / MCP surface", "neutral", {"tab": "assets", "filter": {"tag": "agent"}}),
    ("risky_services", "Risky services", "lower", {"tab": "findings", "filter": {"tag": "risky_service"}}),
    ("high_findings", "High / critical", "lower", {"tab": "findings", "filter": {"severity": "critical,high"}}),
    ("medium_findings", "Medium", "lower", {"tab": "findings", "filter": {"severity": "medium"}}),
    ("expiring_certs", "Certificates expired or expiring", "lower", {"tab": "findings", "filter": {"tag": "cert_expiry"}}),
    ("open_ports", "Open ports (yours)", "lower", {"tab": "assets", "filter": {"ports": True}}),
    ("own_public_ips", "Your public IPs", "neutral", {"tab": "assets", "filter": {}}),
    ("lookalikes_with_mail", "Lookalikes worth watching", "lower", {"tab": "findings", "filter": {"tag": "lookalike_mx"}}),
    ("dmarc_missing", "Domains without DMARC reject", "lower", {"tab": "findings", "filter": {"tag": "dmarc_weak"}}),
    ("netblocks_own", "Netblocks to check (org-owned)", "lower", {"tab": "findings", "filter": {"tag": "netblock_own"}}),
    ("historical_urls", "Historical URLs", "neutral", {"tab": "files", "filter": {"path": "urls"}}),
]


def compute_changes(db: DB, sid: str, against: str) -> dict:
    """What changed between two scans: hosts, live hosts, open ports, findings (false positives ignored) and RAG."""
    new, old = ScanView.load(db, sid), ScanView.load(db, against)
    if new is None or old is None:
        raise LookupError("scan not found")
    past = look_back(db, new.scan, old.scan)
    return new.changes(old, fixed_between(db, old.scan, new.scan), past=past)


def censys_older(db: DB, scan) -> list[dict]:
    """The earlier open findings that depend on Censys, for gone_since's `older` (#453)."""
    if not db.one("SELECT 1 FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.root_domain = ? AND (f.source_tool = 'censys' OR f.evidence_ref LIKE ?)",
                  scan["root_domain"], fmod.CENSYS_MARK + "%"):
        return []      # spare a target without them the walk back: the history chart asks once per scan
    return _on_censys(earlier_findings(db, scan))


def _on_censys(past: list[dict]) -> list[dict]:
    return [f for f in past if f["status"] not in fmod.CLOSED_STATUSES
            and (f["source_tool"] == "censys" or str(f["evidence_ref"] or "").startswith(fmod.CENSYS_MARK))]


def _own_ips(v: ScanView) -> dict[str, list[str]]:
    """address -> hosts, for the target's own addresses: not on a CDN or third-party host, not even as well as on one of yours."""
    shared = {ip for a in v.assets if a["cdn"] or a["third_party"] for ip in json.loads(a["ips"])}
    out: dict[str, list[str]] = {}
    for a in v.assets:
        for ip in json.loads(a["ips"]):
            if ip not in shared:
                out.setdefault(ip, []).append(a["host"])
    return out


def _ip_changes(new: ScanView, old: ScanView) -> dict:
    """Own addresses that appeared and went. `moved`: every host on a new one swapped an older address for it within one cloud
    provider, which load balancers do all the time, so it's listed but not worth a message."""
    ips_new, ips_old = ({a["host"]: set(json.loads(a["ips"])) for a in v.assets} for v in (new, old))
    seen_new, seen_old = (set().union(*x.values()) for x in (ips_new, ips_old))
    if not seen_new or not seen_old:    # one scan resolved nothing, so everything would look new or gone
        return {"added": [], "removed": []}
    cloud_new, cloud_old = ({a["host"]: json.loads(a["edge"] or "{}").get("cloud_all") for a in v.assets} for v in (new, old))
    moved = {h for h in ips_new.keys() & ips_old.keys() if cloud_new[h] and cloud_new[h] == cloud_old[h] and ips_old[h] - ips_new[h]}
    return {"added": [{"ip": ip, "hosts": sorted(hosts), "moved": moved.issuperset(hosts)}
                      for ip, hosts in sorted(_own_ips(new).items()) if ip not in seen_old],
            "removed": sorted(_own_ips(old).keys() - seen_new)}


PORT_STAGES = ("ports", "cloud", "bbot_light", "reenrich")      # the stages that record an asset's ports
PORT_PASSES = ("bbot_light/light", "bbot_light/active", "reenrich/reenrich")    # and their BBOT passes that do: dnsonly records none


def _cert_changes(new: ScanView, old: ScanView) -> tuple[list[dict], dict]:
    """(certificates first seen after the older scan began, the stage's summary). `new_issuer`: so was their issuer, for that domain."""
    st = new.stages.get("new_certs")
    summary = json.loads(st["summary"] or "{}") if st and st["status"] in ("done", "skipped") else {}
    began = old.scan["created_at"][:19]
    out: dict[tuple[str, str], dict] = {}
    for c in summary.get("recent", []):
        if c["seen"] > began:
            x = out.setdefault((c["issuer"], c["serial"]), {**{k: c[k] for k in ("domain", "issuer", "serial", "logged")}, "names": [], "new_issuer": False})
            x["names"] = sorted({*x["names"], *c["names"]})             # one certificate can cover two of your domains
            x["new_issuer"] |= c["issuer_seen"] > began
    return list(out.values()), summary


def _changes(new: ScanView, old: ScanView, between: dict | None = None, past: list[dict] | None = None) -> dict:
    def snap(v: ScanView, against=()):
        assets = {a["host"]: a for a in v.assets}
        fs: dict = {}
        ks = aligned_keys(v.open, against)   # in the older scan's keys, so a finding that gained a host isn't new
        for k, r in zip(ks, v.open, strict=True):
            if k not in fs or SEV_ORDER[r["severity"]] < SEV_ORDER[fs[k]["severity"]]:
                fs[k] = r
        ports = {(h, p) for h, a in assets.items() if not a["cdn"] for p in json.loads(a["ports"])}
        return assets, fs, ports, list(zip(v.open, ks, strict=True))

    against = old.scan["id"]
    a_old, f_old, p_old, pairs_old = snap(old)
    a_new, f_new, p_new, _ = snap(new, pairs_old)
    live_new = {h for h, a in a_new.items() if a["is_live"]}
    live_old = {h for h, a in a_old.items() if a["is_live"]}
    # An unchecked finding is a row of an earlier scan, and only opens there. Not called "id": the Work queue reads that as one of this scan's own.
    row = lambda r: {"finding_id": r["id"], "scan_id": r["scan_id"], "area": r["area"], "severity": r["severity"], "title": r["title"], "host": r["host"], "tool": r["source_tool"],
                     "regression": bool(r.get("regression"))}
    sevkey = lambda r: (SEV_ORDER[r["severity"]], r["title"], r["host"] or "")
    past = past or []
    older = _on_censys(past)
    ran, ran_old = (stage_results(v.stages) for v in (new, old))
    began = old.scan["created_at"]
    theirs: set = {h for h, a in a_new.items() if a["third_party"] and h in a_old and not a_old[h]["third_party"]}     # not visited any more (#395)
    theirs |= hosted_unvisited([h for h, a in a_new.items() if a["third_party"]])
    left = theirs | unvisited(new.stages) | departed(old.assets, new.assets)
    silent = unanswered({k: json.loads(r["summary"] or "{}") for k, r in new.stages.items()})
    left_before = unvisited(old.stages) | {a["host"] for a in old.assets if a["third_party"]}
    # Dated before the older scan, on every host, and that scan's stage didn't finish: it was there all along (#339).
    # Still new: one that was resolved and is back, and any that is critical or always ranked so, as it may have been less serious when last seen.
    known = {k for k in f_new.keys() - f_old.keys()
             if (new.joined.get(f_new[k]["id"]) or f_new[k]["first_seen"] or began) < began
             and not f_new[k]["regression"] and f_new[k]["severity"] != "critical"
             and (fmod.p0_floor(f_new[k]) or (0,))[0] < fmod.CRITICAL_FLOOR and not checked(f_new[k], ran_old, left_before)}
    seen_before = sorted((row(f_new[k]) for k in known), key=sevkey)
    new_f = sorted((row(f_new[k]) for k in f_new.keys() - f_old.keys() - known), key=sevkey)
    fixed, unchecked = gone_since(pairs_old, f_new, [f for f in new.findings if f["status"] in fmod.CLOSED_STATUSES], ran, left, between, older, silent, theirs)
    # A ticket covers its whole host, and closing it resolves everything open there: only point out one with nothing left to fix (#402)
    done_with = set() if new.unchecked is None else ((new.ticketed | ((old.ticketed - a_new.keys()) & new.in_scope))
                                                     - new.unchecked - {h for f in [*new.open, *(f for f, _ in unchecked)] for h in f["hosts"]})
    resolved = sorted(({**row(f), "fixed_by": by, "ticket_open": by == "ticket" and not done_with.isdisjoint(f["hosts"])} for f, by in fixed), key=sevkey)
    # Left unchecked by the older scan too, so not open there (#542). Not part of done_with: which tickets can be closed stays as it was.
    waiting_keys = aligned_keys(past, pairs_old)
    here = set(aligned_keys(new.findings, zip(past, waiting_keys, strict=True)))
    hosted = {h for h, a in a_new.items() if a["third_party"]}
    hosted_units = hosted | hosted_unvisited(hosted)
    theirs_since = {sid: hosted_units & moved for sid, moved in {f["scan_id"]: f["moved"] for f in past}.items()}
    still = {k: (f, why) for f, k in sorted(zip(past, waiting_keys, strict=True), key=lambda p: -SEV_ORDER[p[0]["severity"]])      # duplicates: the most severe
             if f["waiting"] and k not in f_old and k not in here and (why := why_not_checked(f, ran, f["moved"], silent, theirs_since[f["scan_id"]]))}
    unchecked += still.values()
    seen_on: dict = {}      # the newest scan that has it, when that is one between the two
    for f in past:
        for k in finding_keys(f):
            seen_on.setdefault(k, f["last_seen"])
    seen_old = old.scan["finished_at"] or began
    last_seen = lambda f: max([seen_old, *(seen_on[k] for k in finding_keys(f) if k in seen_on)]) if f["scan_id"] == against else f["last_seen"]
    not_checked = sorted(({**row(f), "top_priority": fmod.top_priority(f), "last_seen": last_seen(f), "reason": why, "why": NOT_CHECKED[why]} for f, why in unchecked), key=sevkey)
    changed = sorted(({**row(f_new[k]), "was": f_old[k]["severity"]} for k in f_new.keys() & f_old.keys()
                      if f_new[k]["severity"] != f_old[k]["severity"]), key=sevkey)
    o_new, o_old = new.overview, old.overview
    hosts_added, hosts_removed = sorted(a_new.keys() - a_old.keys()), sorted(a_old.keys() - a_new.keys())
    opened = [{"host": h, "port": p} for h, p in sorted(p_new - p_old)]
    closed = [{"host": h, "port": p} for h, p in sorted(p_old - p_new)]
    closed, ports_unchecked = [p for p in closed if p["host"] not in left], [p for p in closed if p["host"] in left]
    quiet: set = set()
    if any(f["source_tool"] == "censys" for f in old.findings) or ("ports" in old.stages and "censys_lookups" in json.loads(old.stages["ports"]["summary"] or "{}")):      # those may have come from Censys (#406); 0 lookups: a re-run got no answer (#453)
        quiet = {h for h, a in a_new.items() if any(("ports", f"censys:{ip}") in left for ip in json.loads(a["ips"]))}
        closed, ports_unchecked = [p for p in closed if p["host"] not in quiet], ports_unchecked + [p for p in closed if p["host"] in quiet]
    broke_off = [k for k, status in ran.items() if status == "partial"]
    # a port doesn't say which stage or pass found it (#339, #442)
    if any(ran_old.get(s) == "done" and ran.get(s) != "done" for s in PORT_STAGES) or any(k in PORT_PASSES for k in broke_off):
        closed, ports_unchecked = [], [{"host": h, "port": p} for h, p in sorted(p_old - p_new)]
    management = [{**o, "service": MANAGEMENT_PORTS[o["port"]]} for o in opened if o["port"] in MANAGEMENT_PORTS]
    ips, (certs, ct) = _ip_changes(new, old), _cert_changes(new, old)
    deltas = {k: {"before": o_old["values"].get(k), "after": v} for k, v in o_new["values"].items() if o_old["values"].get(k) != v}

    headline = []
    if o_new["rag"] != o_old["rag"]:
        headline.append(f"Overall status moved from {o_old['rag'].upper()} to {o_new['rag'].upper()}.")
    hi_new = sum(1 for r in new_f if r["severity"] in ("critical", "high"))
    hi_res = sum(1 for r in resolved if r["severity"] in ("critical", "high"))
    if new_f or resolved:
        headline.append(f"{len(new_f)} new finding{'s' if len(new_f) != 1 else ''} ({hi_new} high) and {len(resolved)} resolved ({hi_res} high)"
                        + (f": {how}." if (how := fixed_text(r["fixed_by"] for r in resolved)) else "."))
    regressed = sum(1 for r in new_f if r["regression"])   # counted within "new": they're back since the last scan
    if regressed:
        headline.append(f"{regressed} of them {'is a regression' if regressed == 1 else 'are regressions'}: resolved before, found again.")
    if quiet_n := sum(why == "no_answer" for _, why in unchecked):
        headline.append(f"{quiet_n} earlier finding{' wasn' if quiet_n == 1 else 's weren'}'t checked, because the host or port gave no usable answer, or wasn't asked, in this scan.")
    if other := len(not_checked) - quiet_n:
        headline.append(f"{other} earlier finding{' wasn' if other == 1 else 's weren'}'t checked, because the stage that reports "
                        f"{'it' if other == 1 else 'them'} didn't finish in this scan{', its BBOT pass broke off,' if broke_off else ''} or had to leave a host out.")
    if seen_before:
        headline.append(f"{len(seen_before)} finding{' was' if len(seen_before) == 1 else 's were'} seen before, in a scan older than the one compared with.")
    if ports_unchecked:
        headline.append(f"{len(ports_unchecked)} earlier port{' wasn' if len(ports_unchecked) == 1 else 's weren'}'t checked, because a stage that finds ports didn't finish in this scan{', its BBOT pass broke off,' if broke_off else ''}{', Censys was not asked about its address,' if quiet else ''} or the host is now on someone else's servers.")
    if hosts_added or hosts_removed:
        headline.append(f"{len(hosts_added)} host{'s' if len(hosts_added) != 1 else ''} appeared and {len(hosts_removed)} disappeared.")
    dns_old, dns_new = old.dns, new.dns
    dns_changes = []
    if dns_old and dns_new:      # only when both scans took a DNS snapshot
        common = {h for h, _, _ in dns_old} & {h for h, _, _ in dns_new}
        for h, t, v in sorted(dns_new - dns_old):
            if h in common:
                dns_changes.append({"host": h, "type": t, "value": v, "change": "added"})
        for h, t, v in sorted(dns_old - dns_new):
            if h in common:
                dns_changes.append({"host": h, "type": t, "value": v, "change": "removed"})
        moved = {(c["host"]) for c in dns_changes if c["type"] == "CNAME"}
        if moved:
            headline.append(f"{len(moved)} host{'s' if len(moved) != 1 else ''} changed CNAME target (check for new providers or takeovers).")
        elif dns_changes:
            headline.append(f"{len(dns_changes)} DNS record change{'s' if len(dns_changes) != 1 else ''} on existing hosts.")
    if ips["added"] or ips["removed"]:
        headline.append(f"{len(ips['added'])} new public IP address{'es' if len(ips['added']) != 1 else ''}, {len(ips['removed'])} no longer seen.")
    if certs:
        strange = sum(1 for x in certs if x["new_issuer"])
        headline.append(f"{len(certs)} new certificate{'s' if len(certs) != 1 else ''} issued"
                        + (f", {strange} by an issuer not seen before for that domain." if strange else "."))
        if ct["not_listed"]:
            headline.append(f"{ct['not_listed']} more in the last 90 days aren't listed, because a domain had too many.")
    if ct.get("not_checked") or ct.get("reason", "").startswith("crt.sh"):
        headline.append("New certificates weren't checked for " + (f"{ct['not_checked']} of {ct['domains']} root domains" if ct.get("not_checked") else "this scan") + ", because crt.sh didn't answer in time.")
    if opened or closed:
        headline.append(f"{len(opened)} port{'s' if len(opened) != 1 else ''} newly open, {len(closed)} closed."
                        + (f" Management ports among them: {', '.join(sorted({m['service'] for m in management}))}." if management else ""))
    waiting = sum(1 for r in resolved if r["ticket_open"])
    if waiting:
        headline.append(f"{waiting} of the resolved findings still {'has' if waiting == 1 else 'have'} an open ticket, and this scan found nothing else open on their host: check the fix, then close it.")
    if not headline:
        headline.append("No material change since the previous scan.")
    return {
        "against": {"id": against, "finished_at": old.scan["finished_at"], "rag": o_old["rag"]},
        "rag": {"before": o_old["rag"], "after": o_new["rag"]}, "headline": headline,
        "hosts": {"added": hosts_added, "removed": hosts_removed},
        "live": {"added": sorted(live_new - live_old), "removed": sorted(live_old - live_new)},
        "ports": {"opened": opened, "closed": closed, "not_checked": ports_unchecked, "management": management},
        "ips": ips, "certs": certs,
        "findings": {"new": new_f, "resolved": resolved, "not_checked": not_checked, "seen_before": seen_before, "changed": changed},
        "dns": dns_changes,
        "metrics": deltas,
    }
