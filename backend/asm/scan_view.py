"""The scan-results view: every fact derived from a scan's rows, computed in one place.

The overview (RAG verdict, reasons, metric values, top risks), the issues findings group into, the tags
that give a link's filter its meaning, and what changed since an earlier scan. Routes, reports, the AI
digest and the UI read these; none of them re-derive them.
"""
from __future__ import annotations

import json
import re

from .db import DB
from . import findings as fmod
from .surface import is_agent_surface


_TECH_VER_RE = re.compile(r"[\s:]+v?\d[\w.\-]*$", re.I)


def _tech_name(s: str) -> str:
    """Canonical technology name: strip an inline version (space- or colon-separated) and keep the full
    product name. 'Okta 7.51.0' -> 'Okta'; 'jquery:3.6.1' -> 'jquery'; 'AWS CloudFront' -> unchanged."""
    base = _TECH_VER_RE.sub("", s or "").strip()
    return base or (s or "").strip()


# Canonical display casing for technologies the fingerprinters only ever emit lower-case. Keyed by the
# lower-cased name; anything not listed falls back to a gentle title-case (see _tech_display).
_TECH_CANON = {
    "framer sites": "Framer Sites", "framer": "Framer", "adobe fonts": "Adobe Fonts",
    "cloudflare browser insights": "Cloudflare Browser Insights", "corebook": "Corebook",
    "express": "Express", "google sign-in": "Google Sign-In", "apple sign-in": "Apple Sign-In",
    "onetrust": "OneTrust", "recaptcha": "reCAPTCHA", "wordpress block editor": "WordPress Block Editor",
    "wordpress": "WordPress", "youtube": "YouTube", "cdnjs": "cdnjs", "c3.js": "C3.js",
    "requirejs": "RequireJS", "typekit": "Typekit", "readme": "ReadMe", "node.js": "Node.js",
    "next.js": "Next.js", "php": "PHP", "mysql": "MySQL", "nginx": "Nginx", "jquery": "jQuery",
    "jquery migrate": "jQuery Migrate", "react": "React", "vue.js": "Vue.js", "angular": "Angular",
    "webpack": "Webpack", "bootstrap": "Bootstrap", "bynder": "Bynder", "ahoy": "Ahoy",
    "stimulus": "Stimulus", "contentful": "Contentful", "envoy": "Envoy", "render": "Render",
}
# brand tokens that keep their own casing inside the title-case fallback
_TECH_CASE_FIX = {"js": "js", "css": "CSS", "api": "API", "aws": "AWS", "sdk": "SDK", "ui": "UI"}


def _tech_display(name: str) -> str:
    """Pretty display name: explicit canonical map first, else capitalise each word of an all-lower-case
    name (leaving names that already carry capitals, acronyms and dotted tokens like 'C3.js' untouched)."""
    key = (name or "").lower()
    if key in _TECH_CANON:
        return _TECH_CANON[key]
    if name and name == name.lower():
        out = []
        for w in name.split(" "):
            if not w:
                out.append(w)
            elif w in _TECH_CASE_FIX:
                out.append(_TECH_CASE_FIX[w])
            elif "." in w or any(ch.isdigit() for ch in w):
                out.append(w)                      # 'c3.js', 'web3' -> leave as-is
            else:
                out.append(w[:1].upper() + w[1:])
        return " ".join(out)
    return name


KNOWN_DECISIONS = {"ours_unrecorded", "third_party_ours", "not_ours", "should_not_exist"}

from .stages import SOURCE_DEFS  # noqa: E402  (the coverage card's sources come from the stage registry)
SEV_ORDER = fmod.SEV_ORDER
VCONF_ORDER = ("confirmed", "probable", "unconfirmed")
VCONF_RANK = {"confirmed": 0, "probable": 1, "unconfirmed": 2}


RISKY_TOOLS = ("internetdb", "internetdb-extra", "naabu")
TAKEOVER_TOOLS = ("bbot:baddns", "baddns-live", "dnsreaper")


INSTANCES_RE = re.compile(r"\s*\(\d+ instances\)$")


LOOKALIKE_RE = re.compile(r"^(Registered lookalike[^:]*): \S+$")
TLS_CIPHER_SUITE_RE = re.compile(
    r"\b(?:TLS|SSL)_(?:[A-Z0-9]+_)*(?:WITH_[A-Z0-9]+(?:_[A-Z0-9]+)*|"
    r"AES_[0-9]+_(?:GCM|CCM|CBC)(?:_[0-9]+)?_SHA[0-9]*|"
    r"CHACHA20_POLY1305_SHA[0-9]+|(?:EMPTY_RENEGOTIATION_INFO|FALLBACK)_SCSV)\b",
    re.IGNORECASE,
)


def group_title(title: str) -> str:
    """The issue a finding belongs to, so one problem on 17 hosts (or 9 lookalike domains) groups together:
    'CSP Header Not Set (3 instances)' -> 'CSP Header Not Set';
    BBOT's 'Dangling CNAME, possible takeover (...). Confidence: [MEDIUM] Signature: ...' -> the part before 'Confidence';
    'Registered lookalike with mail servers (look-alike characters): m1ro.com' -> without the domain."""
    t = INSTANCES_RE.sub("", title)
    t = t.split(" Confidence: [", 1)[0].rstrip(" .")
    m = LOOKALIKE_RE.match(t)
    if m:
        return m.group(1)
    return "Weak or legacy TLS cipher configuration" if TLS_CIPHER_SUITE_RE.search(t) else t


def scan_row(db: DB, sid: str):
    return db.one("SELECT * FROM scans WHERE id = ?", sid)


def _previous_scan(db: DB, scan, completed: bool = False) -> str | None:
    # the most recent earlier scan of the same domain that has results (rowid breaks ties within a second);
    # completed: only one that finished, so went through stamp_first_seen and holds what was carried into it
    row = db.one("SELECT s.id FROM scans s JOIN metrics m ON m.scan_id = s.id WHERE s.root_domain = ? "
                 "AND s.rowid < (SELECT rowid FROM scans WHERE id = ?) "
                 + ("AND s.status IN ('completed', 'completed_with_errors') " if completed else "")
                 + "ORDER BY s.rowid DESC LIMIT 1",
                 scan["root_domain"], scan["id"])
    return row["id"] if row else None


# Verdicts a rescan keeps (#88). A false positive is a judgement about the finding itself; a resolve is a claim
# the new scan re-checks, so a resolved finding seen again becomes a regression instead.
CARRIED_STATUSES = ("false_positive",)


def stamp_first_seen(db: DB, scan_id: str) -> None:
    """Set findings.first_seen and assets.first_seen for a just-completed scan: inherit the date from the
    same finding (area + normalised title + host) or host in the previous scan, else this scan's own date.
    Forward-only, so a finding present before this ran keeps whatever the prior scan recorded (or the prior
    scan's date as a floor).

    The previous verdict carries too (#88): a false positive stays one, with its note; a finding that was
    resolved and is seen again is a regression, and stays one while it stays open.

    So does triage (#135), for the hosts this scan still found: decision, note, owner, team, criticality and the
    linked ticket. The ticket's last seen state comes too: the poller acts only on a change, so a ticket already
    closed doesn't re-resolve findings this scan found again, while one closing later resolves them."""
    scan = db.one("SELECT id, root_domain, created_at, finished_at FROM scans WHERE id = ?", scan_id)
    if not scan:
        return
    now_date = scan["finished_at"] or scan["created_at"]
    prev_id = _previous_scan(db, scan, completed=True)   # a cancelled scan in between was never stamped: skip it
    prev_f: dict = {}
    prev_a: dict = {}
    if prev_id:
        prev = db.one("SELECT created_at, finished_at FROM scans WHERE id = ?", prev_id)
        prev_date = (prev["finished_at"] or prev["created_at"]) if prev else now_date
        for r in db.all("SELECT area, title, host, first_seen, status, note, status_at, regression FROM findings "
                        "WHERE scan_id = ?", prev_id):
            k = (r["area"], _ident(r["title"]), r["host"] or "")
            p = {**dict(r), "first_seen": r["first_seen"] or prev_date}
            if k in prev_f and prev_f[k]["status"] not in fmod.CLOSED_STATUSES:   # duplicates: an open row's verdict wins
                p = {**prev_f[k], "first_seen": p["first_seen"]}
            prev_f[k] = p
        for r in db.all("SELECT host, first_seen FROM assets WHERE scan_id = ?", prev_id):
            prev_a[r["host"]] = r["first_seen"] or prev_date
    with db.tx():
        for r in db.all("SELECT id, area, title, host FROM findings WHERE scan_id = ?", scan_id):
            p = prev_f.get((r["area"], _ident(r["title"]), r["host"] or ""))
            db.run("UPDATE findings SET first_seen = ? WHERE id = ?", p["first_seen"] if p else now_date, r["id"])
            if not p:
                continue
            if p["status"] in CARRIED_STATUSES:
                db.run("UPDATE findings SET status = 'false_positive', note = ?, status_at = ? WHERE id = ?",
                       p["note"], p["status_at"], r["id"])
            elif p["status"] == "resolved" or (p["regression"] and p["status"] not in fmod.CLOSED_STATUSES):
                db.run("UPDATE findings SET regression = 1 WHERE id = ?", r["id"])
        for r in db.all("SELECT host FROM assets WHERE scan_id = ?", scan_id):
            db.run("UPDATE assets SET first_seen = ? WHERE scan_id = ? AND host = ?", prev_a.get(r["host"], now_date), scan_id, r["host"])
        if prev_id:   # a decision already made on this scan wins
            db.run("INSERT OR IGNORE INTO triage (scan_id, host, decision, note, decided_at, owner, team, ticket, criticality, ticket_state) "
                   "SELECT ?, host, decision, note, decided_at, owner, team, ticket, criticality, ticket_state FROM triage "
                   "WHERE scan_id = ? AND host IN (SELECT host FROM assets WHERE scan_id = ?)", scan_id, prev_id, scan_id)


# ---- tags: what a link's filter means ------------------------------------------------------------
# Each overview count and the findings list its link opens use the same predicate, so they can't disagree.
# A finding carries every tag that holds for it; the UI filters on `tag`, it never re-derives the meaning.
_SEV_MED_UP = ("critical", "high", "medium")
TAGS: dict[str, object] = {
    # BBOT's baddns and dnsReaper flag dangling DNS; dnsReaper's "unlikely" (low) ones don't count
    "takeover": lambda f: f["source_tool"] in TAKEOVER_TOOLS and f["severity"] != "low",
    "risky_service": lambda f: f["source_tool"] in RISKY_TOOLS and f["severity"] in _SEV_MED_UP,
    "kev": lambda f: bool(f["kev"]),
    "likely_exploited": fmod.likely_exploited,
    "leak": lambda f: f["source_tool"] in ("leakix", "spiderfoot") and f["severity"] in ("critical", "high"),
    "cert_expired": lambda f: f["area"] == "tls" and f["title"].startswith("Expired"),
    "cert_expiring": lambda f: f["area"] == "tls" and "expires within 30 days" in f["title"],
    "spf_broken": lambda f: f["area"] == "email" and f["title"].startswith("SPF needs"),
    "dmarc_weak": lambda f: f["area"] == "email" and (f["title"].startswith("No DMARC record") or "p=none" in f["title"]
                                                      or "quarantine, not reject" in f["title"]),
    "live_lookalike": lambda f: f["source_tool"] == "urlscan" and f["area"] == "brand",
    "lookalike_mx": lambda f: f["area"] == "brand" and f["severity"] in ("medium", "high"),
    "zap_high": lambda f: f["source_tool"] == "zap" and f["severity"] in ("critical", "high"),
    "zap_medium": lambda f: f["source_tool"] == "zap" and f["severity"] == "medium",
    "netblock_own": lambda f: f["source_tool"] == "asn" and "org-owned" in f["title"],
    "regression": lambda f: bool(f.get("regression")),   # resolved before, seen again (#88)
}
TAGS["cert_expiry"] = lambda f: TAGS["cert_expired"](f) or TAGS["cert_expiring"](f)


def tags_for(f: dict) -> list[str]:
    return [t for t, pred in TAGS.items() if pred(f)]


def issue_key(f: dict) -> str:
    """The issue a finding belongs to: one problem, in one area, however many hosts and severities it spans."""
    return f"{f['area']}|{group_title(f['title'])}"


def build_issues(findings: list[dict]) -> list[dict]:
    """Group findings (closed ones excluded: false positives and resolved) into issues: one per (area, group), at its worst severity,
    with the count of distinct hosts, a per-severity breakdown and a representative finding for the detail pane."""
    groups: dict[str, dict] = {}
    for f in findings:
        if f.get("status") in fmod.CLOSED_STATUSES:
            continue
        k = issue_key(f)
        g = groups.setdefault(k, {"key": k, "title": group_title(f["title"]), "area": f["area"], "severity": f["severity"],
                                  "tool": f["source_tool"], "hosts": set(), "fid": f["id"], "findings": 0,
                                  "by_severity": {}, "kev": False, "tags": set()})
        if SEV_ORDER.get(f["severity"], 9) < SEV_ORDER.get(g["severity"], 9):
            g["severity"] = f["severity"]
        g["hosts"].update(f.get("hosts") or ([f["host"]] if f.get("host") else []))
        g["fid"] = min(g["fid"], f["id"])
        g["findings"] += 1
        g["by_severity"][f["severity"]] = g["by_severity"].get(f["severity"], 0) + 1
        g["kev"] = g["kev"] or bool(f.get("kev"))
        g["tags"].update(tags_for(f))
    out = []
    for g in groups.values():
        out.append({**g, "hosts": sorted(g["hosts"]), "count": max(len(g["hosts"]), 1), "tags": sorted(g["tags"])})
    out.sort(key=lambda g: (SEV_ORDER.get(g["severity"], 9), g["area"], g["title"]))
    return out


class ScanView:
    """A scan's rows, read once, and everything derived from them. Build with ScanView.load(db, sid)."""

    def __init__(self, scan: dict, stages: dict, findings: list[dict], assets: list[dict], triage: dict,
                 in_scope: set, dns: set):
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
        self._overview = None
        self._issues = None

    @classmethod
    def load(cls, db: DB, sid: str) -> "ScanView | None":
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
        return cls(dict(scan), stages, fmod.load(db, sid), assets, triage, in_scope, dns)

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
        return {h for f in self.tagged(tag) for h in f["hosts"]}

    def severity_by_host(self) -> dict[str, dict[str, int]]:
        """host -> {severity: open findings on it}; a finding on several hosts counts on each, except the hosts
        already resolved within it (#139)."""
        out: dict[str, dict[str, int]] = {}
        for f in self.open:
            for h in f["hosts"]:
                if h in f.get("hosts_resolved", ()):
                    continue
                d = out.setdefault(h, {})
                d[f["severity"]] = d.get(f["severity"], 0) + 1
        return out

    def risky_ports_by_host(self) -> dict[str, set[int]]:
        """host -> ports behind its open risky-service findings (evidence is "ip:port")."""
        out: dict[str, set[int]] = {}
        for f in self.tagged("risky_service"):
            port = str(f["evidence_ref"] or "").rsplit(":", 1)[-1]
            if port.isdigit():
                for h in f["hosts"]:
                    out.setdefault(h, set()).add(int(port))
        return out

    def changes(self, other: "ScanView") -> dict:
        """What changed since `other` (an earlier scan)."""
        return _changes(self, other)

    def headline(self, prev: "ScanView | None") -> dict:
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
                "previous": {"id": prev.scan["id"], "rag": pv["rag"], "finished_at": prev.scan["finished_at"]} if prev else None}

    def issue_of(self, fid: int) -> tuple[dict, list[dict]] | None:
        """A finding and the open findings in its issue (itself alone if it is a false positive)."""
        row = next((f for f in self.findings if f["id"] == int(fid)), None)
        if row is None:
            return None
        members = [f for f in self.open if f["issue"] == row["issue"]] or [row]
        return row, members


def member_facts(members: list[dict]) -> dict:
    """What an issue's findings add up to: every host, every CVE, and whether any is on KEV or has an EPSS score."""
    cves = sorted({c for m in members for c in m["cves"]})
    kev = any(m["kev"] for m in members)
    cvss = max([m["cvss"] for m in members if m.get("cvss") is not None], default=None)
    max_epss = max([m["epss"] for m in members if m.get("epss") is not None], default=None)
    return {"hosts": sorted({h for m in members for h in m["hosts"]}),
            "cves": cves,
            "kev": kev,
            "epss": any(m["epss"] is not None for m in members),
            "cvss": cvss,
            "exploit": fmod.exploit_tag({"cves": cves, "kev": kev, "epss": max_epss, "cvss": cvss})}


def load_with_previous(db: DB, sid: str, against: str | None = None) -> tuple["ScanView | None", "ScanView | None"]:
    """A scan's view and the view of the scan to compare it with (`against`, else the previous scan of the target)."""
    view = ScanView.load(db, sid)
    if view is None:
        return None, None
    prev_id = against or _previous_scan(db, view.scan)
    return view, (ScanView.load(db, prev_id) if prev_id else None)


def compute_overview(db: DB, sid: str) -> dict:
    return ScanView.load(db, sid).overview


def _overview(v: ScanView) -> dict:
    scan, stages, f, assets, triage, in_scope = v.scan, v.stages, v.open, v.assets, v.triage, v.in_scope
    summ = lambda k: json.loads(stages[k]["summary"] or "{}") if k in stages else {}
    ran = lambda k: k in stages and stages[k]["status"] == "done"

    def count(tag) -> int:
        return len(v.tagged(tag))

    takeover = len({h for x in v.tagged("takeover") for h in x["hosts"]})      # one per host across tools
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
    dmarc = len({h for x in v.tagged("dmarc_weak") for h in x["hosts"]})
    unknown_hosts = [a["host"] for a in assets if a["host"] in in_scope and not a["in_cmdb"] and triage.get(a["host"]) not in KNOWN_DECISIONS]
    own_ips = {ip for a in assets if not a["cdn"] and not a["third_party"] for ip in json.loads(a["ips"])}
    open_ports = summ("ports").get("open_ports", 0) + summ("cloud").get("open_ports", 0)
    lookalike_mx = count("lookalike_mx")
    regressions = count("regression")
    sev = {s: sum(1 for x in f if x["severity"] == s) for s in SEV_ORDER}
    vuln_matrix = {c: {s: 0 for s in SEV_ORDER} for c in VCONF_ORDER}
    for x in f:
        vc = x["confidence"]
        if vc:
            vuln_matrix[vc][x["severity"]] += 1
    vuln_act_now = vuln_matrix["confirmed"]["critical"] + vuln_matrix["confirmed"]["high"]
    # AI-agent / MCP surface: live hosts whose name marks them as agent, MCP, model or digital-twin infrastructure
    agent_hosts = sorted({a["host"] for a in assets if a["is_live"] and is_agent_surface(a["host"])})
    own_netblocks = summ("bbot_light").get("own_netblocks", 0)
    all_netblocks = summ("bbot_light").get("netblocks", 0)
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
    def reason(level, n, text, link):
        if n:
            reasons.append({"level": level, "count": n, "text": text, "link": link})
    reason("red", risky, f"{risky} risky service{'s' if risky != 1 else ''} exposed (RDP, databases, SSH…)", F(tag="risky_service"))
    reason("red", takeover, f"{takeover} dangling DNS record{'s' if takeover != 1 else ''} (possible subdomain takeover)", F(tag="takeover"))
    reason("red", leaks, f"{leaks} high-severity leak{'s' if leaks != 1 else ''} reported by LeakIX / SpiderFoot", F(tag="leak"))
    reason("red", expired, f"{expired} expired certificate{'s' if expired != 1 else ''}", F(tag="cert_expired"))
    reason("red", zap_high, f"{zap_high} high-risk web alert{'s' if zap_high != 1 else ''} from ZAP", F(tag="zap_high"))
    reason("amber", regressions, f"{regressions} regression{'s' if regressions != 1 else ''}: resolved before, found again",
           F(tag="regression"))
    reason("amber", len(unknown_hosts), f"{len(unknown_hosts)} host{'s' if len(unknown_hosts) != 1 else ''} not in the CMDB and not yet triaged",
           {"tab": "triage", "filter": {"decision": "undecided"}})
    reason("amber", kev, f"{kev} known-exploited CVE{'s' if kev != 1 else ''} (CISA KEV) matched to your service versions: verify",
           F(tag="kev"))
    reason("amber", spf_broken, f"{spf_broken} domain{'s' if spf_broken != 1 else ''} with SPF over the 10-lookup limit", F(tag="spf_broken"))
    reason("amber", live_lookalikes, f"{live_lookalikes} lookalike domain{'s' if live_lookalikes != 1 else ''} with live pages (phishing risk)",
           F(tag="live_lookalike"))
    reason("amber", dmarc, f"{dmarc} domain{'s' if dmarc != 1 else ''} without DMARC reject", F(tag="dmarc_weak"))
    reason("amber", zap_med, f"{zap_med} medium web alerts from ZAP", F(tag="zap_medium"))
    reason("amber", expiring, f"{expiring} certificate{'s' if expiring != 1 else ''} expiring within 30 days", F(tag="cert_expiring"))
    reason("amber", len(agent_hosts), f"{len(agent_hosts)} AI-agent / MCP host{'s' if len(agent_hosts) != 1 else ''} exposed (review auth and rate limits)",
           {"tab": "assets", "filter": {"tag": "agent"}})
    rag = "red" if any(r["level"] == "red" for r in reasons) else "amber" if reasons else "green"
    not_collected = []
    if not ran("hibp"):
        not_collected.append("breach exposure (XposedOrNot / HIBP)")
    not_collected.append("readable storage buckets and leaked secrets (no stage collects these yet)")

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
    return {"rag": rag, "reasons": reasons, "values": values, "top_risks": top, "not_collected": not_collected,
            "partial": partial, "failed_stages": failed_stages,
            "sources": [{"name": n, "short": sh, "ok": ran(k), "active": act, "detail": det} for k, n, sh, act, det in SOURCE_DEFS],
            "severity": sev, "status": scan["status"], "finished_at": scan["finished_at"],
            "tech": [{"name": _tech_display(e["name"]), "count": e["count"]} for e in tech_top], "agent_hosts": agent_hosts,
            "vuln_matrix": {"matrix": vuln_matrix, "order": list(VCONF_ORDER), "act_now": vuln_act_now}}


CARDS = [
    ("hosts_in_scope", "Hosts in scope", "neutral", {"tab": "assets", "filter": {}}),
    ("live_web_hosts", "Live web hosts", "neutral", {"tab": "assets", "filter": {"live": True}}),
    ("unknown_hosts", "Unknown hosts", "lower", {"tab": "triage", "filter": {"decision": "undecided"}}),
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


def _ident(title: str) -> str:
    t = INSTANCES_RE.sub("", title)
    return t.split(" Confidence: [", 1)[0].rstrip(" .")


def compute_changes(db: DB, sid: str, against: str) -> dict:
    """What changed between two scans: hosts, live hosts, open ports, findings (false positives ignored) and RAG."""
    return ScanView.load(db, sid).changes(ScanView.load(db, against))


def _changes(new: ScanView, old: ScanView) -> dict:
    def snap(v: ScanView):
        assets = {a["host"]: a for a in v.assets}
        fs = {}
        for r in v.open:
            k = (r["area"], _ident(r["title"]), r["host"] or "")
            if k not in fs or SEV_ORDER[r["severity"]] < SEV_ORDER[fs[k]["severity"]]:
                fs[k] = r
        ports = {(h, p) for h, a in assets.items() if not a["cdn"] for p in json.loads(a["ports"])}
        return assets, fs, ports

    against = old.scan["id"]
    a_new, f_new, p_new = snap(new)
    a_old, f_old, p_old = snap(old)
    live_new = {h for h, a in a_new.items() if a["is_live"]}
    live_old = {h for h, a in a_old.items() if a["is_live"]}
    row = lambda r: {"area": r["area"], "severity": r["severity"], "title": r["title"], "host": r["host"], "tool": r["source_tool"],
                     "regression": bool(r.get("regression"))}
    sevkey = lambda r: (SEV_ORDER[r["severity"]], r["title"], r["host"] or "")
    new_f = sorted((row(f_new[k]) for k in f_new.keys() - f_old.keys()), key=sevkey)
    resolved = sorted((row(f_old[k]) for k in f_old.keys() - f_new.keys()), key=sevkey)
    changed = sorted(({**row(f_new[k]), "was": f_old[k]["severity"]} for k in f_new.keys() & f_old.keys()
                      if f_new[k]["severity"] != f_old[k]["severity"]), key=sevkey)
    o_new, o_old = new.overview, old.overview
    hosts_added, hosts_removed = sorted(a_new.keys() - a_old.keys()), sorted(a_old.keys() - a_new.keys())
    opened = [{"host": h, "port": p} for h, p in sorted(p_new - p_old)]
    closed = [{"host": h, "port": p} for h, p in sorted(p_old - p_new)]
    deltas = {k: {"before": o_old["values"].get(k), "after": v} for k, v in o_new["values"].items() if o_old["values"].get(k) != v}

    headline = []
    if o_new["rag"] != o_old["rag"]:
        headline.append(f"Overall status moved from {o_old['rag'].upper()} to {o_new['rag'].upper()}.")
    hi_new = sum(1 for r in new_f if r["severity"] in ("critical", "high"))
    hi_res = sum(1 for r in resolved if r["severity"] in ("critical", "high"))
    if new_f or resolved:
        headline.append(f"{len(new_f)} new finding{'s' if len(new_f) != 1 else ''} ({hi_new} high) and {len(resolved)} resolved ({hi_res} high).")
    regressed = sum(1 for r in new_f if r["regression"])   # counted within "new": they're back since the last scan
    if regressed:
        headline.append(f"{regressed} of them {'is a regression' if regressed == 1 else 'are regressions'}: resolved before, found again.")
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
    if opened or closed:
        headline.append(f"{len(opened)} port{'s' if len(opened) != 1 else ''} newly open, {len(closed)} closed.")
    if not headline:
        headline.append("No material change since the previous scan.")
    return {
        "against": {"id": against, "finished_at": old.scan["finished_at"], "rag": o_old["rag"]},
        "rag": {"before": o_old["rag"], "after": o_new["rag"]}, "headline": headline,
        "hosts": {"added": hosts_added, "removed": hosts_removed},
        "live": {"added": sorted(live_new - live_old), "removed": sorted(live_old - live_new)},
        "ports": {"opened": opened, "closed": closed},
        "findings": {"new": new_f, "resolved": resolved, "changed": changed},
        "dns": dns_changes,
        "metrics": deltas,
    }
