"""Findings: the one place a finding is written, and where its structured facts live.

A finding's title is display text. The facts code acts on are fields, set once by the stage that knows
them and never parsed back out of the title:

  kev         on CISA's Known-Exploited Vulnerabilities catalogue
  epss        FIRST EPSS probability (0..1) of exploitation in the next 30 days, when known
  cves        the CVE ids the finding concerns (JSON list)
  confidence  for version-matched CVE findings: did we confirm the running version is in the affected
              range ("confirmed"), fingerprint a version ("probable"), or have none ("unconfirmed");
              for baddns takeover findings, baddns's own verdict (CONFIRMED / HIGH or PROBABLE / other)
  hosts       every host the finding affects (finding_hosts table); `host` keeps the first, for display

Status is triage, set by people (or by a linked ticket closing): observation, verified, false_positive or
resolved. The last two are "closed": still listed, but out of counts, RAG, risk worklists and new tickets.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable

from .db import DB, now
from .leaked_secrets import hide, untag

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
SEVERITIES = ("critical", "high", "medium", "low", "info")   # worst first; every severity rank derives from this
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}          # critical=0: sort key, lower is worse
CONFIDENCES = ("confirmed", "probable", "unconfirmed")
EPSS_LIKELY = 0.10            # 10%+ chance of exploitation in the next 30 days: worth a person's time
STATUSES = ("observation", "verified", "false_positive", "resolved")
CLOSED_STATUSES = ("false_positive", "resolved")
DISMISSED = "false_positive"          # for the rules about a dismissal itself; an "open" filter uses CLOSED_STATUSES
# why a finding is a false positive (#516): the key kept in findings.status_reason -> its label and help. The page reads this list.
FP_REASONS = {
    "backport": ("The fix is already in", "A package or hotfix fixed it without changing the version the scan sees"),
    "version": ("Wrong product, version or date", "The scan misread it, or it has changed since"),
    "shared": ("Belongs to someone else", "A shared address, or a name that only looks like ours"),
    "expected": ("Expected and harmless", "Public on purpose, or a sample"),
    "config": ("The flawed part is off or blocked", "Switched off, or only reachable from inside"),
    "other": ("Something else", "Say what in the note"),
}
OPEN_SQL = "status NOT IN ('false_positive', 'resolved')"   # the SQL twin of `status not in CLOSED_STATUSES`


_COUNT_SLOT_RE = re.compile(r"^\d+\s+|\s*\(\d+ (?:instances|tools)\)$")


def fingerprint(tool: str, area: str, title: str, hosts: Iterable[str]) -> str:
    """A finding's identity across scans (#265): source tool, area, what the title says once its counts and plurals
    are gone (the CVE, port, signature or path stays; "3 CVEs" vs "4 CVE" does not), and the sorted host set.
    shortcut: the title's facts stand in for per-tool fields, and a changed host set or a renamed host is a new
    fingerprint; stamp_first_seen falls back to the old title key for those."""
    t = _COUNT_SLOT_RE.sub("", title.split(" Confidence: [", 1)[0]).lower().rstrip(" .")
    t = re.sub(r"(?<=[a-z])e?s?\b", "", t)
    return hashlib.sha256("\0".join([tool, area, t, *sorted(hosts)]).encode()).hexdigest()[:16]


def record(db: DB, scan_id: str, area: str, severity: str, title: str, hosts: str | Iterable[str] | None,
           tool: str, evidence: str | None = None, efile: str | None = None, *, kev: bool = False,
           epss: float | None = None, cves: Iterable[str] | None = None, confidence: str | None = None,
           cvss: float | None = None, cpe: str | None = None, secret_tag: str | None = None) -> int:
    """Insert one finding with its facts. `hosts` is one host or a list; all are kept. CVE ids default to
    those named in the title and evidence, extracted here once at write time."""
    hl = [hosts] if isinstance(hosts, str) else [h for h in (hosts or []) if h]
    hl = list(dict.fromkeys(h.strip() for h in hl if h and h.strip()))
    if cves is None:
        cves = CVE_RE.findall(f"{title} {evidence or ''}")
    cl = sorted({c.upper() for c in cves})
    title, evidence = hide(title), hide(evidence) if evidence else evidence      # after the CVE ids are read, before anything is kept
    title, tags = untag(title)                                   # which secret it was goes in the fingerprint only (#304)
    evidence = untag(evidence)[0] if evidence else evidence
    fp = fingerprint(tool, area, title, hl)
    if tags and tool.startswith("bbot:"):                       # elsewhere a marker is just someone's text
        fp += ":" + ".".join(tags)
    if secret_tag:                                              # from a stage that holds the value itself (#461)
        fp += ":" + secret_tag
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity {severity!r}")
    if confidence is not None and confidence not in CONFIDENCES:
        raise ValueError(f"unknown confidence {confidence!r}")
    cur = db.run("INSERT INTO findings (scan_id, area, severity, title, host, source_tool, evidence_ref, evidence_file, "
                 "kev, epss, cves, confidence, cvss, cpe, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 scan_id, area, severity, title[:500], hl[0] if hl else None, tool, evidence, efile,
                 int(bool(kev)), epss, json.dumps(cl), confidence, cvss, cpe, fp)
    fid = cur.lastrowid
    for h in hl:
        db.run("INSERT OR IGNORE INTO finding_hosts (finding_id, host) VALUES (?, ?)", fid, h)
    return fid


def hosts_by_finding(db: DB, scan_id: str) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for r in db.all("SELECT fh.finding_id, fh.host FROM finding_hosts fh JOIN findings f ON f.id = fh.finding_id "
                    "WHERE f.scan_id = ? ORDER BY fh.rowid", scan_id):
        out.setdefault(r["finding_id"], []).append(r["host"])
    return out


def as_dict(row, hosts: dict[int, list[str]] | None = None) -> dict:
    """A findings row as a dict with decoded facts: kev -> bool, cves -> list, hosts -> list."""
    d = dict(row)
    if "kev" in d:
        d["kev"] = bool(d["kev"])
    if "cves" in d:
        d["cves"] = json.loads(d["cves"] or "[]")
    if hosts is not None:
        d["hosts"] = hosts.get(d["id"]) or ([d["host"]] if d.get("host") else [])
    return d


def load(db: DB, scan_id: str, *, include_closed: bool = True) -> list[dict]:
    """Every finding of a scan with its facts and hosts decoded."""
    sql = "SELECT * FROM findings WHERE scan_id = ?" + ("" if include_closed else f" AND {OPEN_SQL}")
    hosts = hosts_by_finding(db, scan_id)
    done = resolved_hosts(db, scan_id)
    by: dict[int, dict[str, str]] = {}
    for r in db.all("SELECT fh.finding_id, fh.host, fh.resolved_by FROM finding_hosts fh JOIN findings f ON f.id = fh.finding_id "
                    "WHERE f.scan_id = ? AND fh.resolved_by IS NOT NULL", scan_id):
        by.setdefault(r["finding_id"], {})[r["host"]] = r["resolved_by"]
    return [{**as_dict(r, hosts), "hosts_resolved": done.get(r["id"], []), "hosts_resolved_by": by.get(r["id"], {})} for r in db.all(sql, scan_id)]


def greeted(evidence: str | None) -> str:
    """The "ip:port" a service-auth finding's evidence is about."""
    ref = str(evidence or "")
    if ref.startswith(CENSYS_MARK):
        ref = ref.partition(") ")[2]
    return ref.partition(" ")[0]


def found_ip(evidence: str | None) -> str:
    """The address an intel-cve finding with no cpe was looked up by: its evidence is "ip", "ip · …" or "ip: …"."""
    return str(evidence or "").partition(" ")[0].removesuffix(":")


def likely_cve(title: str) -> str:
    """The CVE of a "Likely-exploited vulnerability …: CVE" finding, else ""."""
    return title.rpartition(": ")[2] if title.startswith("Likely-exploited vulnerability ") else ""


def open_hosts(f: dict) -> list[str]:
    """The hosts an open finding is still open on: the ones it names, less those already resolved within it (#423)."""
    return [h for h in f["hosts"] if h not in f.get("hosts_resolved", ())]


def resolved_hosts(db: DB, scan_id: str) -> dict[int, list[str]]:
    """The hosts already resolved within each finding (#139)."""
    out: dict[int, list[str]] = {}
    for r in db.all("SELECT fh.finding_id, fh.host FROM finding_hosts fh JOIN findings f ON f.id = fh.finding_id "
                    "WHERE f.scan_id = ? AND fh.resolved_at IS NOT NULL ORDER BY fh.rowid", scan_id):
        out.setdefault(r["finding_id"], []).append(r["host"])
    return out


# A finding resolves once every host it covers is resolved (#139); `by` is who resolved the last one.
EVERY_HOST_RESOLVED = "NOT EXISTS (SELECT 1 FROM finding_hosts fh WHERE fh.finding_id = findings.id AND fh.resolved_at IS NULL)"


def _resolve_complete(db: DB, scan_id: str, where: str, args: tuple, by: str) -> int:
    return db.run(f"UPDATE findings SET resolved_from = status, status = 'resolved', resolved_by = ?, status_at = ? "
                  f"WHERE scan_id = ? AND {OPEN_SQL} AND {EVERY_HOST_RESOLVED} AND {where}", by, now(), scan_id, *args).rowcount


def set_host_resolved(db: DB, scan_id: str, finding_id: int, host: str, resolved: bool) -> dict | None:
    """Resolve or reopen one host of a finding by hand (#139). The finding resolves when its last host does, and
    reopens when a host of a resolved finding reopens. None if the finding doesn't cover the host."""
    with db.tx():
        row = db.one("SELECT fh.resolved_at FROM finding_hosts fh JOIN findings f ON f.id = fh.finding_id "
                     "WHERE f.scan_id = ? AND fh.finding_id = ? AND fh.host = ?", scan_id, finding_id, host)
        if row is None:
            return None
        if resolved:
            # a person's resolve is theirs even where a ticket got there first, so reopening the ticket doesn't undo it (#424)
            db.run("UPDATE finding_hosts SET resolved_at = COALESCE(resolved_at, ?), resolved_by = 'manual' "
                   "WHERE finding_id = ? AND host = ?", now(), finding_id, host)
            _resolve_complete(db, scan_id, "id = ?", (finding_id,), "manual")
        else:
            db.run("UPDATE finding_hosts SET resolved_at = NULL, resolved_by = NULL WHERE finding_id = ? AND host = ?", finding_id, host)
            db.run("UPDATE findings SET status = COALESCE(resolved_from, 'observation'), resolved_from = NULL, resolved_by = NULL, "
                   "status_at = ? WHERE scan_id = ? AND id = ? AND status = 'resolved'", now(), scan_id, finding_id)
        f = db.one("SELECT status FROM findings WHERE id = ?", finding_id)
    return {"status": f["status"], "hosts_resolved": resolved_hosts(db, scan_id).get(finding_id, [])}


def reopen_ticket_resolved(db: DB, scan_id: str, host: str) -> int:
    """Take back what a ticket resolved on this host: its mark goes, and so does any finding it left resolved that now has an
    open host, whoever resolved the last one (#417). What a person resolved stays. Run inside the caller's transaction."""
    db.run("UPDATE finding_hosts SET resolved_at = NULL, resolved_by = NULL WHERE host = ? AND resolved_by = 'ticket' "
           "AND finding_id IN (SELECT id FROM findings WHERE scan_id = ?)", host, scan_id)
    return db.run(f"UPDATE findings SET status = COALESCE(resolved_from, 'observation'), resolved_from = NULL, resolved_by = NULL, "
                  f"status_at = ? WHERE scan_id = ? AND id IN (SELECT finding_id FROM finding_hosts WHERE host = ?) "
                  f"AND status = 'resolved' AND NOT ({EVERY_HOST_RESOLVED})", now(), scan_id, host).rowcount


def set_all_hosts_resolved(db: DB, scan_id: str, ids: list[int], resolved: bool) -> None:
    """A whole finding marked resolved resolves every host; set back to open, every host reopens (#139)."""
    marks = ",".join("?" * len(ids))
    if resolved:   # every host becomes 'manual', so a ticket reopening later can't unmark one under a person's resolve
        db.run(f"UPDATE finding_hosts SET resolved_at = COALESCE(resolved_at, ?), resolved_by = 'manual' "
               f"WHERE finding_id IN (SELECT id FROM findings WHERE scan_id = ? AND id IN ({marks}))", now(), scan_id, *ids)
    else:
        db.run(f"UPDATE finding_hosts SET resolved_at = NULL, resolved_by = NULL "
               f"WHERE finding_id IN (SELECT id FROM findings WHERE scan_id = ? AND id IN ({marks}))", scan_id, *ids)


def likely_exploited(f: dict) -> bool:
    """EPSS-flagged and not already on KEV."""
    return not f.get("kev") and (f.get("epss") or 0) >= EPSS_LIKELY


def exploit_tag(f: dict) -> str | None:
    """A prioritisation verdict from the exploitability facts: "act_now" / "verify" / "defer",
    or None for a finding with no CVE (exploitability-by-CVE doesn't apply). Threat first
    (on KEV or EPSS over the likely bar), then severity (CVSS >= 7). CVSS and EPSS are not
    multiplied — CVSS is ordinal."""
    if not f.get("cves"):
        return None
    threat = bool(f.get("kev")) or (f.get("epss") or 0) >= EPSS_LIKELY
    if not threat:
        return "defer"
    cvss = f.get("cvss")
    if f.get("kev") or cvss is None or cvss >= 7:
        return "act_now"
    return "verify"


CRITICAL_FLOOR, HIGH_FLOOR = 70, 45          # the critical and high bands' lower edges (risk._band)
DATA_SERVICE_PORTS = {2375, 6379, 9200, 11211, 27017}   # open = data readable unless auth is on; auth is not checked
# webfiles titles (webfiles.EXPOSED_FILES) of a served secret or repository; any other web file gets no floor
P0_FILE_TITLES = ("Exposed Git repository", "Exposed environment file", "Exposed Subversion metadata", "Credential in a public file: ")
ADMIN_KUDU = "Azure deployment site (Kudu) offers basic sign-in"      # recorded by the admin_pages stage
ADMIN_BASIC = "Admin site uses basic sign-in over the internet"
JS_KEY = "Secret in the site's public code: "                      # recorded by the js_keys stage, then the kind of key and the start of its hash
JS_IDENTITY_POOL = "Cognito identity pool ID in the site's public code"
BADDNS_TOOLS = ("baddns-live", "bbot:baddns")   # confidence parsed from baddns's own CONFIRMED/HIGH/... label


def outlives_host(tool: str | None, title: str | None) -> bool:
    """A finding that taking its host down doesn't end: a secret, or a repository that can hold one, was given out, or the problem is in a cloud account.
    What other tools report (ZAP, BBOT, leak feeds) can expose a secret too, but not reliably enough to tell from the finding."""
    t = title or ""
    return (tool == "webfiles" and t.startswith(P0_FILE_TITLES)) or (tool == "js-keys" and t.startswith((JS_KEY, JS_IDENTITY_POOL))) or tool in ("trufflehog", "buckets")


def p0_floor(f: dict) -> tuple[int, str] | None:
    """The minimum score a finding may have, with its reason, or None. Every scanned host is internet-facing.
    A CVE whose running version was not confirmed (banner-only) floors one band lower: validation counts."""
    if f.get("status") in CLOSED_STATUSES:
        return None
    if f.get("kev"):
        if f.get("confidence") in ("confirmed", "probable"):
            return CRITICAL_FLOOR, "P0: CISA KEV on an internet-facing asset"
        return HIGH_FLOOR, "CISA KEV on an internet-facing asset, version not confirmed"
    tool, sev = f.get("source_tool"), f.get("severity")
    # dnsReaper records only its "confirmed" verdict as high (takeover.DNSREAPER_SEV)
    if (tool == "dnsreaper" and sev in ("critical", "high")) or (tool in BADDNS_TOOLS and f.get("confidence") == "confirmed"):
        return CRITICAL_FLOOR, "P0: confirmed subdomain takeover"
    if tool in BADDNS_TOOLS and sev in ("critical", "high"):
        return HIGH_FLOOR, "possible subdomain takeover, not confirmed"
    if tool == "webfiles" and str(f.get("title") or "").startswith(P0_FILE_TITLES):
        return CRITICAL_FLOOR, "P0: secret or repository file served publicly"
    if tool == "trufflehog" and f.get("confidence") == "confirmed":      # its issuer accepted the key
        return CRITICAL_FLOOR, "P0: leaked secret in a public repository, confirmed live"
    if tool == "service-auth" and f.get("confidence") == "confirmed":   # observed: the greeting was answered with no login
        return CRITICAL_FLOOR, "P0: data service answers without authentication"
    if tool == "admin-pages" and f.get("title") == ADMIN_KUDU:
        return CRITICAL_FLOOR, "P0: deployment site that can run commands prompts for basic sign-in"
    if tool == "admin-pages" and f.get("title") == ADMIN_BASIC:
        return HIGH_FLOOR, "admin site protected only by basic sign-in"
    if tool == "js-keys" and str(f.get("title") or "").startswith(JS_KEY):
        return HIGH_FLOOR, "key readable by anyone who opens the site; not tested"
    if tool == "js-keys" and str(f.get("title") or "").startswith(JS_IDENTITY_POOL):
        return HIGH_FLOOR, "identity pool that may give cloud credentials to guests; not tested"
    if tool == "attacker-ips":
        return HIGH_FLOOR, "IP address on a published attacker list; it may have been reassigned since"
    port = str(f.get("evidence_ref") or "").rpartition(":")[2]
    if tool in ("internetdb", "internetdb-extra", "censys", "naabu") and port.isdigit() and int(port) in DATA_SERVICE_PORTS:
        return HIGH_FLOOR, "data service reachable from the internet; authentication not checked"
    return None


def top_priority(f: dict) -> bool:
    """Whether the finding has a score floor while it is open, whatever its status is now."""
    return p0_floor({**f, "status": "observation"}) is not None


def dismissal_refusal(rows: list[dict], ids: list[int], status: str | None, note: str | None) -> str | None:
    """Why this change to a false positive, or to its note, can't be made (#516); None when it can. `note` is stripped."""
    top = [r for r in rows if top_priority(r)]
    if status == DISMISSED and top:
        if len(set(ids)) > 1:
            return ("a top-priority finding can't be marked as a false positive with others: decide it on its own "
                    f"(finding {', '.join(str(r['id']) for r in top[:20])}{' and more' if len(top) > 20 else ''})")
        if not note:
            return "a top-priority finding needs a note to be a false positive: say what you checked"
    if status is None and note == "" and any(r["status_reason"] and (r["status_reason"] == "other" or top_priority(r)) for r in rows):
        return "a false positive marked 'other', or on a top-priority finding, needs its note: change it, or set another status first"
    return None


CENSYS_MARK = "(checked because Censys listed the port on "      # in front of the evidence, which ends in the port


def censys_mark(ips: list[str]) -> str:
    return f"{CENSYS_MARK}{', '.join(ips)}) " if ips else ""


# ---- migration 010: lift facts out of the titles of findings written before they were fields ----------

_KEV_TITLE = re.compile(r"CISA KEV|known-exploited", re.I)
_EPSS_TITLE = re.compile(r"EPSS\s+(\d+)%", re.I)
_FACT_SUFFIX = re.compile(r" \((?:CISA KEV|EPSS \d+%)[^)]*\)(?=: CVE-)")


def _legacy_confidence(title: str, area: str) -> str | None:
    if area != "vulns":
        return None
    t = (title or "").lower()
    if "version confirmed in affected range" in t:
        return "confirmed"
    if "version from page fingerprint" in t or re.search(r"\bfor [a-z].*\d+\.\d", t):
        return "probable"
    return "unconfirmed"


def legacy_facts(title: str, area: str, host: str | None, evidence: str | None) -> dict:
    """What a pre-010 finding's title and host string encoded, as fields; plus its rewritten title."""
    m = _EPSS_TITLE.search(title or "")
    return {
        "kev": bool(_KEV_TITLE.search(title or "")),
        "epss": int(m.group(1)) / 100 if m else None,
        "cves": sorted({c.upper() for c in CVE_RE.findall(f"{title} {evidence or ''}")}),
        "confidence": _legacy_confidence(title, area),
        "hosts": [h.strip() for h in (host or "").split(",") if h.strip()],
        "title": _FACT_SUFFIX.sub("", title or ""),
    }


def apply_ticket_state(db: DB, scan_id: str, host: str, state: str, expect_ticket: str | None = None) -> dict:
    """Mirror a host's linked ticket onto its findings (#31), on a change from the last state seen.

    closed: the open findings naming the host become resolved (resolved_by 'ticket', earlier status kept),
    but a finding that names several hosts only once every one of them is resolved, by its ticket or by hand (#139).
    open after closed: the host is open again in the findings its ticket resolved it in, and so are those findings,
    whoever resolved their last host (#417); a host or a whole finding resolved by hand stays. 'unknown' and 'none'
    change nothing. Findings are the ones the ticket listed: this scan's, naming `host`.
    expect_ticket: the ticket `state` was read from; if the host has been re-linked since, nothing changes.
    """
    names_host = "id IN (SELECT finding_id FROM finding_hosts WHERE host = ?)"
    out = {"resolved": 0, "reopened": 0}
    if state not in ("open", "closed"):
        return out
    with db.tx():                          # read and act in one transaction, so two polls can't both act on a change
        row = db.one("SELECT ticket, ticket_state FROM triage WHERE scan_id = ? AND host = ?", scan_id, host)
        if not row or row["ticket_state"] == state or (expect_ticket is not None and row["ticket"] != expect_ticket):
            return out
        db.run("UPDATE triage SET ticket_state = ? WHERE scan_id = ? AND host = ?", state, scan_id, host)
        if state == "closed":   # this host is resolved in each open finding naming it; a finding goes once all its hosts have
            db.run(f"UPDATE finding_hosts SET resolved_at = ?, resolved_by = 'ticket' WHERE host = ? AND resolved_at IS NULL "
                   f"AND finding_id IN (SELECT id FROM findings WHERE scan_id = ? AND {OPEN_SQL})", now(), host, scan_id)
            out["resolved"] = _resolve_complete(db, scan_id, names_host, (host,), "ticket")
        elif row["ticket_state"] == "closed":
            out["reopened"] = reopen_ticket_resolved(db, scan_id, host)
    return out
