"""How findings group into issues: the issue title and key, the tags a link filters on, and tech display names.
"""
from __future__ import annotations

from collections.abc import Callable

from .. import findings as fmod
import re
from collections.abc import Iterable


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
        out: list[str] = []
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
SEV_ORDER = fmod.SEV_ORDER
VCONF_ORDER = ("confirmed", "probable", "unconfirmed")
VCONF_RANK = {"confirmed": 0, "probable": 1, "unconfirmed": 2}


RISKY_TOOLS = ("internetdb", "internetdb-extra", "censys", "naabu")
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


# saved titles named the sources, so a token added or removed renamed the finding (#453)
_CLOSED_PORTS_RE = re.compile(r"^\d+ ports? (?:Shodan (?:or Censys )?lists|listed) as open are closed now$")


def _ident(title: str) -> str:
    t = _CLOSED_PORTS_RE.sub("ports listed as open are closed now", INSTANCES_RE.sub("", title))
    return t.split(" Confidence: [", 1)[0].rstrip(" .")


def finding_keys(r) -> list[tuple]:
    """How a finding is recognised in another scan (#265): its fingerprint, then the old (area, title, first host)
    key, so a row without a fingerprint, or a finding whose host set changed, still matches as it used to."""
    t = ("title", r["area"], _ident(r["title"]), r["host"] or "")
    fp, _, tag = (r["fingerprint"] or "").partition(":")
    if tag:        # one secret's finding (#304): another secret has the same title, so no title key
        return [("fp", r["fingerprint"])]
    return [("fp", fp), t] if fp else [t]


def lookup_keys(r) -> list[tuple]:
    """finding_keys to search another scan with. A tagged finding also finds its row from before tags existed, so that
    row's verdict isn't lost; finding_keys, which rows are filed under, keeps two tagged secrets apart."""
    fp, _, tag = (r["fingerprint"] or "").partition(":")
    return finding_keys(r) + (finding_keys({**dict(r), "fingerprint": fp}) if tag else [])


def first_match(r, index: dict, taken: dict, ident=lambda v: v) -> tuple | None:
    """The first of r's lookup_keys in `index`, or None. A row from before tags can't say which secret it was, so only the
    first tag to reach it takes it (`taken`: that row's `ident` -> the taker's fingerprint)."""
    own = finding_keys(r)
    return next((k for k in lookup_keys(r) if k in index and (k in own or taken.setdefault(ident(index[k]), r["fingerprint"]) == r["fingerprint"])), None)


def finding_key(r) -> tuple:
    """The one key to compare findings by across scans: the fingerprint, or the title key where there is none."""
    return finding_keys(r)[0]


def aligned_keys(rows: list, against: Iterable[tuple] = ()) -> list[tuple]:
    """finding_key per row, but a row that matches a row of `against` (pairs of (row, key), from another scan) takes
    that row's key, by any of its finding_keys(): the same match stamp_first_seen makes. So a host joining a
    finding, which changes its fingerprint, doesn't make it new in a comparison of two scans."""
    idx: dict = {}
    for r, k in against:
        for kk in finding_keys(r):
            idx.setdefault(kk, k)
    taken: dict = {}
    return [idx[k] if (k := first_match(r, idx, taken)) else finding_key(r) for r in rows]


# ---- tags: what a link's filter means ------------------------------------------------------------
# Each overview count and the findings list its link opens use the same predicate, so they can't disagree.
# A finding carries every tag that holds for it; the UI filters on `tag`, it never re-derives the meaning.
_SEV_MED_UP = ("critical", "high", "medium")
TAGS: dict[str, Callable[[dict], bool]] = {
    # BBOT's baddns and dnsReaper flag dangling DNS; dnsReaper's "unlikely" (low) ones don't count
    "takeover": lambda f: f["source_tool"] in TAKEOVER_TOOLS and f["severity"] != "low",
    "risky_service": lambda f: f["source_tool"] in RISKY_TOOLS and f["severity"] in _SEV_MED_UP,
    "kev": lambda f: bool(f["kev"]),
    "likely_exploited": fmod.likely_exploited,
    "leak": lambda f: f["source_tool"] in ("leakix", "spiderfoot") and f["severity"] in ("critical", "high"),
    "attacker_list": lambda f: f["source_tool"] == "attacker-ips",
    "admin_page": lambda f: f["source_tool"] == "admin-pages" and f["severity"] != "info",
    "js_key": lambda f: f["source_tool"] == "js-keys" and f["severity"] != "info",
    "cert_expired": lambda f: f["area"] == "tls" and f["title"].startswith("Expired"),
    "cert_expiring": lambda f: f["area"] == "tls" and "expires within 30 days" in f["title"],
    "domain_expired": lambda f: f["source_tool"] == "rdap" and f["title"] == "Domain registration has expired",
    "domain_expiring": lambda f: f["source_tool"] == "rdap" and f["title"] == "Domain registration expires within 30 days",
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
# floored at critical whatever the asset (#422): a public secret or repository, an open data service, a KEV CVE on a version that
# was read... A confirmed takeover is too, but has its own rating rule
TAGS["always_critical"] = lambda f: (fmod.p0_floor(f) or (0,))[0] >= fmod.CRITICAL_FLOOR and not TAGS["takeover"](f)
TAGS["cert_expiry"] = lambda f: TAGS["cert_expired"](f) or TAGS["cert_expiring"](f)


def tags_for(f: dict) -> list[str]:
    return [t for t, pred in TAGS.items() if pred(f)]


def issue_key(f: dict) -> str:
    """The issue a finding belongs to: one problem, in one area, however many hosts and severities it spans."""
    return f"{f['area']}|{group_title(f['title'])}"


def build_issues(findings: list[dict]) -> list[dict]:
    """Group findings (closed ones excluded: false positives and resolved) into issues: one per (area, group), at its worst severity,
    with the count of distinct hosts, a per-severity breakdown and a representative finding for the detail pane. `hosts`
    and `count` are the ones still open (#430); `hosts_resolved` are those the issue names that no longer are."""
    groups: dict[str, dict] = {}
    for f in findings:
        if f.get("status") in fmod.CLOSED_STATUSES:
            continue
        k = issue_key(f)
        g = groups.setdefault(k, {"key": k, "title": group_title(f["title"]), "area": f["area"], "severity": f["severity"],
                                  "tool": f["source_tool"], "hosts": set(), "named": set(), "fid": f["id"], "findings": 0,
                                  "by_severity": {}, "kev": False, "tags": set()})
        if SEV_ORDER.get(f["severity"], 9) < SEV_ORDER.get(g["severity"], 9):
            g["severity"] = f["severity"]
        g["hosts"].update(fmod.open_hosts(f))
        g["named"].update(f["hosts"])
        g["fid"] = min(g["fid"], f["id"])
        g["findings"] += 1
        g["by_severity"][f["severity"]] = g["by_severity"].get(f["severity"], 0) + 1
        g["kev"] = g["kev"] or bool(f.get("kev"))
        g["tags"].update(tags_for(f))
    out = []
    for g in groups.values():
        done = sorted(g.pop("named") - g["hosts"])
        out.append({**g, "hosts": sorted(g["hosts"]), "hosts_resolved": done, "count": max(len(g["hosts"]), 1), "tags": sorted(g["tags"])})
    out.sort(key=lambda g: (SEV_ORDER.get(g["severity"], 9), g["area"], g["title"]))
    return out


def affected_hosts(members: list[dict]) -> set[str]:
    """The hosts these findings mean: those each is still open on (#428), or every one it names once closed."""
    return {h for m in members for h in (m["hosts"] if m.get("status") in fmod.CLOSED_STATUSES else fmod.open_hosts(m))}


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
