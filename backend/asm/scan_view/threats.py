"""Every kind of threat the app knows how to look for, each with what this scan found, how sure it is of it, or why it can't tell (#597).
The states and their reasons are the exposure catalogue's.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from .. import confidence
from ..findings import likely_exploited
from .catalogue import NO_RECORD, Kind, build_row, missed_units, of_tool, summary_of
from .grouping import TAGS, TAKEOVER_TOOLS
from .model import ScanView

_CVE = ("intel", "ports", "tech")      # the addresses and the software versions whose CVEs are looked up
_NEW_ISSUER_DAYS = 90                  # as far back as the new_certs stage looks
_CVE_ALSO = ("cloudlist",)              # more addresses to look up
_MINOR = ("low", "info")
_GIT = ("bbot:git", "bbot:gitdumper")
_NO_PATH = "What the scan found gives no path of this kind"


def _web_flaw(f: dict) -> bool:
    tool = f["source_tool"] or ""
    return f["severity"] not in _MINOR and (tool in ("zap", "api-docs") or tool.startswith("bbot:") and tool not in (*TAKEOVER_TOOLS, *_GIT))


def _secret_file(f: dict) -> bool:
    return f["source_tool"] in _GIT or (f["source_tool"] == "webfiles" and f["title"].startswith(("Exposed ", "Credential in a public file")))


THREATS = (
    Kind("kev", "Weak software", "Known-exploited vulnerabilities", _CVE, also=_CVE_ALSO, finding=lambda f: f["area"] == "vulns" and bool(f["kev"]), none="No CVE listed for your software or addresses is on CISA's list"),
    Kind("likely_exploited", "Weak software", "Likely-exploited vulnerabilities", _CVE, also=_CVE_ALSO, finding=lambda f: f["area"] == "vulns" and likely_exploited(f), none="No CVE listed for your software or addresses has a high exploit score"),
    Kind("other_cves", "Weak software", "Other vulnerabilities", _CVE, also=_CVE_ALSO, finding=lambda f: f["area"] == "vulns" and not f["kev"] and not likely_exploited(f), none="No other CVE is listed for your software or addresses"),
    Kind("web_flaws", "Weak software", "Weaknesses in your web pages", ("zap", "bbot_light"), _web_flaw, none="Nothing above low in the checks that ran. Attack probes run only if you turn them on", extra=("api_docs",)),
    Kind("tls_flaws", "Weak software", "Weak encryption and bad certificates", ("tls", "tls_deep"), lambda f: f["area"] == "tls" and f["severity"] not in _MINOR, none="Nothing above low"),

    Kind("takeover", "Open doors", "Subdomain takeover", ("bbot_light", "takeover"), lambda f: f["source_tool"] in TAKEOVER_TOOLS),
    Kind("risky_services", "Open doors", "Risky services in reach", ("ports",), TAGS["risky_service"], none=NO_RECORD, extra=("port_check",), also=("cloudlist", "cloud")),
    Kind("open_services", "Open doors", "Data services that need no login", ("service_auth",), of_tool("service-auth"), none="Every one that answered asked for a login", also=("cloudlist", "ports", "cloud", "port_check")),
    Kind("open_agents", "Open doors", "AI agents that need no login", ("agent_probe",), of_tool("agent-probe"), none="Every one that answered asked for a login"),
    Kind("open_storage", "Open doors", "Open cloud storage", ("buckets",), of_tool("buckets")),
    Kind("weak_admin", "Open doors", "Admin pages in reach", ("admin_pages",), TAGS["admin_page"]),

    Kind("code_secrets", "Stolen or leaked", "Secrets in GitHub repositories", ("code_secrets",), of_tool("trufflehog")),
    Kind("js_keys", "Stolen or leaked", "Keys in your sites' JavaScript", ("js_keys",), TAGS["js_key"]),
    Kind("web_files", "Stolen or leaked", "Secrets and repositories on your web servers", ("webfiles",), _secret_file, none="None of the files it looks for is public"),
    Kind("breaches", "Stolen or leaked", "Accounts in known breaches", ("hibp",), lambda f: f["area"] == "people", none="No breach is listed for your domains"),
    Kind("leaks", "Stolen or leaked", "Leaks seen by other scanners", ("feeds",), lambda f: f["source_tool"] == "leakix" and f["area"] == "exposure", none="LeakIX has no record of one"),
    Kind("osint", "Stolen or leaked", "Mentions found by SpiderFoot", ("spiderfoot",), lambda f: f["source_tool"] == "spiderfoot" and f["area"] == "intel"),

    Kind("lookalikes", "Impersonation", "Lookalike domains with mail", ("lookalikes",), of_tool("dnstwist")),
    Kind("new_lookalikes", "Impersonation", "Newly registered lookalikes", ("squat",), of_tool("opensquat")),
    Kind("live_lookalikes", "Impersonation", "Live pages on lookalike domains", ("lookalikes", "urlscan"), TAGS["live_lookalike"], none="urlscan.io has no record of one", also=("squat",)),
    Kind("spoofing", "Impersonation", "Email spoofing", ("email",), lambda f: f["area"] == "email" and any(w in f["title"] for w in ("DMARC", "SPF", "sends no mail"))),
    Kind("issuers", "Impersonation", "Certificates from a new issuer", ("new_certs",), none="Every issuer of the last 90 days has issued for you before"),

    Kind("attacker_ips", "Infrastructure", "Addresses on attacker lists", ("attacker_ips",), of_tool("attacker-ips"), also=("cloudlist",), none="No list built into the app names one of your addresses"),
    Kind("domain_loss", "Infrastructure", "Losing a domain", ("registration",), of_tool("rdap")),

    Kind("path_agent", "Attack paths", "Abuse of AI agents", ("bbot_light", "takeover"), path="agent-abuse", none=_NO_PATH),
    Kind("path_breach", "Attack paths", "Break-in", _CVE, also=_CVE_ALSO, path="breach", none=_NO_PATH),
    Kind("path_exfiltration", "Attack paths", "Data theft", ("bbot_light", "webfiles"), path="exfiltration", none=_NO_PATH, extra=("js_keys", "code_secrets"), also=("feeds", "spiderfoot")),
    Kind("path_lateral", "Attack paths", "Movement between hosts", ("tls", "bbot_light"), path="lateral", none=_NO_PATH),
    Kind("path_phishing", "Attack paths", "Phishing", ("email", "lookalikes", "takeover"), path="phishing", none=_NO_PATH),
    Kind("path_ddos", "Attack paths", "Denial of service", ("bbot_light", "cdn"), path="ddos", none=_NO_PATH),
)


def build_threats(v: ScanView, paths: dict, shared: set[str] | None) -> list[dict]:
    """A row for each of THREATS. paths: attackpaths.simulate(). shared: as build_catalogue takes it."""
    by_id, left_out = {f["id"]: f for f in v.findings}, missed_units(v, shared or ())
    return [_row(v, k, paths, by_id, left_out) for k in THREATS]


def _row(v: ScanView, k: Kind, paths: dict, by_id: dict[int, dict], left_out: dict[str, int]) -> dict:
    other = []
    for p in paths["paths"] if k.path else ():
        if p["category"] == k.path:
            level, why = confidence.of_path(p, by_id)
            other.append({"host": next(iter(p["nodes"]), None), "hosts": len(p["nodes"]), "finding": None, "path": p["id"], "severity": p["severity"], "text": p["title"], "confidence": level, "why": why})
    if k.key == "issuers":
        other = _new_issuers(v)
    broken = [("Attack paths", "one kind couldn't be worked out")] if k.path and paths.get("failed") else []
    if k.stages == _CVE and (feeds := v.stages.get("feeds")):
        said = summary_of(feeds)
        if feeds["status"] == "failed" or said.get("netlas_unanswered") or any(w.startswith("Netlas") for w in said.get("over_limit", [])):
            broken.append(("Exposure feeds", "Netlas, which lists CVEs too, wasn't fully asked"))
    row = build_row(v, k, left_out, other, broken)
    items: dict[object, dict] = {}
    for i in row["items"]:                  # one threat however many hosts it is on, as Findings lists it
        if (f := by_id.get(i["finding"])) is None:
            items[len(items), "other"] = i
        elif f["id"] in items:
            items[f["id"]]["hosts"] += 1
        else:
            level, why = confidence.of_finding(f)
            items[f["id"]] = {**i, "hosts": 1, "path": None, "confidence": level, "why": why}
    return {**row, "items": list(items.values()), "count": len(items)}


def _new_issuers(v: ScanView) -> list[dict]:
    summary = summary_of(v.stages.get("new_certs"))
    since = (datetime.fromisoformat(v.scan["created_at"]) - timedelta(days=_NEW_ISSUER_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    new = sorted({(c["domain"], c["issuer"]) for c in summary.get("recent", []) if c["issuer_since"] >= since})
    return [{"host": domain, "hosts": 1, "finding": None, "path": None, "severity": None, "text": f"First certificate from {issuer} in the last 90 days",
             "confidence": "probable", "why": "crt.sh, a search of the public certificate logs, lists it. It may well be one of yours"} for domain, issuer in new]
