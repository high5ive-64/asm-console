"""Every kind of exposure the app knows how to look for, and what this scan can say about each: found, nothing found, or why it
can't tell. Read from what the scan saved; it sends nothing and changes no score.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass

from .. import findings as fmod
from ..findings import ADMIN_BASIC
from ..stages import STAGES
from ..surface import MANAGEMENT_PORTS, is_agent_surface, peripheral_role
from .age import unvisited
from .grouping import SEV_ORDER, TAGS, TAKEOVER_TOOLS
from .model import FINISHED, TURNED_OFF, ScanView, unrecorded

_STAGES = {s.key: s for s in STAGES}

# What a row can say. Only "none" means that everything behind it looked and found nothing; "no_record" that Shodan, all a port
# has behind it, lists none.
STATES = ("found", "none", "no_record", "partial", "failed", "pending", "not_set_up", "off", "nothing_to_check", "not_in_scan")
# reasons the stages give for skipping themselves that a person can put right (scan_run/stages); any other means they had nothing to look at
NO_RECORD = "Shodan has no record of one. That doesn't prove none is open"
_SETUP = ("key saved", "keys saved", "GitHub organisation", "sidecar", "installed in this image", "disabled", "lists expired")


@dataclass(frozen=True)
class Kind:
    key: str
    group: str
    label: str
    stages: tuple[str, ...]                                # each must have looked everywhere before "nothing found"
    finding: Callable[[dict], bool] = lambda f: False      # which open findings are this
    ports: frozenset[int] = frozenset()                    # which ports on your own hosts are this
    sign_in: tuple[str, ...] = ()                          # which sign-in pages are this (signin.KINDS)
    host: Callable[[str], bool] = lambda h: False          # which host names are this
    none: str = "Nothing found"                            # all a clean result proves
    extra: tuple[str, ...] = ()                            # opt-in stages that would tell more
    also: tuple[str, ...] = ()                             # stages that feed these: a gap in one that ran is a gap here
    path: str = ""                                         # which attack paths are this (attackpaths.CATEGORIES)


def of_tool(*tools: str, above_info: bool = False) -> Callable[[dict], bool]:
    return lambda f: f["source_tool"] in tools and not (above_info and f["severity"] == "info")


def of_title(tool: str, *words: str) -> Callable[[dict], bool]:
    return lambda f: f["source_tool"] == tool and any(w in f["title"] for w in words)


def _ports(key: str, group: str, label: str, ports: set[int], finding: Callable[[dict], bool] = lambda f: False, extra: tuple[str, ...] = ()) -> Kind:
    # cloudlist, cloud: the addresses you pasted or listed from your cloud, which the ports stage leaves to them
    return Kind(key, group, label, ("ports",), finding, frozenset(ports), extra=("port_check", *extra), also=("cloudlist", "cloud"),
                none=NO_RECORD)


_MANAGED = {name: {p for p, n in MANAGEMENT_PORTS.items() if n == name} for name in MANAGEMENT_PORTS.values()}
_WEB = ("bbot_light",)      # which hosts are live, so which the web checks visit

KINDS = (
    Kind("storage", "Data", "Cloud storage buckets", ("buckets",), of_tool("buckets")),
    _ports("databases", "Data", "Databases and caches", {1433, 1521, 3306, 5432, 5984, 6379, 7000, 7001, 8086, 9042, 9200, 9300, 11211, 27017, 27018, 28015},
           lambda f: f["source_tool"] == "service-auth" and not f["title"].startswith("Docker"), ("service_auth",)),
    _ports("queues", "Data", "Message queues", {1883, 4222, 5671, 5672, 8883, 9092, 15672, 61616}),
    _ports("file_sharing", "Data", "File sharing (SMB, NFS, FTP)", {21, 69, 111, 135, 139, 445, 873, 2049}),
    Kind("web_files", "Data", "Files that shouldn't be public", ("webfiles",), of_tool("webfiles", "bbot:git", "bbot:gitdumper")),
    Kind("leaks", "Data", "Leaks seen by other scanners", ("feeds",), lambda f: TAGS["leak"](f) or (f["source_tool"] == "leakix" and f["area"] == "exposure"), none="LeakIX has no record of one"),

    Kind("sso", "Sign-in", "Single sign-on", ("tech",), sign_in=("provider",), none="No front page sends people to a known sign-in provider"),
    Kind("vpn", "Sign-in", "VPN and remote access", ("tech", "ports"), ports=frozenset({500, 1194, 1701, 1723, 4500}), sign_in=("remote",), also=("cloudlist", "cloud"),
         none="No known product's page on a front page, and Shodan has no record of a VPN port"),
    Kind("passwords", "Sign-in", "Password forms", ("tech",), sign_in=("form",), none="None on a front page. Pages drawn by JavaScript can't be read"),
    Kind("prompts", "Sign-in", "Browser sign-in prompts", ("tech",), lambda f: f["title"] == ADMIN_BASIC, sign_in=("prompt",), none="None on a front page"),

    Kind("admin_pages", "Administration", "Admin pages", ("admin_pages",), TAGS["admin_page"]),
    _ports("ssh", "Administration", "SSH", _MANAGED["SSH"]),
    _ports("remote_desktop", "Administration", "Remote desktop (RDP, VNC)", _MANAGED["RDP"] | _MANAGED["VNC"]),
    _ports("remote_shell", "Administration", "Telnet and WinRM", _MANAGED["Telnet"] | _MANAGED["WinRM"]),
    _ports("other_web", "Administration", "Web pages on unusual ports", {8000, 8008, 8080, 8081, 8443, 8888, 9090, 9443, 10000}),
    _ports("containers", "Administration", "Docker and Kubernetes", _MANAGED["Docker API"] | _MANAGED["Kubernetes API"] | _MANAGED["Kubernetes kubelet"] | {2379},
           lambda f: f["source_tool"] == "service-auth" and f["title"].startswith("Docker"), ("service_auth",)),

    Kind("apis", "Applications", "API descriptions and GraphQL", ("api_docs",),
         lambda f: (f["source_tool"] == "api-docs" and "SAML" not in f["title"]) or (f["source_tool"] == "bbot:nuclei" and "swagger" in f["title"].lower())),
    Kind("saml", "Applications", "SAML metadata", ("api_docs",), of_title("api-docs", "SAML")),
    Kind("agents", "Applications", "AI agents and MCP servers", _WEB, of_tool("agent-probe"), host=is_agent_surface,
         none="No host is named like one", extra=("agent_probe",)),
    Kind("js_keys", "Applications", "Keys in your sites' JavaScript", ("js_keys",), TAGS["js_key"]),
    _ports("mail", "Applications", "Mail servers", {25, 110, 143, 465, 587, 993, 995}),

    Kind("code_secrets", "Code", "Secrets in GitHub repositories", ("code_secrets",), of_tool("trufflehog")),

    Kind("takeover", "Names and trust", "Subdomain takeover", ("bbot_light", "takeover"), lambda f: f["source_tool"] in TAKEOVER_TOOLS),
    Kind("certificates", "Names and trust", "Certificates and TLS", ("tls", "tls_deep"), lambda f: f["area"] == "tls"),
    Kind("domain_expiry", "Names and trust", "Domain registration", ("registration",), of_tool("rdap")),
    Kind("spoofing", "Names and trust", "Email spoofing", ("email",), lambda f: f["area"] == "email"),
    Kind("private_dns", "Names and trust", "Private addresses in public DNS", ("dns",), of_title("dnsx", "private/internal address")),
    Kind("legacy", "Names and trust", "Old and retired hosts", _WEB, host=lambda h: peripheral_role(h) == "legacy", none="No host is named like one"),

    _ports("industrial", "Industrial", "Industrial control (Modbus, S7, BACnet)", {102, 502, 1911, 2404, 4840, 20000, 44818, 47808}),
)

# what the app has no check for, so that no row reads as covering it
NO_CHECK = ("Mobile apps", "Public container images", "Servers hidden behind a CDN that answer directly")


# these report how many of their requests got no answer; nothing else they keep says so
COUNTS_UNANSWERED = ("buckets", "feeds", "hibp", "lookalikes", "spiderfoot", "tech", "urlscan")


def _upstream(v: ScanView, key: str) -> list[str]:
    """What broke in the stages that find the hosts this one looks at, however far back."""
    behind: set[str] = set()
    todo = [key]
    while todo:
        new = set(_STAGES[todo.pop()].deps) - behind
        behind |= new
        todo += new
    if key in ("bbot_light", "tech"):        # they don't wait for the hosts found late, so those are missing from what they saw
        behind.add("reenrich")
    out = []
    first, late = v.stages.get("bbot_light"), v.stages.get("reenrich")
    if "bbot_light" in behind and (first is None or first["status"] != "done" or summary_of(first).get("partial_passes")):
        out.append("the stage that finds live hosts didn't finish")
    if "reenrich" in behind and late is not None:
        said = summary_of(late)
        if late["status"] not in ("done", "skipped") or said.get("partial_passes"):
            out.append("the stage that adds hosts found late didn't finish")
        if n := said.get("not_looked_up"):
            out.append(f"{n} host{'s' if n != 1 else ''} found late couldn't be looked up")
        if key == "tech" and (n := len(said["reached"].get("web", [])) if "reached" in said else said.get("added_live")):      # added_live is the last run's alone
            out.append(f"{n} live host{'s' if n != 1 else ''} found late {'were' if n != 1 else 'was'} not visited")
    return out


def summary_of(row: Mapping | None) -> dict:
    return json.loads(row["summary"] or "{}") if row else {}


def _state(v: ScanView, key: str, left_out: Mapping[str, int]) -> tuple[str, str] | None:
    """Why this stage can't be said to have looked everywhere, or None when it can."""
    stage, row = _STAGES[key], v.stages.get(key)
    if row is None:
        status, summary = unrecorded(stage, v.scan["status"] in FINISHED)
    else:
        status, summary = row["status"], summary_of(row)
    if status in ("pending", "waiting", "running"):
        return "pending", "Still running" if status == "running" else "Not started yet"
    if status == "not_run":
        ended = "This check was added to the app after this scan ran" if v.scan["status"] == "completed" else "The scan ended before this check started"
        return "not_in_scan", ended
    if status == "skipped":
        reason = summary.get("reason") or "skipped"
        if reason == TURNED_OFF:
            return "off", "Turned off for this scan"
        if any(w in reason for w in _SETUP):
            return "not_set_up", f"Skipped: {reason}"
        if "didn't answer" in reason or "no registry" in reason:
            return "failed", f"Skipped: {reason}"
        if "confirmation" in reason:
            return "off", f"Skipped: {reason}"
        late = _upstream(v, key)      # "no live hosts" means little when the stage that finds them broke
        return ("failed", f"Skipped: {reason}, and {late[0]}") if late else ("nothing_to_check", f"Skipped: {reason}")
    if status != "done":
        return "failed", "Failed" if status == "failed" else "Didn't finish"
    why = _upstream(v, key)
    if summary.get("partial_passes"):
        why.append("part of it broke off")
    if n := left_out.get(key):
        why.append(f"{n} check{'s' if n != 1 else ''} left out or not answered")
    if key in COUNTS_UNANSWERED and "unanswered" not in summary:
        why.append("this scan is from before the app counted the requests that got no answer")
    if n := summary.get("unanswered"):
        why.append(f"{n} request{'s' if n != 1 else ''} got no answer")
    if n := summary.get("hosts_not_checked"):
        why.append(f"{n} host{'s' if n != 1 else ''} not checked")
    if n := summary.get("hosts_partly_read"):
        why.append(f"{n} host{'s' if n != 1 else ''} only partly read")
    if key == "tls" and summary.get("hosts") == 0:
        why.append("no host answered")
    if key == "tls_deep" and (n := len([h for h in summary.get("tested", "").split(", ") if h]) - summary.get("hosts", 0)) > 0:
        why.append(f"{n} host{'s' if n != 1 else ''} gave no result")
    if key == "intel" and (n := summary.get("epss_unavailable")):
        why.append(f"no exploit score for {n} CVE{'s' if n != 1 else ''}")
    if key == "new_certs" and any(cut and cut[0] for cut in summary.get("left_out", {}).values()):      # those from new issuers are kept first
        why.append("more certificates from new issuers than it lists")
    if key == "service_auth" and (n := summary.get("undecided", summary.get("unknown", 0) - len(summary.get("no_answer", [])))) > 0:
        why.append(f"{n} service{'s' if n != 1 else ''} didn't show whether a login is needed")
    if summary.get("zones_failed"):
        why.append("your Cloudflare zones couldn't be read")
    if n := summary.get("not_picked"):
        why.append(f"{n} host{'s' if n != 1 else ''} you didn't pick for it")
    if key in ("registration", "new_certs") and (n := summary.get("not_checked")):
        why.append(f"{n} domain{'s' if n != 1 else ''} not checked")
    if key == "feeds" and "LeakIX" in summary.get("no_key", []):      # Netlas, the other feed, reports no leaks
        why.append("no key for LeakIX")
    if summary.get("incomplete"):
        why.append("not every repository or key was checked")
    if summary.get("modules_dropped"):
        why.append("a BBOT module didn't load")
    why += [f"limits left out {w}" for w in summary.get("over_limit", []) if not w.startswith("Netlas")]      # as above
    text = "; ".join(why)
    return ("partial", text[0].upper() + text[1:]) if why else None


def _own_ports(a: Mapping, shared: set[str] | None, closed: Mapping[str, set[int]]) -> dict[int, str]:
    """{port: what to say} for the ports listed for this host, without those of someone else's platform and those the port check found
    closed. The list is one per host: with several addresses, whose port it is, or which was closed, can't be told."""
    ips = json.loads(a["ips"])
    if shared is None or a["cdn"] or a["third_party"] or (ips and shared.issuperset(ips)):
        return {}
    gone = closed.get(a["host"], set()) if len(ips) == 1 else set()
    note = " (on this host, or on a shared platform its name also points at)" if shared.intersection(ips) else ""
    return {int(p): f"Port {p}{note}" for p in json.loads(a["ports"]) if int(p) not in gone}


def build_row(v: ScanView, k: Kind, left_out: Mapping[str, int], other: Collection[dict] = (), broken: Collection[tuple[str, str]] = (), *, pages: list[dict] | None = None,
              ports: Mapping[str, dict[int, str]] | None = None, closed: Collection[int] = ()) -> dict:
    """What the scan can say about one kind. other: what it found that is neither a finding, a port, a page nor a name. broken: (what, why) more of it may be missing."""
    every = [f for f in v.findings if k.finding(f) or _port_of(f) in k.ports]
    found = [f for f in every if f["status"] not in fmod.CLOSED_STATUSES]
    told = {(h, _port_of(f)) for f in every for h in f["hosts"] or [f["host"]]}      # a closed finding's port isn't listed again as new
    items = [{"host": h, "finding": f["id"], "severity": f["severity"], "text": f["title"]} for f in found for h in fmod.open_hosts(f) or [f["host"]]]
    for a in v.assets:
        items += [{"host": a["host"], "finding": None, "severity": None, "text": text}
                  for p, text in sorted((ports or {}).get(a["host"], {}).items()) if p in k.ports and (a["host"], p) not in told]
        if k.host(a["host"]) and not any(i["host"] == a["host"] for i in items):
            items.append({"host": a["host"], "finding": None, "severity": None, "text": "From its name"})
    items += [{"host": p["host"], "finding": None, "severity": None, "text": p["name"] or "Sign-in page"} for p in pages or [] if p["kind"] in k.sign_in]
    items += other
    items.sort(key=lambda i: (SEV_ORDER.get(i["severity"], 9), i["host"] or "", i["text"]))

    said = {s: _state(v, s, left_out) for s in k.stages}
    if k.sign_in and pages is None and (said["tech"] or ("partial",))[0] == "partial":
        said["tech"] = ("not_in_scan", "This scan kept no readable list of sign-in pages")
    looked = any(g is None or g[0] == "partial" for g in said.values())      # at least one of them looked somewhere
    gaps = [(_STAGES[s].title, *g) for s, g in said.items() if g]
    if looked or any(g and g[0] == "nothing_to_check" for g in said.values()):       # nothing to check may be because a feeding stage failed
        for s in (*k.also, *k.extra):
            if (g := _state(v, s, left_out)) and g[0] not in ("off", "not_set_up", "nothing_to_check") and not (s in k.extra and g[0] == "not_in_scan"):
                gaps.append((_STAGES[s].title, *g))
        if looked and k.ports and ports is None:
            gaps.append((_STAGES["ports"].title, "partial", "The list of addresses on shared platforms can't be read"))
    gaps += [(what, "partial", why) for what, why in broken if looked]
    why = gaps[0][2] if len(k.stages) == len(gaps) == 1 else ". ".join(f"{title}: {reason[0].lower()}{reason[1:]}" for title, _, reason in gaps)
    if items:
        state, reason = "found", f"There may be more. {why}" if gaps else ""
    elif not gaps:
        state, reason = "no_record" if k.none == NO_RECORD and not every else "none", k.none
        if every:
            reason = f"{len(every)} found, and since closed"
        elif k.ports.intersection(closed):
            reason = "One was listed, but was closed when the port check tried it. Shodan has no record of another"
        if more := [_STAGES[s].title for s in k.extra if _state(v, s, left_out)]:
            reason += f". Would tell more: {', '.join(more)}"
    elif looked:
        state, reason = "partial", f"Nothing found so far, but not fully checked. {why}"
    else:
        state = min((s for _, s, _ in gaps), key=STATES.index)
        reason = why
    return {"key": k.key, "group": k.group, "label": k.label, "state": state, "reason": reason, "count": len({i["host"] for i in items}),
            "severity": next((i["severity"] for i in items if i["severity"]), None), "items": items}


def _port_of(f: dict) -> int | None:
    """The port a "… exposed on port N" finding is about (the ports and port_check stages)."""
    _, sep, rest = f["title"].partition(" exposed on port ")
    port = rest.split(" ")[0]
    return int(port) if sep and port.isdecimal() and len(port) < 6 else None


def missed_units(v: ScanView, shared: Collection[str]) -> dict[str, int]:
    """{stage: how many hosts, addresses or lookups it left out or got no answer for}. shared: addresses that aren't yours to ask about."""
    out: dict[str, int] = {}
    for stage, unit in unvisited(v.stages):
        # Censys is an optional second source for a few addresses, so Kind.none speaks of Shodan alone; "ip:" is a platform that isn't yours
        if not (stage == "ports" and unit.startswith(("censys:", "ip:"))) and not (stage == "intel" and unit.removeprefix("ip:") in shared):
            out[stage] = out.get(stage, 0) + 1
    return out


def build_catalogue(v: ScanView, pages: list[dict] | None, shared: set[str] | None) -> dict:
    """pages: signin.saved_pages(), or None when the scan has no list that can be read. shared: addresses that are someone else's
    platform, or None when that list can't be read."""
    left_out = missed_units(v, shared or ())
    closed: dict[str, set[int]] = {}
    for f in v.findings:
        if f["source_tool"] == "naabu" and f["title"].endswith("closed now"):      # "ip: 22, 80", after any Censys mark
            for h in f["hosts"]:
                closed.setdefault(h, set()).update(int(p) for p in str(f["evidence_ref"]).rpartition(": ")[2].split(", ") if p.isdecimal())
    ports = {a["host"]: _own_ports(a, shared, closed) for a in v.assets}
    shut = set().union(*closed.values())
    return {"exposures": [build_row(v, k, left_out, pages=pages, ports=None if shared is None else ports, closed=shut) for k in KINDS], "no_check": list(NO_CHECK)}
