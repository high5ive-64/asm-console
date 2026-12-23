"""Admin pages on live in-scope web hosts: hypervisors, backup servers, firewalls, certificate enrolment, Kudu (#331).

A short fixed list of ordinary GETs per host, matched against published page signatures. No sign-in is ever tried and no
page content is kept. Off by default: up to eight requests per host is more than a visitor makes.

Sources. Product pages: the detection rules in projectdiscovery/nuclei-templates v10.5.4 (MIT), http/exposed-panels/. AD CS:
SpecterOps, "Certified Pre-Owned" (/certsrv/ accepts only NTLM). Kudu: Microsoft Learn "Kudu service overview" and "Custom
domain suffix for App Service Environments" (host names), projectkudu wiki "Accessing the kudu service" (/basicauth).
Unverified: what /basicauth answers once basic sign-in is disabled. Neither source says.
"""
from __future__ import annotations

import asyncio
import json
import re
import urllib.parse
from datetime import datetime, UTC
from typing import NamedTuple

from ...domains import is_third_party, registrable_domain
from ...findings import ADMIN_BASIC, ADMIN_KUDU
from ...runner import StageCancelled
from ...scope import in_scope
from ...surface import classify_host
from ..context import Ctx, StageSkip
from ..intake import BAD_CERT, _finding, _valid_web_url

TOOL = "admin-pages"
MAX_HOSTS = 150
MAX_BYTES = 128 * 1024
_pause = 0.25                     # seconds between requests to one host; tests set it to 0


class Signature(NamedTuple):
    product: str
    path: str
    markers: tuple[str, ...]      # all must be in the lower-cased page
    cookie: str = ""              # and a cookie whose name starts with this


SIGNATURES = (
    Signature("Proxmox VE", "/", ("proxmox virtual environment</title>",)),
    Signature("XCP-ng (XO Lite)", "/", ("<title>xo lite</title>",)),
    Signature("Rubrik", "/", ("<title>rubrik</title>", 'ng-app="rubrikapp"')),
    Signature("pfSense", "/", ("<title>pfsense - login</title>",)),
    Signature("OPNsense", "/", ("| opnsense</title>",)),
    Signature("UniFi Network", "/", ("<title>unifi network</title>",)),
    Signature("MikroTik RouterOS", "/", ("<title>mikrotik routeros > administration</title>",)),
    Signature("VMware ESXi", "/ui/", ('ng-app="esxuiapp"',)),
    Signature("F5 BIG-IP", "/tmui/login.jsp", ("configuration utility", "f5 networks")),
    Signature("Veeam Backup Enterprise Manager", "/login.aspx", ("veeam backup enterprise manager : login",)),
    Signature("Veeam ONE", "/login.aspx", ("login - veeam one reporter",)),
    Signature("Nutanix Prism", "/console/", ("<title>nutanix web console</title>",)),
    Signature("Fortinet FortiOS", "/login?redir=/ng", ('<html class="main-app">',), "APSCOOKIE_"),
    Signature("Sophos Firewall", "/webconsole/webpages/login.jsp", ("<title>sophos</title>",)),
)
CERTSRV = "/certsrv/"
PATHS = (*dict.fromkeys(s.path for s in SIGNATURES if s.path != "/"), CERTSRV)

REACHABLE = "Admin page reachable from the internet: "
ADCS = REACHABLE + "Windows certificate enrolment (AD CS)"
APP_SERVICE = "Azure App Service app: check who can reach its deployment site (Kudu)"
AZURE_APPS = (".azurewebsites.net", ".appserviceenvironment.net")
_SCM = re.compile(r"[^.]+\.scm\.")                # <app>.scm.<suffix>


def product_of(path: str, page: dict) -> str | None:
    """The product whose published signature this page matches."""
    if page["status"] != 200:
        return None
    body = page["body"].lower()
    return next((s.product for s in SIGNATURES if s.path == path and all(m in body for m in s.markers)
                 and (not s.cookie or any(c.startswith(s.cookie) for c in page["cookies"]))), None)


def asks_for(page: dict, scheme: str) -> bool:
    """Does the page refuse with a sign-in challenge of this kind (a regular expression)?"""
    return page["status"] == 401 and bool(re.search(rf"(?:^|,)\s*(?:{scheme})\b", page["headers"].get("www-authenticate", ""), re.I))


def _admin_name(host: str) -> bool:
    """Is the host named like an admin site? Its own labels only: a domain such as internalmedicine.com says nothing."""
    return bool(_SCM.match(host)) or "admin" in classify_host(host.removesuffix(registrable_domain(host)))


def _is_certsrv(page: dict) -> bool:
    return urllib.parse.urlsplit(page["url"]).path.lower().startswith("/certsrv")


def _base(host: str, web_url: str) -> str:
    """The host's own origin: the stored address gives the scheme and port only, never the name (#312)."""
    if not _valid_web_url(web_url):
        return f"https://{host}"
    p = urllib.parse.urlsplit(web_url)
    try:
        port = p.port if p.hostname == host else None
    except ValueError:
        port = None
    return f"{p.scheme}://{host}" + (f":{port}" if port else "")


class _Busy(Exception):
    """The host answered 429: ask it nothing more."""


async def _check(c: Ctx, log, host: str, base: str, kudu: bool, bad_certs: set[str]) -> tuple[list[tuple[str, str, str]], bool]:
    """([(severity, title, evidence)], whether every page asked for got an answer) for one host, which joins `bad_certs`
    if a page came over a certificate that didn't verify."""
    pages: dict[str, dict] = {}

    async def get(path: str) -> dict | None:
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        await asyncio.sleep(_pause)
        page = await c.providers.http_page(base + path, timeout=12, max_bytes=MAX_BYTES, follow=lambda h: h == host)
        log({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "target": base + path, "kind": "GET",
             "result": f"HTTP {page['status']}" if page else "no answer"})
        if page and page.get("bad_cert"):
            bad_certs.add(host)
        if page and page["status"] == 429:
            raise _Busy()
        if not page or page["status"] == 408 or page["status"] >= 500:
            return None
        pages[path] = page
        return page

    def saw(path: str, what: str) -> str:
        return f"GET {base}{path} {what}. No sign-in was tried and the page was not kept." + (BAD_CERT if host in bad_certs else "")

    if kudu:
        try:
            page = await get("/basicauth")
        except _Busy:
            page = None
        if page and asks_for(page, "basic"):
            return [("high", ADMIN_KUDU, saw("/basicauth", "answered HTTP 401 with a basic sign-in prompt")
                     + " Check the app's \"SCM Basic Auth Publishing Credentials\" setting: Microsoft doesn't document what this page answers once it is off.")], True
        return [], page is not None

    found: list[tuple[str, str, str]] = []
    try:
        front = await get("/")
        if not front:
            return [], False
        if asks_for(front, "basic") and _admin_name(host):
            found.append(("medium", ADMIN_BASIC, saw("/", "answered HTTP 401 with a basic sign-in prompt, on a host named like an admin site")))
        for path in ("/", *PATHS):
            page = front if path == "/" else await get(path)
            product = product_of(path, page) if page else None
            if product:
                found.append(("high", REACHABLE + product, saw(path, "returned that product's sign-in page")))
    except _Busy:
        return found, False
    gated = any(p["status"] == 401 and not _is_certsrv(p) for p in pages.values())     # a site that asks everyone to sign in
    enrol = pages.get(CERTSRV)
    if enrol and _is_certsrv(enrol) and not gated and asks_for(enrol, "ntlm|negotiate"):
        found.append(("high", ADCS, saw(CERTSRV, "answered HTTP 401 with a Windows sign-in prompt, and the site's other pages did not")))
    return found, len(pages) == len(PATHS) + 1


async def st_admin_pages(c: Ctx) -> dict:
    db = c.db()
    try:
        rows = db.all("SELECT host, web_url FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL", c.scan_id)
        cnames = [(r["host"], str(r["value"]).lower().rstrip(".")) for r in
                  db.all("SELECT host, value FROM dns_records WHERE scan_id = ? AND rtype = 'CNAME' ORDER BY host", c.scan_id)]
    finally:
        db.close()
    for host, got in c.late_hosts.items():       # the DNS stage only covers the hosts the scan started with
        cnames.extend((host, target) for target in (got or {"cname": []})["cname"])
    names = set(in_scope([r["host"] for r in rows], c.roots, c.exclusions))
    unresolved = {h for h in names & set(c.dns_hosts) if h in c.late_hosts and not (c.late_hosts[h] or {}).get("ips")}
    azure = {h for h, target in cnames if target.endswith(AZURE_APPS)}
    third = c.settings.third_party_providers
    hosted = (names & set(c.dns_hosts)) - unresolved       # someone else's server; a host's DNS can also have changed since discovery
    hosted |= {h for h, target in cnames if h in names and is_third_party(target, third) and not is_third_party(h, third)}
    live = sorted(((r["host"], _base(r["host"], r["web_url"])) for r in rows if r["host"] in names - hosted - unresolved),
                  key=lambda t: (not _admin_name(t[0]), t[0]))      # likely ones first
    apps = [h for h in in_scope(sorted(azure), c.roots, c.exclusions) if not _SCM.match(h)]
    if not live and not apps:
        raise StageSkip("no live web hosts of yours to check" + (f" ({len(hosted)} hosted by a third party, {len(unresolved)} not resolving)" if hosted or unresolved else ""))
    sem = asyncio.Semaphore(8)
    log_path = c.file("admin_pages/probe-log.jsonl")

    def log(entry: dict) -> None:
        with log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    def is_kudu(host: str) -> bool:
        return bool(_SCM.match(host)) and (host.endswith(AZURE_APPS) or host in azure)

    bad_certs: set[str] = set()                  # their answers may come from someone else's server: report, never close

    async def one(host: str, base: str):
        async with sem:
            return host, *await _check(c, log, host, base, is_kudu(host), bad_certs)

    results = await asyncio.gather(*(one(h, b) for h, b in live[:MAX_HOSTS]))
    db = c.db()
    try:
        with db.tx():
            db.run("DELETE FROM findings WHERE scan_id = ? AND source_tool = ? AND title = ?", c.scan_id, TOOL, APP_SERVICE)
            for host in apps:
                _finding(db, c.scan_id, "exposure", "info", APP_SERVICE, host, TOOL,
                         "This host's DNS record points at Azure App Service. Azure gives every app a deployment site (Kudu) on a separate scm "
                         "host name, which can run commands in the app. This note comes from DNS alone: nothing was sent.")
            for host, found, complete in results:       # what couldn't be asked again stays open
                for r in db.all("SELECT id, title FROM findings WHERE scan_id = ? AND source_tool = ? AND host = ? AND title != ?",
                                c.scan_id, TOOL, host, APP_SERVICE):
                    if (r["title"] == ADMIN_KUDU) != is_kudu(host):      # this run didn't ask the page that found it
                        continue
                    if (complete and host not in bad_certs) or r["title"] in {title for _, title, _ in found}:
                        db.run("DELETE FROM findings WHERE id = ?", r["id"])
                for sev, title, evidence in found:
                    _finding(db, c.scan_id, "exposure", sev, title, host, TOOL, evidence, efile="admin_pages/probe-log.jsonl", confidence="probable")
    finally:
        db.close()
    return {"hosts": len(results), "admin_pages": sum(len(f) for _, f, _ in results), "azure_apps": len(apps),
            "third_party_hosts": len(hosted), "hosts_not_checked": len(live) + len(unresolved) - sum(done for *_, done in results)}
