"""The BBOT light-touch cluster: light pass, screenshots, and re-enrichment, plus the shared constants."""
from __future__ import annotations

import json
import re
import urllib.parse

from ..context import Ctx, StageSkip
from ...discovery import parse_bbot_events
from ...domains import is_third_party, registrable_domain
from ...runner import StageFailed
from ...scope import in_scope, is_public_ip
from ..bbot import DNS_ONLY_MODULES, _bbot_pass, _note_not_reached, _note_reached
from ..events import ev_data, ev_url
from ..intake import REENRICH_EVIDENCE, REENRICH_PASS, _clear, _clear_prefix, _drop_repeats, _last_finding, _finding, _sev, _upsert_asset, bbot_confidence
from ._common import plain_name, redirects_from, settle_late_hosts


# baddns (takeover checks) runs only in the DNS-only pass: those are the CNAME-to-third-party and
# non-resolving names where takeovers happen. In the light pass it queued every name found in page
# content (600+) and took hours at its fixed 8-at-a-time rate.
LIGHT_MODULES = ["http", "sslcert", "robots", "securitytxt"]
# gowitness (headless-browser screenshots) is the slow tail of the light pass. It runs in its own
# `screenshots` stage, in parallel with ZAP, so it no longer blocks the critical path.
SCREENSHOT_MODULES = ["http", "gowitness"]
# Modules enabled by the opt-in "BBOT active modules" switch: active enumeration, content discovery and
# vulnerability checks. Credential brute-forcers and data-pull modules are deliberately absent and are blocked
# by the allowlist regardless; port scanning is left to the gated naabu stage.
# BBOT 3.0 module names. 3.0 removed several 2.x modules (smuggler, wpscan, wappalyzer, ...) and renamed
# others (ffuf_shortnames -> webbrute_shortnames, which is a brute-forcer and stays in the NEVER tier), so
# this list sticks to active vuln/probe modules that exist in 3.0 and are not brute-forcers. lightfuzz is
# 3.0's consolidated active web fuzzer (XSS/SQLi/SSTI/path-traversal/etc.). Any name this specific BBOT
# build does not have is dropped by the dry-run self-heal below rather than failing the stage.
ACTIVE_PASS_MODULES = ["nuclei", "lightfuzz", "telerik", "ajaxpro", "generic_ssrf", "host_header",
                       "url_manipulation", "iis_shortnames", "bypass403", "fingerprintx",
                       "reflected_parameters", "dnsbrute",
                       # BBOT 3.x "safe" active checks (high value for external ASM, not brute-forcers):
                       "badsecrets",   # weak/known framework secrets — JWT, ASP.NET ViewState, signed cookies
                       "git",          # exposed .git directory (source-code leak)
                       "hunt",         # commonly-exploitable HTTP parameters (feeds lightfuzz targeting)
                       "ntlm"]         # internet-facing NTLM auth endpoints (internal hostname disclosure)
# (secrets exposed in HTTP responses are already extracted by BBOT's internal `excavate` module.)


# ---- helpers ------------------------------------------------------------------------


def _securitytxt_value(ev) -> str:
    """A short security.txt marker for an asset: the Contact if visible, else where it is, else 'present'."""
    d = ev_data(ev)
    text = str(d.get("description") or d.get("contact") or d.get("data") or "") if isinstance(d, dict) else str(d or "")
    m = re.search(r"mailto:[^\s,;\"]+|https?://[^\s,;\"]+", text, re.I)
    if m:
        return m.group(0)[:200]
    u = ev_url(ev)
    return str(u)[:200] if u else "present"


# ---- stage 1: BBOT light-touch ------------------------------------------------------


SCREENSHOT_EXT = (".png", ".jpg", ".jpeg", ".webp")
# Hosts behind a CDN / WAF edge: their IPs belong to the provider, so open ports there are the provider's, not yours
EDGE_TAGS = {"cdn", "cdn-cloudflare", "cloudflare", "cloudfront", "akamai", "fastly", "imperva", "incapsula", "sucuri", "waf"}
# ASN owners that are shared cloud/hosting/CDN providers: a netblock here is the provider's, not the org's own range.
SHARED_ASN_WORDS = ("amazon", "aws", "cloudflare", "google", "microsoft", "azure", "akamai", "fastly", "oracle",
                    "digitalocean", "linode", "ovh", "hetzner", "gcore", "incapsula", "imperva", "sucuri", "vercel",
                    "netlify", "heroku", "github", "salesforce", "fastly", "cloudfront", "edgecast", "stackpath",
                    "automattic", "squarespace", "shopify", "zscaler", "limelight", "level3", "cogent", "hosting")


def asn_kind(name: str, desc: str) -> str:
    """'shared' if the ASN belongs to a cloud/CDN/hosting provider, else 'own' (worth checking as org-owned)."""
    blob = f"{name} {desc}".lower()
    return "shared" if any(w in blob for w in SHARED_ASN_WORDS) else "own"


# registrable_domain() takes these for registered domains, but they are public suffixes, so BBOT would ask their parent (mta-sts.gov.au).
# Every such name in BBOT 3.1.1's suffix list as of December 2026; check again if MULTI_LABEL_SUFFIXES grows.
SUFFIX_NOT_DOMAIN = re.compile(r".+\.sch\.uk|(act|catholic|nsw|nt|qld|sa|tas|vic|wa)\.edu\.au|(qld|sa|tas|vic|wa)\.gov\.au")


async def _tenant_lookup(c: Ctx) -> None:
    """Which Microsoft (Entra ID) tenant is behind each root domain: asm/tenants.py reads the saved output. BBOT's azure_tenant
    asks Microsoft and azmap.dev, and also mta-sts.<domain> for its mail policy, so that host has to be one we may contact."""
    if c.reuse_output:                        # re-reading saved output sends nothing
        return
    may_ask = redirects_from(c, "")          # in scope, and not excluded or DNS-only
    domains: list[str] = []
    skipped: list[str] = []
    for root in c.roots:
        host = f"mta-sts.{root}"
        # BBOT asks the registered domain: for shop.acme.com, that is mta-sts.acme.com
        ok = registrable_domain(root) == root and not SUFFIX_NOT_DOMAIN.fullmatch(root) and may_ask(host)
        if ok:
            try:
                got = await c.providers.resolve(host) or {"cname": [], "ips": []}       # None: no such name, so nothing to contact
                ok = (not got.get("error") and all(is_public_ip(ip) for ip in got["ips"])
                      and not any(is_third_party(t, c.settings.third_party_providers) for t in got["cname"]))
            except Exception:  # noqa: BLE001 - can't tell whose server it is, so leave it alone
                ok = False
        (domains if ok else skipped).append(root)
    if skipped:
        c.runner.event("bbot_light", f"Microsoft tenant lookup skipped for {', '.join(skipped)}: it would ask the domain's mta-sts host for a "
                       "file, and that host is out of scope, excluded, private, on someone else's servers or couldn't be looked up, or the name "
                       "isn't one the app recognises as a registered domain.")
    if not domains:
        return
    try:
        await _bbot_pass(c, "tenant", domains, ["azure_tenant"])
    except StageFailed as exc:
        c.runner.event("bbot_light", f"The Microsoft tenant lookup didn't finish: {exc}", "warn")


def _record_not_reached(c: Ctx, stage: str, targets: list[str]) -> None:
    """A pass that failed outright: later stages can't check what it never showed them either (#444)."""
    db = c.db()
    try:
        _note_not_reached(c, db, stage, targets)
    finally:
        db.close()


async def st_bbot_light(c: Ctx) -> dict:
    if not c.use_bbot:
        raise StageSkip("BBOT disabled")
    light_mods = list(LIGHT_MODULES)
    if c.options.get("asn_lookup", True):
        light_mods.append("asn")        # passive: maps resolved IPs to their ASN and netblock from public data
    try:
        a = await _bbot_pass(c, "light", c.light_hosts, light_mods)
    except StageFailed:
        _record_not_reached(c, "bbot_light", c.light_hosts)
        raise
    if c.reuse_output and c.light_hosts and a is None:
        raise StageFailed("there is no saved output to read again; re-run the stage instead")
    passes = [a]
    failed: StageFailed | None = None       # a later pass's failure: raised once what the others found is saved
    try:
        passes.append(await _bbot_pass(c, "dnsonly", c.dns_hosts, DNS_ONLY_MODULES))
    except StageFailed as exc:
        failed = exc
        c.runner.event("bbot_light", str(exc), "error")
    await _tenant_lookup(c)
    if c.options.get("bbot_active") and c.light_hosts:
        c.runner.event("bbot_light", "ACTIVE scanning is ON: BBOT will send fuzzing, vulnerability-probe and "
                       "exposure-check traffic (nuclei, lightfuzz, telerik, SSRF/host-header probes, and secret / "
                       ".git / NTLM exposure checks) to your hosts. Credential brute-force and data-download modules "
                       "stay disabled. Only with authorisation for active testing.", "warn")
        try:
            passes.append(await _bbot_pass(c, "active", c.first("bbot_light", c.light_hosts, int(c.options.get("bbot_active_max_hosts", 150)),
                                                                "hosts in BBOT's active pass"), ACTIVE_PASS_MODULES, active=True))
        except StageFailed as exc:
            failed = failed or exc
            c.runner.event("bbot_light", str(exc), "error")
    hosts = c.all_hosts
    live: dict[str, str] = {}
    counts = {"live_hosts": 0, "findings": 0, "technologies": 0, "netblocks": 0, "own_netblocks": 0}
    urls: set[str] = set()
    seen_asn: set[str] = set()
    partial = c.partial_passes.get("bbot_light", set())
    db = c.db()
    try:
        with db.tx():
            if failed:                       # nothing looked again for what the failed pass found earlier, so it stays
                for out in passes:
                    if out and out.parent.name not in partial:
                        _clear_prefix(db, c.scan_id, "bbot:", only_efile=f"bbot/{out.parent.name}/")
            else:                            # likewise for a pass that broke off (#401)
                _clear_prefix(db, c.scan_id, "bbot:", except_efile=(REENRICH_EVIDENCE, *(f"bbot/{n}/" for n in sorted(partial))))
            if "light" not in partial:
                _clear(db, c.scan_id, "asn")
            last = _last_finding(db)
            for out in passes:
                rel = str(out.relative_to(c.run_dir)) if out else None   # the exact artifact this pass's findings came from
                for ev in parse_bbot_events(out) if out else []:
                    t = ev.get("type")
                    host = (ev.get("host") or "").lower()
                    if t == "DNS_NAME":
                        host = str(ev_data(ev) or "").lower()
                    if t == "ASN":
                        d = ev_data(ev)
                        d = d if isinstance(d, dict) else {"subnet": str(d or "")}
                        subnet = str(d.get("subnet") or d.get("cidr") or d.get("netblock") or "").strip()
                        asn = str(d.get("asn") or d.get("number") or "").lstrip("AS")
                        name = str(d.get("name") or d.get("organization") or "")
                        desc = str(d.get("description") or d.get("org") or "")
                        if not subnet or subnet in seen_asn:
                            continue
                        seen_asn.add(subnet)
                        kind = asn_kind(name, desc)
                        counts["netblocks"] += 1
                        counts["own_netblocks"] += int(kind == "own")
                        label = (name or desc or "unknown").strip()[:80]
                        title = (f"Netblock worth checking as org-owned: {subnet} (AS{asn} {label})" if kind == "own"
                                 else f"Netblock on a shared platform: {subnet} (AS{asn} {label})")
                        _finding(db, c.scan_id, "surface", "low" if kind == "own" else "info", title,
                                 subnet, "asn", (desc or name or None), efile=rel)
                        continue
                    if host not in hosts:
                        continue
                    tags = ev.get("tags") or []
                    if ev.get("module") == "securitytxt":
                        _upsert_asset(db, c.scan_id, host, security_txt=_securitytxt_value(ev))
                        continue
                    if t == "DNS_NAME":
                        rh = ev.get("resolved_hosts") or []
                        if isinstance(rh, str):
                            rh = ev_data({"data": rh}) if rh.startswith("[") else [rh]
                        ips = [ip for ip in rh if isinstance(ip, str) and is_public_ip(ip)]
                        _upsert_asset(db, c.scan_id, host, ips=ips, cdn=bool(EDGE_TAGS & {str(x) for x in tags}),
                                      third_party=host in c.dns_hosts and host not in c.late_hosts)   # settled already
                    elif t == "URL":
                        url = ev_url(ev)
                        if not url:
                            continue
                        urls.add(url)
                        p = urllib.parse.urlsplit(url)
                        base = f"{p.scheme}://{p.netloc}"
                        if host in c.light_hosts:
                            live.setdefault(host, base)
                            if p.scheme == "https":
                                live[host] = base
                        code = next((int(t[7:]) for t in tags if str(t).startswith("status-") and str(t)[7:].isdigit()), None)
                        if p.path in ("", "/"):
                            _upsert_asset(db, c.scan_id, host, is_live=True, web_url=base, http_status=code)
                        else:
                            _upsert_asset(db, c.scan_id, host, is_live=True, web_url=base)
                    elif t == "TECHNOLOGY":
                        d = ev_data(ev)
                        tech = d.get("technology") if isinstance(d, dict) else None
                        if tech:
                            _upsert_asset(db, c.scan_id, host, tech=[str(tech)]); counts["technologies"] += 1
                    elif t == "OPEN_TCP_PORT" and ev.get("module") != "speculate":   # speculate just assumes 80/443
                        port = str(ev_data(ev) or "").rsplit(":", 1)[-1]
                        if port.isdigit():
                            _upsert_asset(db, c.scan_id, host, ports=[int(port)])
                    elif t in ("FINDING", "VULNERABILITY"):
                        d = ev_data(ev)
                        d = d if isinstance(d, dict) else {"description": str(d or "")}
                        desc = d.get("description") or json.dumps(d)[:300]
                        mod = ev.get("module", "bbot")
                        area = "exposure" if "baddns" in mod or "takeover" in desc.lower() else "web"
                        if d.get("severity"):        # BBOT 3 rates its own findings
                            sev = _sev(d.get("severity"))
                        else:
                            sev = "high" if "takeover" in desc.lower() else "info"
                        _finding(db, c.scan_id, area, sev, desc, host, f"bbot:{mod}", d.get("url"), efile=rel,
                                 confidence=bbot_confidence(d, desc) if "baddns" in mod else None)
                        counts["findings"] += 1
            _drop_repeats(db, c.scan_id, last)
            if "light" in partial:
                _note_not_reached(c, db, "bbot_light", c.light_hosts)
            elif failed:
                c.not_reached["bbot_light"] = {}     # the light pass finished, so an earlier run's list is settled (#465)
    finally:
        db.close()
    shots = [f for f in (c.run_dir / "bbot" / "light").rglob("*") if f.suffix.lower() in SCREENSHOT_EXT] if a else []
    c.results["web_bases"] = live
    counts.update(live_hosts=len(live), web_endpoints=len(urls), screenshots=len(shots))
    if failed:
        raise failed
    return counts


async def st_screenshots(c: Ctx) -> dict:
    """gowitness screenshots of the live web hosts, split out of bbot_light so it runs alongside ZAP
    instead of holding it up. Best-effort: a screenshot failure never fails the scan."""
    if not c.use_bbot:
        raise StageSkip("BBOT disabled")
    hosts = list(c.results.get("web_bases", {}))
    if not hosts:
        db = c.db()
        try:
            hosts = [r["host"] for r in db.all(
                "SELECT host FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL AND web_url != ''",
                c.scan_id) if r["host"] not in c.dns_hosts]
        finally:
            db.close()
    if not hosts:
        return {"screenshots": 0, "hosts": 0, "note": "no live web hosts"}
    try:
        await _bbot_pass(c, "shots", hosts, SCREENSHOT_MODULES, stage="screenshots")
    except StageFailed as exc:
        c.runner.event("screenshots", f"Screenshot pass stopped early; keeping any shots taken: {exc}", "warn")
    shots_dir = c.run_dir / "bbot" / "shots"
    shots = [f for f in shots_dir.rglob("*") if f.suffix.lower() in SCREENSHOT_EXT] if shots_dir.exists() else []
    return {"screenshots": len(shots), "hosts": len(hosts)}


def _url_host(url: object) -> str:
    try:
        return urllib.parse.urlsplit(str(url).strip()).hostname or ""
    except ValueError:      # such as http://[acme.com]/
        return ""


def _new_inscope_hosts(c: Ctx, cap: int = 300) -> list[str]:
    """In-scope hostnames some source has seen that are not yet assets — the late discovery the single
    pass missed: gau historical URLs, certificate SANs, resolved DNS and the ZAP crawl. Strictly in
    scope (a root or a subdomain of one, and not excluded); third-party names a crawl links to are never included.
    Every source holds text other people wrote, so only plain names count."""
    db = c.db()
    try:
        assets = {r["host"].lower() for r in db.all("SELECT host FROM assets WHERE scan_id = ?", c.scan_id)}
        cand = {r["host"].lower() for r in db.all("SELECT DISTINCT host FROM dns_records WHERE scan_id = ?", c.scan_id)}
    finally:
        db.close()
    for rel in ("urls/historical.txt", "urls/gau_inscope.txt", "urls/interesting.txt"):
        p = c.run_dir / rel
        if p.exists():
            try:
                for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    cand.add(_url_host(line))
            except Exception as exc:
                c.runner.event("reenrich", "couldn't read historical URLs for re-enrichment: " + str(exc)[:160], "warn")
    tlsx = c.run_dir / "tls" / "tlsx.json"
    if tlsx.exists():
        try:
            for line in tlsx.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                names = rec.get("subject_an") if isinstance(rec, dict) else None
                for s in names if isinstance(names, list) else []:
                    cand.add(str(s).lstrip("*.").strip().lower())
        except Exception as exc:
            c.runner.event("reenrich", "couldn't read TLS certificate SANs for re-enrichment: " + str(exc)[:160], "warn")
    zp = c.run_dir / "zap" / "zap-estate.json"
    if zp.exists():
        try:
            z = json.loads(zp.read_text(encoding="utf-8", errors="replace"))
            for site in (z.get("site") or []):
                if isinstance(site, dict):
                    cand.add(_url_host(site.get("@name", "")) or str(site.get("@host", "")).lower())
        except Exception as exc:
            c.runner.event("reenrich", "couldn't read the ZAP estate for re-enrichment: " + str(exc)[:160], "warn")
    names = {h.rstrip(".") for h in cand if plain_name(h)}
    return c.first("reenrich", sorted(h for h in in_scope(names, c.roots, c.exclusions) if h not in assets), cap, "hosts found late in the scan")


async def st_reenrich(c: Ctx) -> dict:
    """Close the discovery loop: probe and enrich in-scope hosts that later sources surfaced but the
    first pass never added (liveness, technologies, TLS, screenshots), so they flow into the CVE, port,
    takeover and DNS checks downstream. One hosted by a third party is recorded but, as in discovery, gets no requests. Bounded and strictly in-scope."""
    if not c.use_bbot:
        raise StageSkip("BBOT disabled")
    new_hosts = _new_inscope_hosts(c)
    if not new_hosts:
        return {"candidates": 0, "added_live": 0}
    await settle_late_hosts(c, new_hosts)
    hosted = [h for h in new_hosts if h in c.dns_hosts]
    unknown = [h for h in new_hosts if c.late_hosts.get(h, {}) is None]       # can't tell whose server it is, so leave it alone
    probe = [h for h in new_hosts if h not in hosted and h not in unknown]
    c.runner.event("reenrich", f"{len(new_hosts)} in-scope host(s) that other sources found weren't probed yet; "
                               f"checking which are live and enriching them. {len(hosted)} hosted by a third party get no requests.")
    if unknown:
        c.runner.event("reenrich", f"{len(unknown)} host(s) left out because their DNS lookup failed; re-run this stage to try again.", "warn")
    # A failure fails the stage: carrying on would report every host as gone when none was asked. Partial results are kept.
    try:
        done = await _bbot_pass(c, REENRICH_PASS, probe, LIGHT_MODULES + ["gowitness"], stage="reenrich")
    except StageFailed:
        _record_not_reached(c, "reenrich", probe)
        raise
    out = done or c.run_dir / "bbot" / REENRICH_PASS / "output.json"
    newset = set(probe)
    live = 0
    resolved: set[str] = set()      # hosts that actually resolve / answer — the only ones we persist as assets
    db = c.db()
    try:
        rel = str(out.relative_to(c.run_dir)) if out and out.exists() else None
        with db.tx():
            partial = bool(c.partial_passes.get("reenrich"))    # the hosts it didn't reach aren't gone, and keep their findings (#401)
            for h in () if partial else probe:   # only what this run asked: a host added earlier is an asset now, so isn't asked again (#433)
                _clear(db, c.scan_id, "reenrich", h)
                _clear_prefix(db, c.scan_id, "bbot:", only_efile=REENRICH_EVIDENCE, host=h)
            last = _last_finding(db)
            for ev in (parse_bbot_events(out) if out and out.exists() else []):
                t = ev.get("type")
                host = (ev.get("host") or "").lower()
                if t == "DNS_NAME":
                    host = str(ev_data(ev) or "").lower()
                if host not in newset:
                    continue
                tags = ev.get("tags") or []
                if ev.get("module") == "securitytxt":
                    _upsert_asset(db, c.scan_id, host, security_txt=_securitytxt_value(ev))
                    continue
                if t == "DNS_NAME":
                    rh = ev.get("resolved_hosts") or []
                    if isinstance(rh, str):
                        rh = ev_data({"data": rh}) if rh.startswith("[") else [rh]
                    ips = [ip for ip in rh if isinstance(ip, str) and is_public_ip(ip)]
                    if ips:     # resolves to a real address -> a live-surface asset; a dead name is handled below
                        resolved.add(host)
                        _upsert_asset(db, c.scan_id, host, ips=ips, cdn=bool(EDGE_TAGS & {str(x) for x in tags}))
                elif t == "URL":
                    url = ev_url(ev)
                    if not url:
                        continue
                    p = urllib.parse.urlsplit(url)
                    base = f"{p.scheme}://{p.netloc}"
                    code = next((int(x[7:]) for x in tags if str(x).startswith("status-") and str(x)[7:].isdigit()), None)
                    resolved.add(host)
                    if p.path in ("", "/"):
                        _upsert_asset(db, c.scan_id, host, is_live=True, web_url=base, http_status=code)
                        live += 1
                    else:
                        _upsert_asset(db, c.scan_id, host, is_live=True, web_url=base)
                elif t == "TECHNOLOGY":
                    d = ev_data(ev)
                    tech = d.get("technology") if isinstance(d, dict) else None
                    if tech:
                        _upsert_asset(db, c.scan_id, host, tech=[str(tech)])
                elif t == "OPEN_TCP_PORT" and ev.get("module") != "speculate":
                    port = str(ev_data(ev) or "").rsplit(":", 1)[-1]
                    if port.isdigit():
                        _upsert_asset(db, c.scan_id, host, ports=[int(port)])
                elif t in ("FINDING", "VULNERABILITY"):
                    d = ev_data(ev)
                    d = d if isinstance(d, dict) else {"description": str(d or "")}
                    desc = d.get("description") or json.dumps(d)[:300]
                    mod = ev.get("module", "bbot")
                    sev = _sev(d.get("severity")) if d.get("severity") else "info"
                    _finding(db, c.scan_id, "web", sev, desc, host, f"bbot:{mod}", d.get("url"), efile=rel)
            for h in resolved if partial else ():
                _clear(db, c.scan_id, "reenrich", h)
            dead = [] if partial else [h for h in probe if h not in resolved]
            for h in dead:    # in-scope names seen only in history that no longer resolve — tracked, not counted as surface
                _finding(db, c.scan_id, "surface", "info",
                         "Historical subdomain, no longer resolves (historical/unresolved)",
                         h, "reenrich", "seen in historical URLs / certificate SANs; no current DNS record")
            _drop_repeats(db, c.scan_id, last)
            _note_reached(c, db, "reenrich", probe)
            if partial:
                _note_not_reached(c, db, "reenrich", probe)
    finally:
        db.close()
    c.runner.event("reenrich", f"Re-enrichment: {len(resolved)} of {len(probe)} candidate(s) still resolve "
                               f"({live} live web); {len(dead)} historical/unresolved.")
    return {"candidates": len(new_hosts), "added_live": live, "resolved": len(resolved),
            "third_party_hosts": len(hosted), "not_looked_up": len(unknown), "historical": len(dead),
            **({} if partial or c.dropped_modules.get("reenrich") else {"asked": probe})}   # a module that didn't load asked nothing
