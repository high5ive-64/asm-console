"""ZAP passive (and opt-in active) scan: one context per host, AJAX spider only where it pays."""
from __future__ import annotations

import asyncio
import html
import json
import os
import re
import shutil
import time
import urllib.parse
from pathlib import Path

import yaml

from ..context import Ctx, StageSkip
from ... import browser_proxy
from ...db import DB
from ...findings import fingerprint
from ...leaked_secrets import hide
from ...runner import StageFailed, ZAP_PROGRESS
from ...safe_http import public_ip
from ...scope import host_of
from ..intake import NOT_ASKED, _busy, _clear, _finding, _sev, status_rank
from .port_check import kept_ids, not_targeted, unheard

# JS single-page-app frameworks: the only hosts where ZAP's headless AJAX spider earns its (slow) time.


SPA_TECH = {"react", "angular", "angularjs", "vue", "vue.js", "nuxt", "nuxt.js", "next.js", "svelte",
            "sveltekit", "ember", "ember.js", "backbone", "backbone.js", "preact", "gatsby", "remix",
            "solidjs", "alpine", "alpine.js"}


GECKODRIVER = "/usr/local/bin/geckodriver"


ZAP_JOB_TYPES = {"spider", "spiderAjax", "passiveScan-wait", "report"}


ZAP_ACTIVE_JOB_TYPES = ZAP_JOB_TYPES | {"activeScan"}   # only when the ZAP active-scan switch is on


ZAP_GROUP = {0: "content", 1: "login", 2: "redirect", 5: "unknown", 9: "dead end"}


def zap_candidates(db: DB, scan_id: str, light_hosts: list[str], roots: list[str], max_hosts: int,
                   selected: list[str] | None = None) -> dict:
    """Every host ZAP could scan, best first, with the default (recommended) pick and the current selection."""
    light = set(light_hosts)
    rows = db.all("SELECT host, web_url, http_status, tls FROM assets WHERE scan_id = ?", scan_id)
    live = {r["host"]: r["web_url"] for r in rows if r["host"] in light and r["web_url"]}
    from_tls = False
    if not live:
        # BBOT found nothing (failed or skipped): use hosts that completed a TLS handshake with a matching certificate
        for r in rows:
            t = json.loads(r["tls"] or "{}")
            if r["host"] in light and t and not t.get("mismatched"):
                live[r["host"]] = f"https://{r['host']}/"
        from_tls = bool(live)
    live = {h: u for h, u in live.items()
            if urllib.parse.urlsplit(u or "").scheme in ("http", "https") and urllib.parse.urlsplit(u).hostname}
    status = {r["host"]: r["http_status"] for r in rows}
    root_set = set(roots)
    order = sorted(live, key=lambda h: (h not in root_set, status_rank(status.get(h)), not h.startswith("www."), h))
    recommended = [h for h in order if h in root_set or status_rank(status.get(h)) != 9][:max_hosts]
    rec = set(recommended)
    chosen = [h for h in order if h in set(selected)] if selected is not None else recommended
    cs = set(chosen)
    items = []
    for h in order:
        rk = status_rank(status.get(h))
        items.append({"host": h, "url": live[h], "status": status.get(h), "group": ZAP_GROUP.get(rk, "unknown"),
                      "root": h in root_set, "recommended": h in rec, "selected": h in cs,
                      "note": ("answers " + str(status.get(h)) + " at the front page; usually nothing to crawl") if rk == 9 else None})
    return {"candidates": items, "selected": chosen, "recommended": recommended, "from_tls": from_tls,
            "dead_ends": sum(1 for h in order if h not in root_set and status_rank(status.get(h)) == 9)}


def zap_targets(c: Ctx) -> list[str]:
    db = c.db()
    try:
        info = zap_candidates(db, c.scan_id, c.light_hosts, c.roots, int(c.options.get("zap_max_hosts", 30)),
                              c.options.get("zap_selected"))
    finally:
        db.close()
    c.results["zap_from_tls"] = info["from_tls"]
    c.results["zap_skipped_dead"] = info["dead_ends"]
    crawlable = len(info["candidates"]) - info["dead_ends"]
    c.results["zap_not_picked"] = sum(not i["selected"] and (i["root"] or not i["note"]) for i in info["candidates"]) if info["selected"] != info["recommended"] else 0
    c.over_limit.pop("zap", None)                    # asked again once a person has picked, and that answer counts
    if info["selected"] == info["recommended"] and crawlable > len(info["selected"]):     # a person's own pick isn't a limit
        c.left_out("zap", f"{crawlable - len(info['selected'])} of {crawlable} hosts in the ZAP crawl")
    url = {i["host"]: i["url"] for i in info["candidates"]}
    return [url[h] for h in info["selected"]]


ZAP_SPIDER_MAX_DEPTH = 5       # links followed from the start page


ZAP_SPIDER_MAX_CHILDREN = 25   # child links per node: keeps big marketing sites from exploding into tens of thousands of URLs


def _spa_hosts(c: Ctx) -> set[str]:
    """Hosts fingerprinted as JS single-page apps, where ZAP's headless AJAX spider is worth its time."""
    if c.state is None:        # pure plan-building (no scan/DB context): nothing to look up
        return set()
    db = c.db()
    try:
        rows = db.all("SELECT host, tech FROM assets WHERE scan_id = ?", c.scan_id)
    finally:
        db.close()
    out: set[str] = set()
    for r in rows:
        for t in json.loads(r["tech"] or "[]"):
            if str(t).split(" ")[0].strip().lower() in SPA_TECH:
                out.add(r["host"]); break
    return out


def build_zap_plan(c: Ctx, targets: list[str]) -> dict:
    """One ZAP context per host, so each crawl stays on its own host instead of re-crawling the whole estate."""
    spider = int(c.options.get("zap_spider_minutes", c.settings.zap_spider_minutes))
    ajax = int(c.options.get("zap_ajax_minutes", c.settings.zap_ajax_minutes))
    ajax_mode = str(c.options.get("zap_ajax_hosts", getattr(c.settings, "zap_ajax_hosts", "spa"))).lower()
    spa = _spa_hosts(c) if ajax_mode == "spa" else set()
    excludes = [rf"https?://([a-z0-9-]+\.)*{re.escape(e)}(:\d+)?([/?#].*)?" for e in c.exclusions]
    contexts, jobs = [], []
    for i, t in enumerate(targets, 1):
        host = urllib.parse.urlsplit(t).hostname
        name = f"host{i:03d}"
        contexts.append({"name": name, "urls": [t], "includePaths": [rf"https?://{re.escape(host)}(:\d+)?([/?#].*)?"],
                         "excludePaths": excludes})
        jobs.append({"type": "spider", "parameters": {"context": name, "url": t, "maxDuration": spider,
                                                      "maxDepth": ZAP_SPIDER_MAX_DEPTH, "maxChildren": ZAP_SPIDER_MAX_CHILDREN}})
        if ajax_mode == "all" or (ajax_mode == "spa" and host in spa):   # headless AJAX crawl only where it pays off
            jobs.append({"type": "spiderAjax", "parameters": {"context": name, "url": t, "maxDuration": ajax,
                                                              "maxCrawlDepth": ZAP_SPIDER_MAX_DEPTH, "browserId": "firefox-headless",
                                                              "scopeCheck": "Strict"}})   # block other hosts, bar .js and .css files
    active = bool(c.options.get("zap_active"))
    if active:
        per = int(c.options.get("zap_active_minutes", 10))
        for ctx in contexts:
            jobs.append({"type": "activeScan", "parameters": {
                "context": ctx["name"], "policy": "Default Policy",
                "maxScanDurationInMins": per, "maxRuleDurationInMins": max(1, per // 5)}})
    out = str(c.run_dir / "zap")
    jobs += [
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 30}},
        {"type": "report", "parameters": {"template": "traditional-json", "reportDir": out, "reportFile": "zap-estate.json"}},
        {"type": "report", "parameters": {"template": "traditional-html", "reportDir": out, "reportFile": "zap-estate.html"}},
    ]
    return {
        "env": {"contexts": contexts,
                "parameters": {"failOnError": False, "failOnWarning": False, "progressToStdout": True}},
        "jobs": jobs,
    }


def zap_minutes(c: Ctx, n_targets: int) -> int:
    """A time limit that fits the plan: per-host spider + browser crawl + startup slack, plus passive wait."""
    spider = int(c.options.get("zap_spider_minutes", c.settings.zap_spider_minutes))
    ajax = int(c.options.get("zap_ajax_minutes", c.settings.zap_ajax_minutes))
    active_per = int(c.options.get("zap_active_minutes", 10)) if c.options.get("zap_active") else 0
    return max(int(c.settings.stage_timeout_minutes.get("zap", 240)),
               int(n_targets * (spider + ajax + active_per + 1.5)) + 45)


def validate_zap_plan(plan: dict, allow_active: bool = False) -> None:
    allowed = ZAP_ACTIVE_JOB_TYPES if allow_active else ZAP_JOB_TYPES
    types = {j.get("type") for j in plan.get("jobs", [])}
    if not types <= allowed:
        extra = sorted(types - allowed)
        raise StageFailed(f"ZAP plan contains jobs that aren't permitted here: {extra}"
                          + (" (active scanning is off)" if "activeScan" in extra else ""))


def _reload_options(c: Ctx) -> None:
    db = c.db()
    try:
        c.options = json.loads(db.one("SELECT options FROM scans WHERE id = ?", c.scan_id)["options"])
    finally:
        db.close()


WITHHELD = "Not stored, because ZAP can quote a secret here. Open the page to see it."


# The rules that quote only a response header or policy, a cookie's name or a private IP address, read from the source of the
# pinned passive rules (pscanrules 70). Any other rule can quote the page or a request, so what it saw isn't kept (#302).
SAFE_EVIDENCE = {"2", "10010", "10011", "10015", "10020", "10021", "10035", "10036", "10037", "10038", "10054", "10055", "10061", "10098"}


def _clean_url(url: str) -> str:
    """The address without a login or the value of any parameter. shortcut: a token in the path (/reset/abc) or alone after
    the "?" stays, because it looks like any other page; mask those too if ZAP is ever pointed at such links."""
    def values(s: str) -> str:
        return "&".join(re.sub(r"=.+", "=[removed]", p, count=1, flags=re.S) for p in s.split("&"))
    rest, hash_, fragment = url.partition("#")
    path, mark, query = rest.partition("?")
    path = re.sub(r"(;[^=/;]*=)[^/;]+", r"\1[removed]", re.sub(r"//[^/]*@", "//", path))
    return hide(path + mark + values(query) + hash_ + values(fragment))


def stored_report(data: dict) -> dict:
    """The version of ZAP's JSON report that is kept."""
    data.pop("sequences", None)
    for site in data["site"]:
        for al in site.get("alerts") or []:
            safe = str(al.get("pluginid")) in SAFE_EVIDENCE
            al["otherinfo"] = _quote(al.get("otherinfo")) if safe else ""
            al["instances"] = [_stored_instance(i, safe) for i in al.get("instances") or []]
    return data


def _quote(text: object) -> str:
    """What a safe rule saw. A policy (10055) can name an address with a key in it."""
    return re.sub(r"\S+", lambda m: _clean_url(m[0]) if "?" in m[0] else m[0], hide(str(text or "")))


def _stored_instance(inst: dict, safe: bool) -> dict:
    evidence = str(inst.get("evidence") or "")
    # 10020 can quote a whole meta tag, and a cookie without a name is quoted by its value
    safe = safe and not evidence.startswith("<") and not (evidence.lower().startswith("set-cookie") and not inst.get("param"))
    out = {k: _clean_url(str(inst[k])) for k in ("uri", "nodeName", "param") if k in inst}
    out |= {k: inst[k] for k in ("id", "method") if k in inst}
    if safe:
        out |= {k: _quote(inst[k]) for k in ("evidence", "otherinfo") if k in inst}
    elif evidence or inst.get("attack") or inst.get("otherinfo"):
        out["evidence"] = WITHHELD
    return out


def _stored_html(text: str) -> str:
    """The same for the HTML report. It names an alert's rule after its evidence, so evidence is dropped from all of them."""
    def cell(m: re.Match) -> str:
        label, value = m[2].strip(), html.unescape(m[4])
        if label in ("Node Name", "Parameter"):
            value = _clean_url(value)
        elif value.strip() and label != "Method":
            value = WITHHELD
        return m[1] + m[2] + m[3] + html.escape(value)

    def link(m: re.Match) -> str:
        url = html.escape(_clean_url(html.unescape(m[2])))
        return f'{m[1]}<a href="{url}">{url}</a>'
    text = re.sub(r'(class="indent2">)([^<"]*)(</td>\s*<td[^>]*>)([^<]*)', cell, text)
    return re.sub(r'(class="indent1">[^<"]*</td>\s*<td[^>]*>)<a href="([^"]*)">[^<]*</a>', link, text)


def clean_reports(folder: Path) -> list[str]:
    """Rewrite ZAP's two reports without the secrets they can quote. One that isn't complete can't be cleaned, so it is
    deleted; returns the names of those. A report that can't be written doesn't stop the other: the error is raised last."""
    deleted: list[str] = []
    failed: OSError | None = None
    for name, clean in (("zap-estate.json", lambda t: json.dumps(stored_report(json.loads(t)), indent=1)), ("zap-estate.html", _stored_html)):
        path = folder / name
        tmp = path.with_name(name + ".scrub")
        if path.is_symlink() or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            try:
                if name.endswith(".html") and not text.rstrip().endswith("</html>"):
                    raise ValueError("cut off")
                text = clean(text)
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                path.unlink()
                deleted.append(name)
                continue
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, path)
        except OSError as exc:
            failed = failed or exc
        finally:
            tmp.unlink(missing_ok=True)
    if failed:
        raise failed
    return deleted


def zap_home(run_dir: Path) -> Path:
    """ZAP's home folder for this scan's run. Its session database holds every request and response, secrets included (#316),
    so the stage deletes it when it ends, and a restart does for one that never got to."""
    return run_dir / "zap" / "home"


def _reachable(url: str) -> bool:
    try:
        return public_ip(urllib.parse.urlsplit(url).hostname or "") is not None
    except UnicodeError:                # a name DNS can't encode
        return False


async def _through_proxy(c: Ctx, targets: list[str], port: int) -> tuple[list[str], list[str]]:
    """The targets ZAP can reach through the proxy that refuses private addresses (asm/browser_proxy.py, #356), and the
    hosts of the rest. Those are left out, or ZAP would report on the proxy's refusal page as if it were theirs."""
    try:
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.close()
    except OSError as exc:              # ZAP would reach nothing and report that all is well
        raise StageFailed("The app's filtering proxy, which keeps ZAP away from private addresses, isn't running. Restart the app.") from exc
    ok = await asyncio.gather(*(asyncio.to_thread(_reachable, t) for t in targets))
    left = [urllib.parse.urlsplit(t).hostname or "" for t, reached in zip(targets, ok, strict=True) if not reached]
    if left:
        c.runner.event("zap", f"Not crawled, because the name has a private address or couldn't be looked up: {', '.join(left[:50])}"
                       + (f" and {len(left) - 50} more" if len(left) > 50 else ""), "warn")
        c.over_limit.setdefault("zap", {})[f"{len(left)} of {len(targets)} hosts in the ZAP crawl (private address, or the name couldn't be looked up)"] = None
    if len(left) == len(targets):
        raise StageSkip("every host has a private address or couldn't be looked up")
    return [t for t, reached in zip(targets, ok, strict=True) if reached], left


async def st_zap(c: Ctx) -> dict:
    active = bool(c.options.get("zap_active"))
    # A passive scan sends no attack traffic, so it starts automatically on the recommended hosts.
    # Only an active scan (attack payloads) pauses to let the operator confirm the target list.
    if active and c.options.get("zap_confirm_targets", True):
        # Checkpoint: wait for the operator to choose hosts. Other stages carry on meanwhile.
        n = len(zap_targets(c))
        if n:
            await c.runner.await_confirmation("zap", f"Waiting for you to choose which hosts ZAP should scan ({n} recommended). "
                                                     "Other stages carry on meanwhile.")
            _reload_options(c)
            c.runner.event("zap", f"Hosts confirmed: {len(c.options.get('zap_selected') or [])} selected.")
    targets = zap_targets(c)
    if not targets:
        raise StageSkip("no live web hosts (BBOT found none and no host completed a TLS handshake with a matching certificate)")
    if c.results.get("zap_from_tls"):
        c.runner.event("zap", "BBOT found no live web hosts; using hosts that answered on TLS instead.", "warn")
    port = c.state.cfg.browser_proxy_port
    not_crawled: list[str] = []
    if port:
        targets, not_crawled = await _through_proxy(c, targets, port)
    if active:
        c.runner.event("zap", "ACTIVE scanning is ON: ZAP will send attack payloads (injection, XSS and other "
                              "checks) to the selected hosts, and the AJAX spider submits forms. Only run this with "
                              "authorisation for active web-app testing and the SOC informed.", "warn")
    plan = build_zap_plan(c, targets)
    validate_zap_plan(plan, allow_active=active)
    path = c.file("zap/plan.yaml")
    path.write_text(yaml.safe_dump(plan, sort_keys=False))
    validate_zap_plan(yaml.safe_load(path.read_text()), allow_active=active)  # re-check what's on disk, right before running
    skipped = c.results.get("zap_skipped_dead", 0)
    limit = zap_minutes(c, len(targets))
    c.runner.event("zap", f"ZAP passive plan: {len(targets)} hosts, one at a time (time limit {limit} min)"
                          + (f"; skipped {skipped} hosts that only answer 403/404/5xx at the root" if skipped else ""))
    home = zap_home(c.run_dir)
    argv = ["zap.sh", "-cmd", "-autorun", str(path), "-dir", str(home),
            "-config", f"network.connection.defaultUserAgent={c.settings.user_agent}",
            "-config", f"selenium.firefoxDriver={GECKODRIVER}"]
    if port:            # everything ZAP and its browser send: a page can load a .js or .css file from any host
        for key, value in (("enabled", "true"), ("host", "127.0.0.1"), ("port", str(port))):
            argv += ["-config", f"network.connection.httpProxy.{key}={value}"]
    hosts = [urllib.parse.urlsplit(t).hostname for t in targets]
    prog = ZAP_PROGRESS[c.scan_id] = {"hosts": hosts, "host": 0, "job": "starting", "since": time.monotonic()}

    busy: set[str] = set()      # start URLs that got only 429 or 5xx: the report still lists the site, with no status (#501)

    def watch(line: str) -> bool:
        said = re.fullmatch(r"Job spider error accessing URL (\S+) status code returned : (\d{3}) expected 200", line.strip())
        if said and said[1] in targets and _busy(int(said[2])):          # ZAP prints a target exactly as the plan gave it
            busy.add(host_of(said[1]))
        m = re.match(r"Job (spider|spiderAjax|passiveScan-wait|report) started", line.strip())
        if m:
            if m.group(1) == "spider":
                prog["host"] += 1
            prog["job"], prog["since"] = m.group(1), time.monotonic()
        return any(t in line.lower() for t in ("job", "error", "warn", "report", "finished"))

    async def heartbeat():
        words = {"spider": "spidering", "spiderAjax": "crawling with headless Firefox", "passiveScan-wait": "finishing passive checks",
                 "report": "writing the report", "starting": "starting up"}
        while True:
            await asyncio.sleep(60)
            if c.runner.paused:
                continue
            n = prog["host"]
            where = f" {hosts[n - 1]} (host {n} of {len(hosts)})" if 0 < n <= len(hosts) and prog["job"] in ("spider", "spiderAjax") else ""
            mins = int((time.monotonic() - prog["since"]) // 60)
            c.runner.event("zap", f"ZAP still working: {words.get(prog['job'], prog['job'])}{where}, {mins} min on this step")

    hb = asyncio.create_task(heartbeat())
    lookups_failed = browser_proxy.refused["lookup"]
    try:
        await c.runner.run("zap", argv, limit * 60, line_filter=watch)
    finally:
        hb.cancel()
        prog["job"] = "done"
        if missed := browser_proxy.refused["lookup"] - lookups_failed:       # the screenshot browser's count too, if it ran meanwhile
            c.runner.event("zap", f"The filtering proxy didn't load {missed} requests while ZAP ran, because a name couldn't be looked up. "
                                  "Some checks may be incomplete.", "warn")
        try:
            for name in clean_reports(c.run_dir / "zap"):
                c.runner.event("zap", f"Deleted {name}: it was incomplete, so page contents that can hold a secret couldn't be removed from it.", "warn")
        except OSError as exc:                          # must not hide how the stage ended
            c.runner.event("zap", f"Couldn't remove page contents, which can hold secrets, from ZAP's saved reports ({type(exc).__name__}). "
                                  "Delete the scan if they matter.", "warn")
        try:
            if home.exists():
                shutil.rmtree(home)
        except OSError as exc:
            c.runner.event("zap", f"Couldn't delete ZAP's session database, which can hold secrets ({type(exc).__name__}). "
                                  "Delete the scan if they matter.", "warn")
    report = c.run_dir / "zap" / "zap-estate.json"
    if not report.exists():
        raise StageFailed("ZAP produced no report")
    data = json.loads(report.read_text(errors="replace") or "{}")
    in_scope_hosts = c.all_hosts
    counts: dict[str, int] = {"sites": 0, "third_party_sites": 0, "alerts": 0}
    asked = {urllib.parse.urlsplit(t).hostname or "" for t in targets}
    # a host that gave ZAP no answer has no site in its report (#485); one that only said it was busy or broken does (#501)
    missed = not_targeted(c, "zap", asked & {host_of(s.get("@name", "")) for s in data.get("site", [])} - busy | set(not_crawled))
    kept = kept_ids(missed)
    db = c.db()
    try:
        with db.tx():
            if not_crawled:                 # nothing looked at those again, so what an earlier run found there stays
                for r in db.all("SELECT DISTINCT host FROM findings WHERE scan_id = ? AND source_tool = 'zap'", c.scan_id):
                    if r["host"] not in not_crawled:
                        _clear(db, c.scan_id, "zap", r["host"], keep=kept)
            else:
                _clear(db, c.scan_id, "zap", keep=kept)
            for site in data.get("site", []):
                host = host_of(site.get("@name", ""))
                if host not in in_scope_hosts:
                    counts["third_party_sites"] += 1
                    continue
                if host in not_crawled:     # another page loaded something from it: this is the proxy's refusal, not its own answer
                    continue
                counts["sites"] += 1
                for al in site.get("alerts", []):
                    n = al.get("count") or len(al.get("instances") or [])
                    ref = f"zap:{al.get('pluginid', '')}"
                    title = f"{al.get('name')} ({n} instances)"
                    if host in missed:      # seen after all, without being targeted: this replaces the row kept for it (#476)
                        db.run("DELETE FROM findings WHERE scan_id = ? AND host = ? AND evidence_ref IN (?, ?) AND fingerprint = ? "
                               "AND id IN (SELECT value FROM json_each(?))", c.scan_id, host, ref, ref + NOT_ASKED,
                               fingerprint("zap", "web", title, [host]), json.dumps(kept))     # one plugin raises several alerts
                    _finding(db, c.scan_id, "web", _sev(al.get("riskdesc")), title,
                             host, "zap", ref, efile="zap/zap-estate.json")
                    counts["alerts"] += 1
    finally:
        db.close()
    return {**counts, **({"not_picked": n} if (n := c.results.get("zap_not_picked")) else {}), **({"not_crawled": not_crawled} if not_crawled else {}), **unheard(missed, asked)}      # so a comparison doesn't call their findings fixed
