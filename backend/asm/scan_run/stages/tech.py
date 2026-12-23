"""Technology fingerprints (Wappalyzer rules, community fork)."""
from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path

from ..context import Ctx, StageSkip
from ..intake import BAD_CERT, _finding, _upsert_asset, _valid_web_url
from ...signin import REMOTE, TOOL as SIGN_IN_TOOL, sign_in_page
from ...webrefs import extract_refs
from ._common import redirects_from, whole_answer


WAPPALYZER_DIRS = [Path(os.environ.get("ASM_WAPPALYZER_DIR", "/opt/wappalyzer"))]
MAX_BYTES = 512 * 1024


def _find_tech_dir() -> Path | None:
    for base in WAPPALYZER_DIRS:
        if not base.exists():
            continue
        if (base / "a.json").exists():
            return base
        for p in sorted(base.rglob("technologies")):
            if (p / "a.json").exists() or any(p.glob("*.json")):
                return p
    return None


def _pattern(raw) -> list[tuple[re.Pattern, str | None]]:
    r"""Wappalyzer pattern 'regex\;version:\1\;confidence:50' -> (compiled regex, version template)."""
    out = []
    for item in (raw if isinstance(raw, list) else [raw]):
        if not isinstance(item, str):
            continue
        parts = item.split("\\;")
        version = next((p[8:] for p in parts[1:] if p.startswith("version:")), None)
        try:
            out.append((re.compile(parts[0], re.I), version))
        except re.error:
            continue
    return out


def load_fingerprints(tech_dir: Path) -> dict[str, dict]:
    techs: dict[str, dict] = {}
    for f in sorted(tech_dir.glob("*.json")):
        try:
            data = json.loads(f.read_text(errors="replace"))
        except json.JSONDecodeError:
            continue
        for name, t in data.items():
            if not isinstance(t, dict):
                continue
            techs[name] = {
                "headers": {k.lower(): _pattern(v) for k, v in (t.get("headers") or {}).items()},
                "cookies": {k.lower(): _pattern(v) for k, v in (t.get("cookies") or {}).items()},
                "meta": {k.lower(): _pattern(v) for k, v in (t.get("meta") or {}).items()},
                "html": _pattern(t.get("html") or []),
                "scriptSrc": _pattern(t.get("scriptSrc") or t.get("scripts") or []),
                "url": _pattern(t.get("url") or []),
                "implies": [i.split("\\;")[0] for i in (t.get("implies") if isinstance(t.get("implies"), list)
                                                         else [t["implies"]] if t.get("implies") else [])],
                "cpe": t.get("cpe"),
            }
    return techs


def _version(tpl: str | None, m: re.Match) -> str:
    if not tpl:
        return ""
    def sub(mm: re.Match) -> str:
        i = int(mm.group(1))
        try:
            return m.group(i) or ""
        except IndexError:
            return ""
    v = re.sub(r"\\(\d)", sub, tpl)
    if "?" in v:                     # ternary "\\1?a:b" after substitution: "x?a:b" / "?a:b"
        cond, _, rest = v.partition("?")
        a, _, b = rest.partition(":")
        v = a if cond else b
    v = v.strip()
    return v if re.fullmatch(r"[\w.\-+]{1,30}", v) else ""


def fingerprint(page: dict, techs: dict[str, dict]) -> dict[str, str]:
    """Technology name -> version ('' if unknown) for one fetched page."""
    body = page.get("body") or ""
    headers = {k.lower(): str(v) for k, v in (page.get("headers") or {}).items()}
    cookies = {k.lower(): v for k, v in (page.get("cookies") or {}).items()}
    metas: dict[str, str] = {}
    for m in re.finditer(r"<meta\b[^>]*>", body[:200_000], re.I):
        tag = m.group(0)
        n = re.search(r"""(?:name|property)\s*=\s*["']([^"']+)""", tag, re.I)
        c = re.search(r"""content\s*=\s*["']([^"']*)""", tag, re.I)
        if n and c:
            metas[n.group(1).lower()] = c.group(1)
    scripts = re.findall(r"""<script[^>]+src\s*=\s*["']([^"']+)""", body[:300_000], re.I)
    html = body[:300_000]
    found: dict[str, str] = {}

    def hit(name: str, pats, text: str) -> None:
        for rx, tpl in pats:
            m = rx.search(text)
            if m:
                v = _version(tpl, m)
                if name not in found or (v and not found[name]):
                    found[name] = v
                return

    for name, t in techs.items():
        for h, pats in t["headers"].items():
            if h in headers:
                hit(name, pats or [(re.compile(""), None)], headers[h])
        for ck, pats in t["cookies"].items():
            if ck in cookies:
                hit(name, pats or [(re.compile(""), None)], cookies[ck][:4096])     # a cookie's usual limit
        for mk, pats in t["meta"].items():
            if mk in metas:
                hit(name, pats, metas[mk])
        if t["scriptSrc"]:
            for s in scripts:
                hit(name, t["scriptSrc"], s)
        if t["html"]:
            hit(name, t["html"], html)
        if t["url"]:
            hit(name, t["url"], page.get("url") or "")
    # implied technologies (WordPress -> PHP, ...)
    queue = list(found)
    while queue:
        for imp in techs.get(queue.pop(), {}).get("implies", []):
            if imp in techs and imp not in found:
                found[imp] = ""
                queue.append(imp)
    return found


def versioned_cpe(cpe: str | None, version: str) -> str | None:
    if not cpe or not version:
        return None
    parts = cpe.split(":")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    parts[5] = version
    return ":".join(parts)


async def st_tech(c: Ctx) -> dict:
    tech_dir = _find_tech_dir()
    if not tech_dir:
        raise StageSkip("Wappalyzer fingerprints aren't installed in this image (rebuild the container)")
    techs = load_fingerprints(tech_dir)
    db = c.db()
    try:
        rows = db.all("SELECT host, web_url FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL", c.scan_id)
    finally:
        db.close()
    # a malformed stored address (seen from an early BBOT 3 parse) falls back to https://host/
    targets = c.first("tech", [(r["host"], r["web_url"] if _valid_web_url(r["web_url"]) else f"https://{r['host']}/")
                               for r in rows if r["host"] in c.light_hosts], 300, "hosts in the technology check")
    if not targets:
        raise StageSkip("no live web hosts")
    c.runner.event("tech", f"Fetching the front page of {len(targets)} live hosts (one ordinary request each) and matching "
                           f"{len(techs)} Wappalyzer fingerprints.")
    sem = asyncio.Semaphore(8)
    results: dict[str, dict[str, str]] = {}
    refs: dict[str, set[tuple[str, str]]] = {}
    sign_in: dict[str, tuple[tuple[str, str] | None, bool]] = {}       # host -> what its page asks for, and whether that can close an earlier finding
    failed: list[str] = []

    async def one(host: str, url: str) -> None:
        async with sem:
            await c.runner.wait_while_paused()
            if c.runner.cancelled:
                return
            try:
                page = await c.providers.http_page(url, timeout=15, max_bytes=MAX_BYTES, follow=redirects_from(c, url))
                if page:
                    results[host] = fingerprint(page, techs)
                    refs[host] = extract_refs(host, url, page)
                    asks = sign_in_page(host, page)
                    clear = page["status"] not in (403, 408, 429) and page["status"] < 500 and whole_answer(page, url, MAX_BYTES)
                    sign_in[host] = ((asks[0], asks[1] + (BAD_CERT if page.get("bad_cert") else "")) if asks else None, clear)
            except Exception as exc:             # one odd page never fails the stage
                failed.append(host)
                c.runner.event("tech", f"{host}: couldn't fingerprint ({type(exc).__name__}: {str(exc)[:120]})", "warn")
    await asyncio.gather(*(one(h, u) for h, u in targets))
    cpes: dict[str, list[str]] = {}
    db = c.db()
    try:
        with db.tx():
            db.run("DELETE FROM web_refs WHERE scan_id = ?", c.scan_id)     # a re-run replaces the last one's
            for host, found in results.items():
                for kind, target in refs.get(host, ()):
                    db.run("INSERT OR IGNORE INTO web_refs (scan_id, host, kind, target) VALUES (?, ?, ?, ?)", c.scan_id, host, kind, target)
                _upsert_asset(db, c.scan_id, host, tech=[f"{n} {v}".strip() for n, v in found.items()])
                for n, v in found.items():
                    cp = versioned_cpe(techs.get(n, {}).get("cpe"), v)
                    if cp:
                        cpes.setdefault(host, []).append(cp)
            for host, (asks, clear) in sign_in.items():
                if asks or clear:
                    db.run("DELETE FROM findings WHERE scan_id = ? AND source_tool = ? AND host = ?", c.scan_id, SIGN_IN_TOOL, host)
                if asks:
                    _finding(db, c.scan_id, "surface", "info", asks[0], host, SIGN_IN_TOOL, asks[1], confidence="probable")
    finally:
        db.close()
    c.file("tech/fingerprints.json").write_text(json.dumps(results, indent=2))
    c.file("tech/cpes.json").write_text(json.dumps(cpes, indent=2))
    pages = [asks[0] for asks, _ in sign_in.values() if asks]
    return {"sign_in_pages": len(pages), "remote_access_pages": sum(t.startswith(REMOTE) for t in pages), "hosts_fetched": len(results), "hosts_failed": len(failed), "technologies": len({n for f in results.values() for n in f}),
            "with_versions": len({f"{n} {v}" for f in results.values() for n, v in f.items() if v}),
            "cpes": len({x for v in cpes.values() for x in v})}
