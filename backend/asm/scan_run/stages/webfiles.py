"""robots.txt & security.txt fetch plus classic exposed-file probes on live web hosts."""
from __future__ import annotations

import asyncio
import re
import urllib.parse

from ...scope import in_scope
from ..context import Ctx, StageSkip
from ..intake import _finding, _upsert_asset


def _robots_paths(body: str, base: str) -> list[str]:
    """Full URLs for the Allow/Disallow paths named in a robots.txt body."""
    out: list[str] = []
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, val = line.split(":", 1)
        if key.strip().lower() not in ("disallow", "allow"):
            continue
        path = val.strip()
        if not path or path == "/":
            continue
        if path.startswith(("http://", "https://")):
            out.append(path)
        elif path.startswith("/"):
            out.append(base + path)
    seen: list[str] = []
    for u in out:
        if u not in seen:
            seen.append(u)
    return seen[:200]


def _env_keys(body: str) -> list[str]:
    keys = []
    for line in body.splitlines():
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line):
            keys.append(line.split("=", 1)[0].strip())
    return keys


EXPOSED_FILES = [
    ("/.git/config", "high", "Exposed Git repository config", lambda b: "[core]" in b),
    ("/.git/HEAD", "high", "Exposed Git repository (HEAD)", lambda b: b.strip().startswith("ref:") or bool(re.fullmatch(r"[0-9a-f]{40}", b.strip()))),
    ("/.env", "high", "Exposed environment file (.env)", lambda b: bool(_env_keys(b))),
    ("/.svn/entries", "medium", "Exposed Subversion metadata", lambda b: b.strip()[:12].split(chr(10), 1)[0].strip().isdigit() or "svn:" in b[:200]),
]


def _leak_evidence(path: str, body: str) -> str:
    if path.startswith("/.env"):
        keys = _env_keys(body)
        shown = ", ".join(keys[:20]) + ("..." if len(keys) > 20 else "")
        return f"{path} served HTTP 200. {len(keys)} variable name(s): {shown}. Values withheld."
    return f"{path} served HTTP 200 with repository/metadata content. Retrieve it directly to assess; content withheld here."


async def st_webfiles(c: Ctx) -> dict:
    """Light, explicit fetch of robots.txt and /.well-known/security.txt for each live web host, plus a short
    allowlist of classic leaks (.git/config, .env, .svn) that raise an exposure finding on a real 200. BBOT's
    own modules are conditional and often silent, so fetch directly - ordinary GETs, no attack traffic; secret
    values are never stored. A leak found earlier is closed only when its file was asked for again and got an answer."""
    db = c.db()
    try:
        rows = db.all("SELECT host, web_url FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL", c.scan_id)
    finally:
        db.close()
    targets = [(r["host"], str(r["web_url"]).rstrip("/")) for r in rows if r["web_url"]]
    if not targets:
        raise StageSkip("no live web hosts")
    sem = asyncio.Semaphore(8)
    robots_lines: list[str] = []
    sec: dict[str, str] = {}
    leaks: list[dict] = []
    checked: list[tuple[str, str]] = []             # (host, title) of every file probe that got an answer

    async def one(host: str, base: str):
        own = urllib.parse.urlsplit(base).hostname

        def follow(h: str) -> bool:                 # out-of-scope, excluded and DNS-only hosts get no request
            h = h.rstrip(".")
            # plain names only: DNS drops characters such as a soft hyphen, so another spelling could reach a refused host
            return h == own or (bool(re.fullmatch(r"[a-z0-9_.-]+", h)) and bool(in_scope([h], c.roots, c.exclusions))
                                and h not in c.dns_hosts)

        async with sem:
            rp = await c.providers.http_page(f"{base}/robots.txt", timeout=12, max_bytes=256 * 1024)
            if rp and rp.get("status") == 200 and isinstance(rp.get("body"), str):
                body = rp["body"]
                if "<html" not in body[:200].lower() and any(k in body.lower() for k in ("disallow", "allow", "user-agent")):
                    robots_lines.extend(_robots_paths(body, base))
            for loc in ("/.well-known/security.txt", "/security.txt"):
                sp = await c.providers.http_page(f"{base}{loc}", timeout=12, max_bytes=64 * 1024)
                if sp and sp.get("status") == 200 and isinstance(sp.get("body"), str):
                    body = sp["body"]
                    if "contact:" in body.lower() and "<html" not in body[:200].lower():
                        m = re.search(r"(?im)^contact:\s*(.+)$", body)
                        sec[host] = (m.group(1).strip()[:200] if m else "") or (sp.get("url") or "present")
                        break
            for path, sev, name, detect in EXPOSED_FILES:
                title = f"{name} ({path})"
                ep = await c.providers.http_page(f"{base}{path}", timeout=12, max_bytes=64 * 1024, follow=follow)
                if not ep or ep["status"] in (408, 429) or ep["status"] >= 500:
                    continue
                checked.append((host, title))
                if ep["status"] != 200:
                    continue
                eb = ep["body"]
                if "<html" in eb[:200].lower() or eb.lstrip()[:1] == "<":
                    continue
                if detect(eb):
                    leaks.append({"host": host, "severity": sev, "title": title, "evidence": _leak_evidence(path, eb)})

    await asyncio.gather(*(one(h, b) for h, b in targets))

    uniq: list[str] = []
    for u in robots_lines:
        if u not in uniq:
            uniq.append(u)
    c.file("urls/robots.txt").write_text("\n".join(uniq) + ("\n" if uniq else ""))

    if sec:
        db = c.db()
        try:
            with db.tx():
                for host, val in sec.items():
                    _upsert_asset(db, c.scan_id, host, security_txt=val)
        finally:
            db.close()
    db = c.db()
    try:
        with db.tx():
            for host, title in checked:
                db.run("DELETE FROM findings WHERE scan_id = ? AND source_tool = 'webfiles' AND host = ? AND title = ?", c.scan_id, host, title)
            for lk in leaks:
                _finding(db, c.scan_id, "exposure", lk["severity"], lk["title"], lk["host"], "webfiles", lk["evidence"])
    finally:
        db.close()
    return {"hosts": len(targets), "robots_paths": len(uniq), "security_txt": len(sec), "exposed_files": len(leaks),
            "files_not_checked": len(targets) * len(EXPOSED_FILES) - len(checked)}
