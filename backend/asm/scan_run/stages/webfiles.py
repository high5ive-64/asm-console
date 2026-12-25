"""robots.txt & security.txt fetch plus classic exposed-file probes on live web hosts."""
from __future__ import annotations

import asyncio
import re
import urllib.parse

from ..context import Ctx, StageSkip
from ..intake import BAD_CERT, _finding, _upsert_asset
from ._common import redirects_from
from .port_check import not_targeted, unheard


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


def _text(detect):
    """A plain-text file: a page that a site serves for every path never counts."""
    return lambda b: "<html" not in b[:200].lower() and b.lstrip()[:1] != "<" and detect(b)


# [ \t], not \s: \s also takes line ends, so a page of blank lines would hold up the event loop.
_AWS_SECRET = re.compile(r"(?m)^[ \t]*aws_secret_access_key[ \t]*=[ \t]*([A-Za-z0-9/+]{40})[ \t\r]*$")
_NPM_LOGIN = re.compile(r"""(?m)^[ \t]*(?://\S+:)?_(?:authToken|auth|password)[ \t]*=[ \t]*["']?+([^\s"']{8,})""")
_WP_PASSWORD = re.compile(r"""(?m)^[ \t]*define\([ \t]*['"]DB_PASSWORD['"][ \t]*,[ \t]*(?:'((?:\\.|[^'\\\n])+)'|"((?:\\.|[^"\\\n])+)")""")
_PLACEHOLDER = re.compile(r"^\$\{?[a-z_]\w*\}?$|^<.*>$|^%\w+%$|^\{\{.*\}\}$|EXAMPLEKEY$|^(example|change_?me|placeholder)$|your[_-]|password_here|^(.)\2+$", re.I)


def _holds(rx: re.Pattern, body: str) -> bool:
    """The file gives a value that isn't a sample, a placeholder or a reference to an environment variable."""
    return any(not _PLACEHOLDER.search(next(v for v in m.groups() if v)) for m in rx.finditer(body.lstrip("\ufeff")))


EXPOSED_FILES = [
    ("/.git/config", "high", "Exposed Git repository config", _text(lambda b: "[core]" in b)),
    ("/.git/HEAD", "high", "Exposed Git repository (HEAD)", _text(lambda b: b.strip().startswith("ref:") or bool(re.fullmatch(r"[0-9a-f]{40}", b.strip())))),
    ("/.env", "high", "Exposed environment file (.env)", _text(lambda b: bool(_env_keys(b)))),
    ("/.svn/entries", "medium", "Exposed Subversion metadata", _text(lambda b: b.strip()[:12].split(chr(10), 1)[0].strip().isdigit() or "svn:" in b[:200])),
    ("/.aws/credentials", "high", "Credential in a public file: AWS secret key", _text(lambda b: _holds(_AWS_SECRET, b))),
    ("/.npmrc", "high", "Credential in a public file: npm registry login", _text(lambda b: _holds(_NPM_LOGIN, b))),
    ("/wp-config.php.bak", "high", "Credential in a public file: WordPress database password",
     lambda b: b.lstrip("\ufeff \r\n\t").startswith("<?php") and _holds(_WP_PASSWORD, b)),
    ("/server-status", "medium", "Apache status page open to anyone",
     lambda b: "<h1>Apache Server Status for " in b and "Server Version:" in b),
]


def _leak_evidence(path: str, body: str) -> str:
    if path.startswith("/.env"):
        keys = _env_keys(body)
        shown = ", ".join(keys[:20]) + ("..." if len(keys) > 20 else "")
        return f"{path} served HTTP 200. {len(keys)} variable name(s): {shown}. Values withheld."
    if path == "/server-status":
        return f"{path} served HTTP 200 with Apache's live status page. Content withheld."
    if not path.startswith(("/.git", "/.svn")):
        return f"{path} served HTTP 200 and holds a credential. Value withheld; it was not tested."
    return f"{path} served HTTP 200 with repository/metadata content. Retrieve it directly to assess; content withheld here."


_SERVED_FROM = re.compile(r" Served from (\S+)\.")      # in a finding's evidence: the address that served the file


async def st_webfiles(c: Ctx) -> dict:
    """Light, explicit fetch of robots.txt and /.well-known/security.txt for each live web host, plus a short
    allowlist of exposed files (EXPOSED_FILES) that raise an exposure finding on a real 200. BBOT's
    own modules are conditional and often silent, so fetch directly - ordinary GETs, no attack traffic; secret
    values are never stored. A leak found earlier is closed only when the address that served its file was asked again
    and answered without it (web_url may have moved from http to https since), and not over a certificate that didn't verify (that server may be someone else's) or from a page that broke off."""
    db = c.db()
    try:
        rows = db.all("SELECT host, web_url FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL", c.scan_id)
        # shortcut: a leak recorded before the address was kept (#313) still closes on whatever web_url is now
        served = {(r["host"], r["title"]): m[1] for r in db.all(
            "SELECT host, title, evidence_ref FROM findings WHERE scan_id = ? AND source_tool = 'webfiles'", c.scan_id)
            if (m := _SERVED_FROM.search(r["evidence_ref"] or ""))}
    finally:
        db.close()
    targets = [(r["host"], str(r["web_url"]).rstrip("/")) for r in rows if r["web_url"] and r["host"] not in c.dns_hosts]
    if not targets:
        raise StageSkip("no live web hosts")
    sem = asyncio.Semaphore(8)
    robots_lines: list[str] = []
    sec: dict[str, str] = {}
    leaks: list[dict] = []
    answered: list[str] = []                        # one entry per file probe that got an answer
    settled: list[tuple[str, str]] = []             # (host, title) of those whose answer replaces an earlier finding
    unread: list[str] = []                          # "host title" of each file whose request got no answer (#500)

    async def one(host: str, base: str):
        follow = redirects_from(c, base)
        async with sem:
            rp = await c.providers.http_page(f"{base}/robots.txt", timeout=12, max_bytes=256 * 1024, follow=follow)
            if rp and rp.get("status") == 200 and isinstance(rp.get("body"), str):
                body = rp["body"]
                if "<html" not in body[:200].lower() and any(k in body.lower() for k in ("disallow", "allow", "user-agent")):
                    robots_lines.extend(_robots_paths(body, base))
            for loc in ("/.well-known/security.txt", "/security.txt"):
                sp = await c.providers.http_page(f"{base}{loc}", timeout=12, max_bytes=64 * 1024, follow=follow)
                if sp and sp.get("status") == 200 and isinstance(sp.get("body"), str):
                    body = sp["body"]
                    if "contact:" in body.lower() and "<html" not in body[:200].lower():
                        m = re.search(r"(?im)^contact:\s*(.+)$", body)
                        sec[host] = (m.group(1).strip()[:200] if m else "") or (sp.get("url") or "present")
                        break
            for path, sev, name, detect in EXPOSED_FILES:
                title = f"{name} ({path})"
                url, first = f"{base}{path}", served.get((host, title))
                # the address that served it last time decides first; today's only once that one answers without it
                again = first and first != url and urllib.parse.urlsplit(first).hostname == urllib.parse.urlsplit(url).hostname
                for u in [first, url] if again else [url]:
                    ep = await c.providers.http_page(u, timeout=12, max_bytes=64 * 1024, follow=follow)
                    if not ep or ep["status"] in (408, 429) or ep["status"] >= 500:
                        unread.append(f"{host} {title}")
                        break
                    eb, bad_cert = ep["body"], ep.get("bad_cert")
                    if ep["status"] == 200 and detect(eb):
                        answered.append(host)
                        settled.append((host, title))
                        leaks.append({"host": host, "severity": sev, "title": title,
                                      "evidence": f"{_leak_evidence(path, eb)} Served from {u}." + (BAD_CERT if bad_cert else "")})
                        break
                    if bad_cert or ep.get("cut"):
                        answered.append(host)
                        break
                else:
                    answered.append(host)
                    settled.append((host, title))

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
            for host, title in settled:
                db.run("DELETE FROM findings WHERE scan_id = ? AND source_tool = 'webfiles' AND host = ? AND title = ?", c.scan_id, host, title)
            for lk in leaks:
                _finding(db, c.scan_id, "exposure", lk["severity"], lk["title"], lk["host"], "webfiles", lk["evidence"])
    finally:
        db.close()
    missed = not_targeted(c, "webfiles", set(answered))
    return {**unheard(missed, [h for h, _ in targets]), **({"no_answer_titles": sorted(unread)} if unread else {}), "hosts": len(targets), "robots_paths": len(uniq), "security_txt": len(sec), "exposed_files": len(leaks),
            "files_not_checked": len(targets) * len(EXPOSED_FILES) - len(answered)}
