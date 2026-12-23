"""The hosts a live host's front page refers to, read from the page the tech stage already fetched.

No extra request is made and nothing here is ever fetched: only host names are kept, so a third-party name a page
mentions is recorded as a name and never scanned. A reference is what the page says, not a confirmed dependency.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urljoin, urlsplit

MAX_PER_HOST = 40
_SCAN_BYTES = 300_000
# namespace and schema addresses that appear in markup without being a dependency of the page
_NOISE = {"www.w3.org", "w3.org", "schema.org", "www.schema.org", "ogp.me", "purl.org", "xmlns.com", "json-schema.org",
          "example.com", "www.example.com", "localhost"}
_ATTRS = (
    ("script", re.compile(r"""<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)""", re.I)),
    ("form", re.compile(r"""<form\b[^>]*?\baction\s*=\s*["']([^"']+)""", re.I)),
    ("frame", re.compile(r"""<i?frame\b[^>]*?\bsrc\s*=\s*["']([^"']+)""", re.I)),
)
_LINK = re.compile(r"""<link\b[^>]*""", re.I)
_LINK_ATTR = re.compile(r"""\b(rel|as|href)\s*=\s*(?:["']([^"']*)|([^\s"'>]+))""", re.I)
_ABSOLUTE = re.compile(r"""https?://[A-Za-z0-9.-]{3,253}""", re.I)


def _name(url: str, base: str) -> str | None:
    """The host name a URL points at, or None for a malformed one, an IP address or a namespace address."""
    try:
        name = (urlsplit(urljoin(base, url.strip())).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if "." not in name or name in _NOISE or not re.fullmatch(r"[\w.-]+", name):
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


def _links(body: str) -> list[tuple[str, str]]:
    """(kind, address) of the <link> tags that load something; an icon, canonical address or DNS hint isn't a dependency."""
    out = []
    for tag in _LINK.finditer(body):
        a = {m[1].lower(): m[2] or m[3] or "" for m in _LINK_ATTR.finditer(tag[0])}
        rel = a.get("rel", "").lower().split()
        kind = "style" if "stylesheet" in rel else "script" if "modulepreload" in rel or ("preload" in rel and a.get("as", "").lower() == "script") else None
        if kind and a.get("href"):
            out.append((kind, a["href"]))
    return out


def extract_refs(host: str, requested: str, page: dict) -> set[tuple[str, str]]:
    """(kind, host name) pairs the page refers to, other than the host itself, at most MAX_PER_HOST of them."""
    me = host.lower()
    final = page.get("url") or requested
    if 300 <= (page.get("status") or 0) < 400:              # a redirect that wasn't followed, e.g. out of the scope
        final = (page.get("headers") or {}).get("location", "").split(", ")[0] or final      # sent twice, it arrives joined
    out: set[tuple[str, str]] = set()
    moved = _name(final, requested)
    if moved and moved != me:
        out.add(("redirect", moved))
    body = (page.get("body") or "")[:_SCAN_BYTES]
    for kind, url in [*((k, m.group(1)) for k, rx in _ATTRS for m in rx.finditer(body)), *_links(body)]:
        n = _name(url, final)
        if n and n != me and n != moved:         # a relative address on a redirected page is just the redirect again
            out.add((kind, n))
    seen = {n for _, n in out}
    for m in _ABSOLUTE.finditer(body):
        n = _name(m.group(0), final)
        if n and n != me and n not in seen:
            out.add(("mention", n))
            seen.add(n)
    return set(sorted(out, key=lambda r: (r[0] == "mention", r))[:MAX_PER_HOST])
