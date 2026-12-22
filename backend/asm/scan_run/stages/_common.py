"""Shared stage utilities: the small host/JSON/HTTP/IP helpers several stages use.

Canonical home for `_under`, `_http_code`, `_load_json_any`, `_own_ips` and `_extra_ips`,
moved out of the old `extras.py` module, which the scan_run extraction deleted.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
from collections.abc import Callable
from pathlib import Path

from ..context import Ctx
from ...scope import in_scope, is_public_ip


def _under(host: str, roots: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == r or host.endswith("." + r) for r in roots)


def redirects_from(c: Ctx, url: str) -> Callable[[str], bool]:
    """The hosts a fetch of `url` may be redirected to, for http_page(follow=…): its own, and any in-scope host that isn't
    excluded or DNS-only."""
    own = urllib.parse.urlsplit(url).hostname

    def follow(h: str) -> bool:
        h = h.rstrip(".")
        # plain names only: DNS drops characters such as a soft hyphen, so another spelling could reach a refused host
        return h == own or (bool(re.fullmatch(r"[a-z0-9_.-]+", h)) and bool(in_scope([h], c.roots, c.exclusions))
                            and h not in c.dns_hosts)
    return follow


def _http_code(exc: Exception) -> int | None:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code
    m = re.search(r"HTTP Error (\d{3})", str(exc))
    return int(m.group(1)) if m else None


def _load_json_any(path: Path):
    """JSON document or JSON lines."""
    if not path.exists():
        return []
    text = path.read_text(errors="replace").strip()
    if not text:
        return []
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        out = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith(("{", "[")):
                try:
                    out.append(json.loads(line))
                except (ValueError, RecursionError):
                    pass
        return out


def _own_ips(c: Ctx) -> dict[str, list[str]]:
    """Public IPs that are yours: not CDN edges, not shared third-party platforms."""
    db = c.db()
    try:
        rows = db.all("SELECT host, ips, cdn, third_party FROM assets WHERE scan_id = ?", c.scan_id)
    finally:
        db.close()
    shared = set(json.loads(c.file("services/shared_ips.json").read_text() or "[]")) \
        if (c.run_dir / "services" / "shared_ips.json").exists() else set()
    out: dict[str, list[str]] = {}
    for r in rows:
        if r["cdn"] or r["third_party"]:
            continue
        for ip in json.loads(r["ips"]):
            if is_public_ip(ip) and ip not in shared:
                out.setdefault(ip, []).append(r["host"])
    for ip in _extra_ips(c):
        out.setdefault(ip, [])
    return out


def _extra_ips(c: Ctx) -> list[str]:
    ips = [ip for ip in c.options.get("extra_ips", []) if is_public_ip(ip)]
    f = c.run_dir / "cloud" / "cloudlist_ips.txt"
    if f.exists():
        ips += [ip for ip in f.read_text().split() if is_public_ip(ip)]
    return sorted(set(ips))
