"""Public cloud storage: is a bucket named after the organisation listable without credentials? (#268)

Candidate names come from each in-scope root domain: the brand label, the dashed domain and the brand plus a short
fixed suffix list, capped. For each name: S3 and GCS get a HEAD (a 404 ends it), then one list request; Azure Blob is
checked only if the account's name resolves, then a list of a few common container names. Only a response that
actually lists objects is a finding (confirmed). We read the first page of the listing only to count it: no object name is kept and no
object is ever fetched. Every request goes through the DNS-pinned client (public addresses only, no redirects, no proxy) and is
spaced out, one at a time.
"""
from __future__ import annotations

import asyncio
import json
import re
import urllib.error
import urllib.request
from datetime import datetime, UTC

from ...runner import StageCancelled
from ...safe_http import pinned_opener, public_ip
from ...scope import in_scope
from ..context import Ctx, StageSkip
from ..intake import _busy, _clear, _finding

TOOL = "buckets"
SUFFIXES = ("assets", "backup", "backups", "dev", "prod", "staging", "static", "media", "public", "data", "files",
            "uploads", "logs")
AZURE_CONTAINERS = ("public", "assets", "files", "backup", "media")
MAX_CANDIDATES = 40               # names across all roots; each is tried on three providers
TIMEOUT_S = 10
MAX_BYTES = 64 * 1024             # the first page of a listing is all we read
SHOW_KEYS = 5

_pin = public_ip                  # tests replace _pin, _fetch and _pause
_pause = 0.25                     # seconds between requests: a probe, not a scan


def candidates(root: str) -> list[str]:
    """Bucket names for one root domain: brand, dashed domain, brand-suffix; valid for S3 and GCS."""
    root = root.lower().rstrip(".")
    brand = re.sub(r"[^a-z0-9-]", "", root.split(".")[0]).strip("-")
    if len(brand) < 3:
        return []
    names = [brand, re.sub(r"[^a-z0-9-]", "-", root).strip("-")] + [f"{brand}-{s}" for s in SUFFIXES]
    return list(dict.fromkeys(n for n in names if 3 <= len(n) <= 63))


def _fetch(method: str, url: str, ip: str, ua: str) -> tuple[int | None, str]:
    """One request at a pinned address: (status, first page of the body); (None, "") on a network failure."""
    req = urllib.request.Request(url, headers={"User-Agent": ua}, method=method)
    try:
        r = pinned_opener(ip).open(req, timeout=TIMEOUT_S)
    except urllib.error.HTTPError as e:
        r = e
    except Exception:  # noqa: BLE001 - any network failure just means "nothing found here"
        return None, ""
    with r:
        return r.getcode(), (r.read(MAX_BYTES).decode("utf-8", "replace") if method == "GET" else "")


def _listing(body: str, marker: str) -> dict | None:
    """What a listing response shows: how many objects its first page holds and whether there are more. Object names
    are counted, never kept (the bucket may belong to someone else). None if it isn't a listing."""
    if marker not in body[:2000]:
        return None
    count = len(re.findall(r"<Blob>" if "Enumeration" in marker else r"<Key>", body))   # not S3's bucket <Name>
    return {"count": count, "more": "<IsTruncated>true" in body or "<NextMarker>" in body}


async def _probe(c: Ctx, log, name: str) -> list[dict]:
    """Every public listing found for one candidate name, as {provider, url, keys, more}."""
    found: list[dict] = []
    ua = c.settings.user_agent

    async def call(method: str, url: str, kind: str) -> tuple[int | None, str]:
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        await asyncio.sleep(_pause)
        ip = await asyncio.to_thread(_pin, url.split("/")[2])
        status, body = (None, "") if ip is None else await asyncio.to_thread(_fetch, method, url, ip, ua)
        log({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "target": url, "kind": kind, "status": status,
             "result": "not a public address" if ip is None else "no answer" if status is None else f"HTTP {status}"})
        return status, body

    for provider, host in (("S3", f"{name}.s3.amazonaws.com"), ("GCS", f"{name}.storage.googleapis.com")):
        status, _ = await call("HEAD", f"https://{host}/", f"{provider} HEAD")
        if status is None or status == 404:
            continue
        url = f"https://{host}/?{'list-type=2&' if provider == 'S3' else ''}max-keys={SHOW_KEYS}"
        status, body = await call("GET", url, f"{provider} list")
        listing = _listing(body, "<ListBucketResult") if status == 200 else None
        if listing:
            found.append({"provider": provider, "url": url, **listing})
    account = re.sub(r"[^a-z0-9]", "", name)[:24]
    exists = await asyncio.to_thread(_pin, f"{account}.blob.core.windows.net") if len(account) >= 3 else None
    if exists:
        for container in AZURE_CONTAINERS:
            url = f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list&maxresults={SHOW_KEYS}"
            status, body = await call("GET", url, "Azure list")
            listing = _listing(body, "<EnumerationResults") if status == 200 else None
            if listing:
                found.append({"provider": "Azure Blob", "url": url, **listing})
    return found


def _record(c: Ctx, hits: list[tuple[str, str, dict]]) -> None:
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, TOOL)
            for root, name, h in hits:
                n = f"{h['count']} object{'s' if h['count'] != 1 else ''} on its first page" + (" (more exist)" if h["more"] else "")
                _finding(db, c.scan_id, "exposure", "high", f"Public {h['provider']} bucket is listable: {name}", root, TOOL,
                         f"An unauthenticated list request to {h['url']} returned an object listing: {n}. "
                         "Object names were not kept and nothing was downloaded. A bucket named like your brand is not proof it is yours: check ownership.",
                         efile="buckets/probe-log.jsonl", confidence="confirmed")
    finally:
        db.close()


async def st_buckets(c: Ctx) -> dict:
    roots = in_scope(c.roots, c.roots, c.exclusions)
    named: dict[str, str] = {}                       # candidate name -> the root it came from
    for root in roots:
        for n in candidates(root):
            named.setdefault(n, root)
    names = c.first("buckets", list(named), MAX_CANDIDATES, "guessed bucket names")
    if not names:
        raise StageSkip("no usable root domain to derive bucket names from")
    log_path = c.file("buckets/probe-log.jsonl")

    unanswered = 0                                   # a request that failed says nothing about its bucket (#594)

    def log(entry: dict) -> None:
        nonlocal unanswered
        unanswered += entry["status"] is None or _busy(entry["status"])
        with log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    hits: list[tuple[str, str, dict]] = []
    for name in names:                               # one at a time
        hits += [(named[name], name, h) for h in await _probe(c, log, name)]
    _record(c, hits)
    return {"names": len(names), "listable": len(hits), "unanswered": unanswered}
