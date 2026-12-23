"""Keys left in a site's own web code: the front page and the scripts it loads from the same address (#349).

Ordinary GETs, nothing more: no script on another host is read, no key is ever tried, and no page or script is kept. Off by
default: up to eleven requests per host is more than about one.

Values are never stored. A finding names the kind of key, the file and a hint: four characters, the length and the start of its
SHA-256, so an owner can tell which key it is. Cognito and tenant IDs are identifiers, not secrets, and are kept whole.

Formats: trufflesecurity/trufflehog v3.100.1, pkg/detectors. Every repeat is bounded, because the text is hostile.
Left out on purpose: Google "AIza" and Stripe "pk_" keys, which are meant to be public, and test-mode keys.
shortcut: scripts loaded by other scripts (lazy chunks) are not followed; upgrade if live scans show keys there.
"""
from __future__ import annotations

import asyncio
import hashlib
import html
import json
import re
import urllib.parse
from datetime import datetime, UTC
from typing import NamedTuple

from ...findings import JS_IDENTITY_POOL as IDENTITY_POOL, JS_KEY
from ...runner import StageCancelled
from ..context import Ctx, StageSkip
from ..intake import BAD_CERT, _finding
from ._common import own_web_hosts
from .code_secrets import mask

TOOL = "js-keys"
MAX_HOSTS = 150
MAX_SCRIPTS = 10
MAX_BYTES = 3 * 1024 * 1024
MAX_PLACES = 5
_pause = 0.25                     # seconds between requests to one host; tests set it to 0


class Key(NamedTuple):
    kind: str
    literal: str                  # looked for first: a plain search is cheap, and most files hold none of these
    rx: re.Pattern


def _key(kind: str, literal: str, rx: str) -> Key:
    return Key(kind, literal, re.compile(rx))


KEYS = (
    _key("AWS access key ID", "AKIA", r"\b(AKIA[A-Z0-9]{16})\b"),
    _key("Anthropic API key", "sk-ant-", r"\b(sk-ant-(?:admin01|api03)-[\w-]{93}AA)\b"),
    _key("OpenAI API key", "T3BlbkFJ", r"\b(sk-(?:(?:proj|svcacct|service)-)?[\w-]{10,180}T3BlbkFJ[\w-]{10,180})"),
    _key("xAI API key", "xai-", r"\b(xai-\w{80})\b"),
    _key("Groq API key", "gsk_", r"\b(gsk_[a-zA-Z0-9]{52})\b"),
    _key("OpenRouter API key", "sk-or-v1-", r"\b(sk-or-v1-[0-9a-f]{64})\b"),
    _key("Hugging Face token", "hf_", r"\b(hf_[a-zA-Z0-9]{34})\b"),
    _key("Replicate API token", "r8_", r"\b(r8_[\w-]{37})\b"),
    _key("GitHub token", "gh", r"\b((?:gh[pousr]|github_pat)_\w{36,255})\b"),
    _key("GitLab token", "glpat-", r"\b(glpat-(?:[\w=-]{27,300}\.[0-9a-z]{2}\.[a-z0-9]{9}|[\w=-]{20,22}))(?![\w=-])"),
    _key("npm token", "npm_", r"\b(npm_[0-9a-zA-Z]{36})\b"),
    _key("Stripe live secret key", "k_live_", r"\b([rs]k_live_[a-zA-Z0-9]{20,247})"),
    _key("Slack token", "xox", r"\b(xox[bpar]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]{10,80})"),
    _key("Slack webhook address", "hooks.slack.com/", r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,14}/B[A-Z0-9]{6,14}/[A-Za-z0-9]{23,25})"),
    _key("SendGrid API key", "SG.", r"\b(SG\.[\w-]{20,24}\.[\w-]{39,50})\b"),
    _key("Shopify access token", "shp", r"\b(shp(?:pa|at)_[0-9A-Fa-f]{32})\b"),
    _key("DigitalOcean token", "_v1_", r"\b(do[por]_v1_[a-f0-9]{64})\b"),
    _key("Databricks token", "dapi", r"\b(dapi[0-9a-f]{32})\b"),
    _key("Azure storage account key", "AccountKey=", r"AccountKey=([A-Za-z0-9+/]{86}==)"),
    # with key material after it: crypto libraries hold the bare marker
    _key("private key", "PRIVATE KEY-----", r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----(?:\\[rn]|\s){1,6}([A-Za-z0-9+/=]{40,5000})"),
)
SAS = "Azure storage SAS token"
_SIG = re.compile(r"(?:[?&;]|u0026)sig=([A-Za-z0-9%+/=]{40,100})")
_SIGNED_URL = re.compile(r"(?:credential|awsaccesskeyid)(?:=|%3d|\\u003d)$", re.I)      # a pre-signed address names its key ID by design
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REGION = r"[a-z]{2}(?:-gov)?-[a-z]{4,14}-\d"
USER_POOL = "Cognito user pool ID in the site's public code"
TENANT = "Microsoft Entra tenant ID in the site's public code"
_IDS = (
    (IDENTITY_POOL, "medium", "cognito", re.compile(rf"\b({_REGION}:{_UUID})\b")),
    (USER_POOL, "info", "cognito", re.compile(rf"\b({_REGION}_[A-Za-z0-9]{{9}})\b")),
    (TENANT, "info", "login.microsoftonline.com/", re.compile(rf"login\.microsoftonline\.com/({_UUID})\b")),
)

_TAG = re.compile(r"<(script|link|base)\b([^>]{0,2000})", re.I)
_ATTR = re.compile(r"""(?:^|\s)(?:src|href)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)""", re.I)
_AS_SCRIPT = re.compile(r"""\bas\s*=\s*["']?script\b""", re.I)


def _hint(value: str) -> str:
    return f"{mask(value)}, SHA-256 starting {hashlib.sha256(value.encode()).hexdigest()[:8]}"


def _placeholder(value: str) -> bool:
    return len(set(value)) < 8 or "example" in value.lower()


def _sas_tokens(text: str) -> set[str]:
    """Signatures of storage tokens that haven't expired."""
    out = set()
    for m in _SIG.finditer(text):
        run = re.split(r"[\s\"'`<>]", text[max(0, m.start() - 600):m.start()])[-1] + re.split(r"[\s\"'`<>]", text[m.start():m.end() + 600])[0]
        run = run.replace("u0026", "&")
        until = re.search(r"\bse=(\d{4}-\d\d-\d\d)", run)
        if re.search(r"\bsv=\d{4}-\d\d-\d\d", run) and (until or "si=" in run) \
                and not (until and until[1] < datetime.now(UTC).date().isoformat()):
            out.add(m[1])
    return out


def find_keys(text: str) -> list[tuple[str, str, str]]:
    """(title, severity, what the evidence may say) for each key and identifier in the text. No secret value is returned."""
    out: dict[tuple[str, str, str], None] = {}
    for k in KEYS:
        if k.literal in text:
            for m in k.rx.finditer(text):
                if not _placeholder(m[1]) and not (k.kind.startswith("AWS") and _SIGNED_URL.search(text[max(0, m.start() - 24):m.start()])):
                    out[(JS_KEY + k.kind, "high", _hint(m[1]))] = None
    if "sig=" in text:
        out.update({(JS_KEY + SAS, "high", _hint(v)): None for v in sorted(_sas_tokens(text)) if not _placeholder(v)})
    lower = text.lower()
    for title, severity, literal, rx in _IDS:
        if literal in lower:
            out.update({(title, severity, m[1]): None for m in rx.finditer(text)})
    return list(out)


def _origin(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return f"{p.scheme}://{p.hostname}" + (f":{p.port}" if p.port else "")


def scripts_of(page: dict) -> list[str]:
    """The scripts a page loads from its own scheme, host and port, in page order."""
    origin, base = _origin(page["url"]), page["url"]
    out: dict[str, None] = {}
    for tag in _TAG.finditer(page["body"]):
        name, attrs = tag[1].lower(), tag[2]
        if name == "link" and not ("modulepreload" in attrs.lower() or _AS_SCRIPT.search(attrs)):
            continue
        ref = _ATTR.search(attrs)
        if not ref:
            continue
        try:
            url = urllib.parse.urljoin(base, html.unescape(ref[1].strip("\"'")).strip())
            p = urllib.parse.urlsplit(url)
            if name == "base":
                base = url
            elif f"{p.scheme}://{p.netloc.lower()}" == origin and p.path.startswith("/") and re.fullmatch(r"[!-\[\]-~]+", url):
                out[f"{origin}{p.path}" + (f"?{p.query}" if p.query else "")] = None
        except ValueError:                # such as an unclosed [
            continue
    return [u for u in out if u != page["url"]]


def _shown(url: str) -> str:
    """An address fit to keep: no query string, and no key in its path."""
    url = url.split("?", 1)[0]
    for k in KEYS:
        url = k.rx.sub("[removed]", url)
    return url[:300]


async def _read(c: Ctx, log, host: str, base: str) -> tuple[dict[str, tuple[str, dict[str, list[str]]]], bool, bool]:
    """({title: (severity, {what: [addresses]})}, whether everything the page loads was read, whether a certificate failed)."""
    found: dict[str, tuple[str, dict[str, list[str]]]] = {}
    complete, bad_cert, queue = True, False, [base + "/"]
    for n, url in enumerate(queue):       # the front page adds its scripts
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        await asyncio.sleep(_pause)
        page = await c.providers.http_page(url, timeout=15, max_bytes=MAX_BYTES, follow=lambda h: h == host)
        log({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "target": _shown(url), "kind": "GET",
             "result": f"HTTP {page['status']}" if page else "no answer"})
        if not page or page["status"] == 429:
            complete = False
            if n == 0 or page:            # nothing to read, or asked to slow down: leave the host alone
                break
            continue
        bad_cert = bad_cert or bool(page.get("bad_cert"))
        whole = page["headers"].get("content-encoding", "identity") == "identity" and len(page["body"].encode("utf-8", "replace")) < MAX_BYTES
        if not whole or (page["status"] != 200 and (n == 0 or page["status"] not in (404, 410))):
            complete = False
        for title, severity, what in await asyncio.to_thread(find_keys, page["body"]):
            places = found.setdefault(title, (severity, {}))[1].setdefault(what, [])
            if _shown(url) not in places:
                places.append(_shown(url))
        if n == 0:
            scripts = await asyncio.to_thread(scripts_of, page)
            complete = complete and len(scripts) <= MAX_SCRIPTS
            queue += scripts[:MAX_SCRIPTS]
    return found, complete, bad_cert


def _evidence(severity: str, seen: dict[str, list[str]], bad_cert: bool) -> str:
    def more(items: list[str], sep: str) -> str:
        return sep.join(items[:MAX_PLACES]) + (f"{sep}{len(items) - MAX_PLACES} more" if len(items) > MAX_PLACES else "")
    said = more([f"{what} in {more(places, ', ')}" for what, places in seen.items()], "; ")
    return said + (". It was not tested with its issuer, and its value is not stored." if severity == "high" else ".") + (BAD_CERT if bad_cert else "")


async def st_js_keys(c: Ctx) -> dict:
    web = own_web_hosts(c)
    if not web.live:
        raise StageSkip("no live web hosts of yours to read" + web.left_out())
    sem = asyncio.Semaphore(8)
    log_path = c.file("js_keys/probe-log.jsonl")

    def log(entry: dict) -> None:
        with log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    async def one(host: str, base: str):
        async with sem:
            return host, *await _read(c, log, host, base)

    results = await asyncio.gather(*(one(h, b) for h, b in web.live[:MAX_HOSTS]))
    db = c.db()
    try:
        with db.tx():
            for host, found, complete, bad_cert in results:      # what couldn't be read again stays open
                for r in db.all("SELECT id, title FROM findings WHERE scan_id = ? AND source_tool = ? AND host = ?", c.scan_id, TOOL, host):
                    if (complete and not bad_cert) or r["title"] in found:
                        db.run("DELETE FROM findings WHERE id = ?", r["id"])
                for title, (severity, seen) in found.items():
                    _finding(db, c.scan_id, "exposure", severity, title, host, TOOL, _evidence(severity, seen, bad_cert),
                             efile="js_keys/probe-log.jsonl", confidence="unconfirmed" if severity == "high" else None)
    finally:
        db.close()
    return {"hosts": len(results), "keys": sum(s == "high" for _, found, *_ in results for s, _ in found.values()),
            "identifiers": sum(s != "high" for _, found, *_ in results for s, _ in found.values()),
            "hosts_partly_read": sum(not done or bad for _, _, done, bad in results), "third_party_hosts": len(web.hosted),
            "hosts_not_checked": len(web.live) - len(results) + len(web.unresolved)}
