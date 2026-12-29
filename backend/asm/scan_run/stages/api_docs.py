"""Published API descriptions, GraphQL endpoints and SAML metadata on live in-scope web hosts (#378).

Up to seven ordinary GETs to fixed paths. No API is called, no GraphQL query is sent and no document is kept: a finding
has counts and settings only. Off by default: seven requests per host is more than a visitor makes.

Sources. Paths: the frameworks' own defaults (FastAPI /openapi.json, Swashbuckle /swagger/v1/swagger.json, springdoc
/v3/api-docs), the detection rules in projectdiscovery/nuclei-templates v10.5.4 (MIT; /swagger.json, /graphql) and AD FS's
federation metadata address. /saml/metadata is a common convention, not a standard. GraphQL replies: the same rules, plus the
errors express-graphql, graphql-http and Apollo Server give to a GET with no query, and the page Apollo Server's Sandbox is embedded in. SAML: OASIS saml-metadata-2.0, 2.4.4
(WantAssertionsSigned is false when left out).
"""
from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, UTC

from ...runner import StageCancelled
from ..context import Ctx, StageSkip
from ..intake import BAD_CERT, _busy, _finding
from ._common import own_web_hosts
from .port_check import not_targeted, unheard

TOOL = "api-docs"
MAX_HOSTS = 150
MAX_BYTES = 2 * 1024 * 1024       # descriptions run long; one cut short is recognised if its version comes first, but not counted
_pause = 0.25                     # seconds between requests to one host; tests set it to 0

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/v3/api-docs")
GRAPHQL_PATH = "/graphql"
SAML_PATHS = ("/saml/metadata", "/FederationMetadata/2007-06/FederationMetadata.xml")
PATHS = (*SPEC_PATHS, GRAPHQL_PATH, *SAML_PATHS)

API = "API description is public"
CONSOLE = "GraphQL query console is public"
GRAPHQL = "GraphQL endpoint answers from the internet"
SAML = "SAML sign-in metadata is public"
UNSIGNED = "SAML service does not ask for signed assertions"
_TITLES = {**dict.fromkeys(SPEC_PATHS, (API,)), GRAPHQL_PATH: (CONSOLE, GRAPHQL), **dict.fromkeys(SAML_PATHS, (SAML, UNSIGNED))}     # what each path can raise

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_SPEC_START = re.compile(r'\s*\{\s*"(?:openapi"\s*:\s*"3|swagger"\s*:\s*"2)\.')
_CONSOLES = ("<title>graphiql", "<title>graphql playground", 'id="graphiql"', "id='graphiql'", 'id="embeddablesandbox"')
_ENTITY = re.compile(r"<(?:[\w-]{1,40}:)?Entit(?:y|ies)Descriptor\s")
_SERVICE = re.compile(r"<(?:[\w-]{1,40}:)?SPSSODescriptor\s([^<>]{0,2000})")
_SIGNED = re.compile(r"""\bWantAssertionsSigned\s{0,9}=\s{0,9}["'](?:true|1)["']""")


def _json(body: str):
    try:
        return json.loads(body.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return None


def _open_to_all(security: object) -> bool:
    """Does this `security` value let a caller in without signing in? An empty list, or an empty choice among several, does."""
    return not security or (isinstance(security, list) and {} in security)


def _spec(body: str) -> str | None:
    """What to say about an OpenAPI 3 or Swagger 2 document, or None if this isn't one."""
    doc = _json(body)
    if doc is None:
        return "It is too long to read whole, so its operations were not counted." if _SPEC_START.match(body.lstrip("\ufeff")[:500]) else None
    if not isinstance(doc, dict) or not re.match(r"[23]\.", str(doc.get("openapi") or doc.get("swagger") or "")) or not isinstance(doc.get("paths"), dict):
        return None
    ops = [op for item in doc["paths"].values() if isinstance(item, dict) for m, op in item.items() if m in METHODS and isinstance(op, dict)]
    rules = [doc.get("security") if op.get("security") is None else op["security"] for op in ops]        # an operation's own rule wins
    free = sum(map(_open_to_all, rules))
    text = f"It lists {len(ops)} operation{'' if len(ops) == 1 else 's'}."
    if ops and all(r is None for r in rules):
        return text + " It names no sign-in for any of them, which may only mean the description leaves it out."
    return text + (f" It says {free} of them need no sign-in." if free else "")


def _is_graphql_error(body: str) -> bool:
    doc = _json(body)
    errors = doc.get("errors") if isinstance(doc, dict) else None
    messages = [e.get("message") for e in errors if isinstance(e, dict)] if isinstance(errors, list) else []
    return any(isinstance(m, str) and re.search(r"\bquery\b|\bapollo-", m, re.I) for m in messages)


def read(path: str, page: dict) -> dict[str, tuple[str, str]]:
    """{title: (severity, what to say)} for one answer. Nothing the page says is repeated: only counts and settings."""
    body, ok = page["body"], page["status"] == 200
    if path in SPEC_PATHS:
        said = _spec(body) if ok else None
        return {API: ("low", said)} if said else {}
    if path == GRAPHQL_PATH:
        low = body[:200_000].lower()
        if ok and any(m in low for m in _CONSOLES):
            return {CONSOLE: ("low", "It returned a page for writing and sending queries.")}
        if page["status"] in (200, 400, 405) and _is_graphql_error(body):
            return {GRAPHQL: ("info", "It answered a plain visit with a GraphQL error.")}
        return {}
    if not ok or "urn:oasis:names:tc:SAML:2.0:metadata" not in body or not _ENTITY.search(body):
        return {}
    out = {SAML: ("info", "It returned a SAML metadata document.")}
    services = _SERVICE.findall(body)
    if len(services) == 1 and "EntitiesDescriptor" not in body and not _SIGNED.search(services[0]):      # a list describes other people's services too
        out[UNSIGNED] = ("low", "Its metadata doesn't say that assertions must be signed. It may still insist on a signed response: no sign-in was tried.")
    return out


def _settles(path: str, base: str, page: dict) -> bool:
    """Is this a whole answer from the host itself about this path? Only then may a finding that isn't seen again be closed."""
    known = page["status"] in (200, 401, 404, 410) or (path == GRAPHQL_PATH and page["status"] in (400, 405))      # a 403 or a redirect may be a filter's
    whole = (not page.get("cut") and page["headers"].get("content-encoding", "identity") == "identity"
             and len(page["body"].encode("utf-8", "replace")) < MAX_BYTES)
    downgraded = base.startswith("https:") and not page["url"].startswith("https:")
    return known and whole and not downgraded and not page.get("bad_cert")


async def _check(c: Ctx, log, host: str, base: str, got: set[str]) -> tuple[dict[str, tuple[str, str]], bool, bool]:
    """({title: (severity, evidence)}, whether every page asked for got a whole answer that can close a finding, whether it answered at all).
    Each path that got an answer joins `got`."""
    found: dict[str, tuple[str, str]] = {}
    complete, answered = True, False
    for n, path in enumerate(PATHS):
        if path in SPEC_PATHS and API in found:             # one description is enough
            continue
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        await asyncio.sleep(_pause)
        page = await c.providers.http_page(base + path, timeout=12, max_bytes=MAX_BYTES, follow=lambda h: h == host)
        log({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "target": base + path, "kind": "GET",
             "result": f"HTTP {page['status']}" if page else "no answer"})
        if not page or page["status"] == 429:
            complete = False
            if n == 0 or page:                              # not there, or asking us to slow down
                break
            continue
        if not _busy(page["status"]):
            answered = True
            got.add(path)
        complete = complete and _settles(path, base, page)
        for title, (severity, said) in read(path, page).items():
            found.setdefault(title, (severity, f"GET {base}{path}: {said} The document was not kept." + (BAD_CERT if page.get("bad_cert") else "")))
    return found, complete, answered


async def st_api_docs(c: Ctx) -> dict:
    web = own_web_hosts(c)
    if not web.live:
        raise StageSkip("no live web hosts of yours to check" + web.left_out())
    sem = asyncio.Semaphore(8)
    log_path = c.file("api_docs/probe-log.jsonl")

    def log(entry: dict) -> None:
        with log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    got: dict[str, set[str]] = {}

    async def one(host: str, base: str):
        async with sem:
            try:
                return host, *await _check(c, log, host, base, got.setdefault(host, set()))
            except StageCancelled:
                raise
            except Exception as e:        # one odd host must not lose the others' results
                c.runner.event("api_docs", f"{host} could not be checked ({type(e).__name__})", "warn")
                return host, {}, False, False

    results = await asyncio.gather(*(one(h, b) for h, b in c.first("api_docs", web.live, MAX_HOSTS, "hosts in the API description check")))
    db = c.db()
    try:
        with db.tx():
            for host, found, complete, _ in results:      # what couldn't be asked again stays open
                for r in db.all("SELECT id, title FROM findings WHERE scan_id = ? AND source_tool = ? AND host = ?", c.scan_id, TOOL, host):
                    if complete or r["title"] in found:
                        db.run("DELETE FROM findings WHERE id = ?", r["id"])
                for title, (severity, evidence) in found.items():
                    _finding(db, c.scan_id, "web", severity, title, host, TOOL, evidence, efile="api_docs/probe-log.jsonl",
                             confidence="probable" if title in (GRAPHQL, CONSOLE) else "confirmed")
    finally:
        db.close()
    seen = [title for _, found, *_ in results for title in found]
    missed = not_targeted(c, TOOL, {h for h, *_, heard in results if heard})
    unread = {f"{h} {t}" for h, *_ in results for p, titles in _TITLES.items() if p not in got[h] for t in titles}     # not checked (#500)
    return {**unheard(missed, [h for h, *_ in results]), **({"no_answer_titles": sorted(unread)} if unread else {}), "hosts": len(results), "api_descriptions": seen.count(API), "graphql": seen.count(CONSOLE) + seen.count(GRAPHQL), "saml": seen.count(SAML),
            "third_party_hosts": len(web.hosted), "hosts_not_checked": len(web.live) + len(web.unresolved) - sum(a for *_, a in results)}
