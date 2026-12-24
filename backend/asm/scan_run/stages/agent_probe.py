"""Opt-in, read-only auth-posture probe of AI-agent / MCP endpoints (#33).

For each live host on the agent surface (see `surface.is_agent_surface`): one unauthenticated GET of its front
page, then the standard MCP handshake POSTed to /mcp: `initialize`, `notifications/initialized` and `tools/list`.
No credentials, no tool calls, no payloads beyond those standard requests; redirects are not followed and only
public addresses are contacted: each host is resolved once and every request connects to that pinned address. Every request is logged to agent/probe-log.jsonl (time, target, kind, result).
"""
from __future__ import annotations

import asyncio
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, UTC
from collections.abc import Callable, Collection

from ...findings import CLOSED_STATUSES
from ...runner import StageCancelled
from ...safe_http import pinned_opener as _opener, public_ip as _public_ip
from ...surface import is_agent_surface
from ..context import Ctx, StageSkip
from ..intake import _busy, _clear, _finding
from ._common import _addresses, _earlier
from .port_check import _closed

STAGE = "agent_probe"
TOOL = "agent-probe"
MCP_PATH = "/mcp"
MCP_VERSION = "2025-06-18"
MAX_HOSTS = 25
TIMEOUT_S = 10                    # per socket operation
LISTS_TOOLS = "MCP server lists its tools without authentication"
READ_DEADLINE_S = 15              # wall clock for reading one response: a server that drips bytes can't hold the stage
MAX_BYTES = 256 * 1024



_pin = _public_ip                 # tests point this at a local fake server


def jsonrpc_message(raw: str) -> dict | None:
    """The JSON-RPC message in a plain JSON or a server-sent-events (streamable HTTP) body."""
    text = raw.strip()
    if not text.startswith("{"):
        data = [line[5:].strip() for line in raw.splitlines() if line.startswith("data:")]
        text = data[0] if data else ""     # shortcut: first single-line data field only, upgrade if a server splits one
    try:
        msg = json.loads(text)
    except ValueError:
        return None
    return msg if isinstance(msg, dict) and msg.get("jsonrpc") == "2.0" else None


def _send(url: str, ip: str, ua: str, body: dict | None = None, session: str | None = None) -> dict:
    headers = {"User-Agent": ua}
    if body is not None:
        headers.update({"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": MCP_VERSION})
    if session:
        headers["Mcp-Session-Id"] = session
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method="GET" if body is None else "POST")
    try:
        r = _opener(ip).open(req, timeout=TIMEOUT_S)
    except urllib.error.HTTPError as e:
        r = e
    except Exception as e:  # noqa: BLE001 - any network failure is a result to log, not a stage failure
        return {"status": None, "error": type(getattr(e, "reason", e)).__name__, "message": None, "session": None}
    with r:
        message, cut = _read_message(r)
        return {"status": r.getcode(), "message": message, "cut": cut, "session": r.headers.get("Mcp-Session-Id")}


def _read_message(r) -> tuple[dict | None, bool]:
    """Read until a JSON-RPC message parses, the size cap, EOF or the wall-clock deadline, whichever comes first.
    Returns (message, cut): cut means the reply broke off or ran out of time before there was one."""
    src = r if hasattr(r, "read1") else getattr(r, "fp", r)     # read1: one recv, so a slow drip can't block past the deadline
    buf, deadline, cut = b"", time.monotonic() + READ_DEADLINE_S, True
    while len(buf) < MAX_BYTES and time.monotonic() < deadline:
        try:
            chunk = src.read1(4096) if hasattr(src, "read1") else src.read(4096)
        except Exception:  # noqa: BLE001 - a timeout mid-body leaves what we have
            break
        if not chunk:
            cut = bool(getattr(src, "length", None))      # short of its Content-Length: read1 doesn't raise for that
            break
        buf += chunk
        msg = jsonrpc_message(buf.decode("utf-8", "replace"))
        if msg is not None:
            return msg, False
    msg = jsonrpc_message(buf.decode("utf-8", "replace"))
    return msg, msg is None and cut and len(buf) < MAX_BYTES


def _clean(value) -> str | None:
    """A server-supplied name, reduced to plain characters before it reaches findings and logs."""
    if not isinstance(value, str):
        return None
    return re.sub(r"[^\w .:/@-]", "", value)[:100] or None


def _outcome(r: dict) -> str:
    if r["status"] is None:
        return f"no answer ({r.get('error')})"
    m = r["message"] or {}
    if "error" in m:
        return f"HTTP {r['status']}, JSON-RPC error {(m['error'] or {}).get('code')}"
    return f"HTTP {r['status']}" + (", JSON-RPC result" if "result" in m else "")


def _unanswered(r: dict) -> bool:
    """Nothing to go on: no reply, one that broke off, or a busy or broken server. A refused connection is an answer."""
    if r["status"] is None:
        return r.get("error") != "ConnectionRefusedError"
    return _busy(r["status"]) or bool(r.get("cut")) and r["status"] < 300


def probe_host(host: str, base: str, ip: str, ua: str, log: Callable[[dict], None]) -> dict:
    """Probe one host at its pinned public address `ip`; returns its verdict: auth is open | required | no MCP endpoint |
    no answer. `unlisted`: open, but tools/list got no answer."""
    parts = urllib.parse.urlsplit(base)
    mcp = f"{parts.scheme}://{parts.netloc}{MCP_PATH}"

    def step(kind: str, url: str, body: dict | None = None, session: str | None = None) -> dict:
        r = _send(url, ip, ua, body, session)
        log({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "host": host, "target": url,
             "kind": kind, "status": r["status"], "result": _outcome(r)})
        return r

    front = step("GET", base)
    init = step("mcp initialize", mcp, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": MCP_VERSION, "capabilities": {}, "clientInfo": {"name": "asm-console", "version": "probe"}}})
    out = {"host": host, "front_status": front["status"], "mcp_status": init["status"], "tools": None, "server": None}
    result = (init["message"] or {}).get("result")
    if init["status"] in (401, 403):
        return out | {"auth": "required"}
    if not isinstance(result, dict):
        return out | {"auth": "no answer" if _unanswered(init) else "no MCP endpoint"}
    out["server"] = _clean((result.get("serverInfo") or {}).get("name"))
    step("mcp notifications/initialized", mcp, {"jsonrpc": "2.0", "method": "notifications/initialized"}, init["session"])
    listed = step("mcp tools/list", mcp, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, init["session"])
    tools = ((listed["message"] or {}).get("result") or {}).get("tools")
    if isinstance(tools, list):
        out["tools"] = [n for n in (_clean(t.get("name")) for t in tools if isinstance(t, dict)) if n]
    return out | {"auth": "open", "unlisted": out["tools"] is None and _unanswered(listed)}


def agent_targets(c: Ctx) -> list[tuple[str, str]]:
    db = c.db()
    try:
        rows = db.all("SELECT host, web_url FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL "
                      "ORDER BY host", c.scan_id)
    finally:
        db.close()
    scope, out = {h.lower() for h in c.light_hosts}, []
    for r in rows:
        try:
            u = urllib.parse.urlsplit(str(r["web_url"]))
            port = u.port
        except ValueError:
            continue      # unreadable, so not asked: _not_targeted keeps its findings
        name = (u.hostname or "").lower()
        # contact only the name we'll check, and only if it's in scope; the front page only (no path, query or user:pw@)
        if is_agent_surface(r["host"]) and u.scheme in ("http", "https") and name in scope:
            out.append((r["host"], f"{u.scheme}://{name}{f':{port}' if port else ''}/"))
    return c.first(STAGE, out, MAX_HOSTS, "hosts in the AI-agent check")


def _not_targeted(c: Ctx, asked: set[str]) -> dict[str, list[int]]:
    """host -> finding ids, for earlier findings on hosts this run didn't ask (down, or over the cap) that may still stand (#467).
    Not one the scan no longer has (no asset row and off the target list: a passing DNS failure leaves no row, #479), or whose web port the port scan found closed on every address."""
    addresses = _addresses(c)
    listed = {h.lower() for h in c.light_hosts}
    out: dict[str, list[int]] = {}
    for r in _earlier(c, TOOL):
        host = r["host"]
        if host in asked or host not in addresses and host.lower() not in listed:
            continue
        try:
            u = urllib.parse.urlsplit(str(r["web_url"] or ""))
            port = u.port or (80 if u.scheme == "http" else 443)
        except ValueError:
            port = None      # unreadable, so it can't be shown closed
        ips = addresses.get(host)
        if not (port and ips and all(_closed(c, ip, port) for ip in ips)):
            out.setdefault(host, []).append(r["id"])
    return out


def _record(c: Ctx, results: list[dict], not_targeted: Collection[int] = ()) -> None:
    db = c.db()
    try:
        with db.tx():
            earlier: dict[str, list] = {}
            for f in db.all("SELECT id, host, title, status FROM findings WHERE scan_id = ? AND source_tool = ?", c.scan_id, TOOL):
                earlier.setdefault(f["host"], []).append(f)
            keep, held = list(not_targeted), set()
            for r in results:
                # what couldn't be asked again stays: everything, or just the tool list when only that went unanswered
                found = [f for f in earlier.get(r["host"], []) if r["auth"] == "no answer"
                         or r.get("unlisted") and f["title"].startswith(LISTS_TOOLS)]
                keep += [f["id"] for f in found]
                if any(f["status"] not in CLOSED_STATUSES for f in found):      # a closed one says nothing about what's open now
                    held.add(r["host"])
            _clear(db, c.scan_id, TOOL, keep=keep)
            for r in results:
                if r["auth"] != "open" or r["host"] in held:
                    continue
                name = f" ({r['server']})" if r["server"] else ""
                if r["tools"] is not None:
                    shown = ", ".join(r["tools"][:20]) + (" …" if len(r["tools"]) > 20 else "")
                    _finding(db, c.scan_id, "exposure", "high",
                             f"{LISTS_TOOLS} ({len(r['tools'])} tools)", r["host"], TOOL,
                             f"An unauthenticated MCP initialize and tools/list on {MCP_PATH} succeeded{name}. Tools: {shown or 'none'}. "
                             "No tool was called.", efile="agent/probe-log.jsonl")
                else:
                    _finding(db, c.scan_id, "exposure", "medium", "MCP server accepts unauthenticated sessions", r["host"], TOOL,
                             f"An unauthenticated MCP initialize on {MCP_PATH} succeeded{name}; tools/list did not answer.",
                             efile="agent/probe-log.jsonl")
    finally:
        db.close()


async def st_agent_probe(c: Ctx) -> dict:
    targets = agent_targets(c)
    if not targets:
        raise StageSkip("no live AI-agent or MCP hosts")
    await c.runner.await_confirmation(STAGE, f"Waiting for you to confirm the agent probe: {len(targets)} AI-agent / MCP "
                                             "hosts. It sends an unauthenticated GET and the MCP handshake (initialize, "
                                             "tools/list) to each. Other stages carry on meanwhile.")
    c.runner.event(STAGE, "ACTIVE: probing agent endpoints for open access. Read-only: no credentials, no tool calls.", "warn")
    log_path = c.file("agent/probe-log.jsonl")

    def log(entry: dict) -> None:
        with log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    results, unreached = [], []
    for host, base in targets:           # one host at a time: a probe, not a scan
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        ip = await asyncio.to_thread(_pin, urllib.parse.urlsplit(base).hostname or "")
        if ip is None:
            log({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "host": host, "target": base,
                 "kind": "skipped", "status": None, "result": "not a public address"})
            unreached.append(host)        # nothing was asked, so nothing earlier is cleared
            continue
        r = await asyncio.to_thread(probe_host, host, base, ip, c.settings.user_agent, log)
        c.runner.event(STAGE, f"{host}: {r['auth']}" + (f", {len(r['tools'])} tools listed" if r["tools"] is not None else ""))
        results.append(r)
    missed = _not_targeted(c, {h for h, _ in targets})
    _record(c, results + [{"host": h, "auth": "no answer", "tools": None} for h in unreached], [i for ids in missed.values() for i in ids])
    silent = sorted(unreached + [r["host"] for r in results if r["auth"] == "no answer" or r.get("unlisted")])
    count = lambda a: sum(1 for r in results if r["auth"] == a)   # noqa: E731
    return {"hosts": len(results), "open": count("open"), "auth_required": count("required"),
            "no_mcp": count("no MCP endpoint"), "tools_listed": sum(1 for r in results if r["tools"] is not None),
            **({"no_answer": silent} if silent else {}),
            **({"not_targeted": sorted(missed)} if missed else {})}
