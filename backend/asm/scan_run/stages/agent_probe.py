"""Opt-in, read-only auth-posture probe of AI-agent / MCP endpoints (#33).

For each live host on the agent surface (see `surface.is_agent_surface`): one unauthenticated GET of its front
page, then the standard MCP handshake POSTed to /mcp: `initialize`, `notifications/initialized` and `tools/list`.
No credentials, no tool calls, no payloads beyond those standard requests; redirects are not followed and only
public addresses are contacted: each host is resolved once and every request connects to that pinned address. Every request is logged to agent/probe-log.jsonl (time, target, kind, result).
"""
from __future__ import annotations

import asyncio
import functools
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, UTC
from collections.abc import Callable

from ...runner import StageCancelled
from ...surface import is_agent_surface
from ..context import Ctx, StageSkip
from ..intake import _clear, _finding

STAGE = "agent_probe"
TOOL = "agent-probe"
MCP_PATH = "/mcp"
MCP_VERSION = "2025-06-18"
MAX_HOSTS = 25
TIMEOUT_S = 10                    # per socket operation
READ_DEADLINE_S = 15              # wall clock for reading one response: a server that drips bytes can't hold the stage
MAX_BYTES = 256 * 1024



def _public_ip(host: str) -> str | None:
    """The one address the probe will use for `host`: it must resolve, and only to public addresses (one private
    answer refuses the host). Every request then connects to this address, so a second lookup can't swap in an
    internal one (DNS rebinding)."""
    try:
        ips = [str(i[4][0]) for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
    except OSError:
        return None
    try:
        if not ips or not all(ipaddress.ip_address(ip).is_global for ip in ips):
            return None
    except ValueError:                # e.g. a scoped IPv6 address
        return None
    return ips[0]


_pin = _public_ip                 # tests point this at a local fake server


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None               # a 3xx is reported as-is, never followed


class _PinnedHTTP(http.client.HTTPConnection):
    """Connects to the pinned address; the URL's hostname still goes in the Host header."""
    def __init__(self, *args, ip: str, **kwargs):
        super().__init__(*args, **kwargs)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to the pinned address; TLS still names and verifies the URL's hostname (SNI, certificate)."""
    def __init__(self, *args, ip: str, context: ssl.SSLContext, **kwargs):
        super().__init__(*args, context=context, **kwargs)
        self._ip, self._tls = ip, context

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, ip: str):
        super().__init__()
        self._ip = ip

    def http_open(self, req):
        return self.do_open(functools.partial(_PinnedHTTP, ip=self._ip), req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, ip: str):
        super().__init__()
        self._ip, self._tls = ip, ssl.create_default_context()      # verifies the certificate and the hostname

    def https_open(self, req):
        return self.do_open(functools.partial(_PinnedHTTPS, ip=self._ip, context=self._tls), req)


def _opener(ip: str) -> urllib.request.OpenerDirector:
    # no proxy: through one, the proxy resolves the name and the pin would mean nothing
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                       _PinnedHTTPHandler(ip), _PinnedHTTPSHandler(ip))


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
        return {"status": None, "error": type(e).__name__, "message": None, "session": None}
    with r:
        return {"status": r.getcode(), "message": _read_message(r), "session": r.headers.get("Mcp-Session-Id")}


def _read_message(r) -> dict | None:
    """Read until a JSON-RPC message parses, the size cap, EOF or the wall-clock deadline, whichever comes first."""
    src = r if hasattr(r, "read1") else getattr(r, "fp", r)     # read1: one recv, so a slow drip can't block past the deadline
    buf, deadline = b"", time.monotonic() + READ_DEADLINE_S
    while len(buf) < MAX_BYTES and time.monotonic() < deadline:
        try:
            chunk = src.read1(4096) if hasattr(src, "read1") else src.read(4096)
        except Exception:  # noqa: BLE001 - a timeout mid-body leaves what we have
            break
        if not chunk:
            break
        buf += chunk
        msg = jsonrpc_message(buf.decode("utf-8", "replace"))
        if msg is not None:
            return msg
    return jsonrpc_message(buf.decode("utf-8", "replace"))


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


def probe_host(host: str, base: str, ip: str, ua: str, log: Callable[[dict], None]) -> dict:
    """Probe one host at its pinned public address `ip`; returns its verdict: auth is open | required | no MCP endpoint."""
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
        return out | {"auth": "no MCP endpoint"}
    out["server"] = _clean((result.get("serverInfo") or {}).get("name"))
    step("mcp notifications/initialized", mcp, {"jsonrpc": "2.0", "method": "notifications/initialized"}, init["session"])
    listed = step("mcp tools/list", mcp, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, init["session"])
    tools = ((listed["message"] or {}).get("result") or {}).get("tools")
    if isinstance(tools, list):
        out["tools"] = [n for n in (_clean(t.get("name")) for t in tools if isinstance(t, dict)) if n]
    return out | {"auth": "open"}


def agent_targets(c: Ctx) -> list[tuple[str, str]]:
    db = c.db()
    try:
        rows = db.all("SELECT host, web_url FROM assets WHERE scan_id = ? AND is_live = 1 AND web_url IS NOT NULL "
                      "ORDER BY host", c.scan_id)
    finally:
        db.close()
    scope, out = {h.lower() for h in c.all_hosts}, []
    for r in rows:
        u = urllib.parse.urlsplit(str(r["web_url"]))
        name = (u.hostname or "").lower()
        # contact only the name we'll check, and only if it's in scope; the front page only (no path, query or user:pw@)
        if is_agent_surface(r["host"]) and u.scheme in ("http", "https") and name in scope:
            out.append((r["host"], f"{u.scheme}://{name}{f':{u.port}' if u.port else ''}/"))
    return out[:MAX_HOSTS]


def _record(c: Ctx, results: list[dict]) -> None:
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, TOOL)
            for r in results:
                if r["auth"] != "open":
                    continue
                name = f" ({r['server']})" if r["server"] else ""
                if r["tools"] is not None:
                    shown = ", ".join(r["tools"][:20]) + (" …" if len(r["tools"]) > 20 else "")
                    _finding(db, c.scan_id, "exposure", "high",
                             f"MCP server lists its tools without authentication ({len(r['tools'])} tools)", r["host"], TOOL,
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

    results = []
    for host, base in targets:           # one host at a time: a probe, not a scan
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        ip = await asyncio.to_thread(_pin, urllib.parse.urlsplit(base).hostname or "")
        if ip is None:
            log({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "host": host, "target": base,
                 "kind": "skipped", "status": None, "result": "not a public address"})
            continue
        r = await asyncio.to_thread(probe_host, host, base, ip, c.settings.user_agent, log)
        c.runner.event(STAGE, f"{host}: {r['auth']}" + (f", {len(r['tools'])} tools listed" if r["tools"] is not None else ""))
        results.append(r)
    _record(c, results)
    count = lambda a: sum(1 for r in results if r["auth"] == a)   # noqa: E731
    return {"hosts": len(results), "open": count("open"), "auth_required": count("required"),
            "no_mcp": count("no MCP endpoint"), "tools_listed": sum(1 for r in results if r["tools"] is not None)}
