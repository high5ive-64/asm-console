"""Opt-in auth check of exposed data services (#261): one protocol greeting per open data-service port.

Redis `PING`, Memcached `version`, Elasticsearch `GET /`, Docker `GET /version`, MongoDB `hello`. Nothing is read or
written beyond the greeting: no keys, indices, containers or databases. Only your own public IPs on ports the passive
or active port stages already saw open; each connects to that exact address, with short timeouts and a small size cap.
Every greeting is logged to services/service-auth-log.jsonl. A service that answers without credentials is recorded
as confirmed (`auth_required: no`) and floors at critical (findings.p0_floor).
"""
from __future__ import annotations

import asyncio
import json
import socket
import struct
import urllib.error
import urllib.request
from datetime import datetime, UTC

from ...findings import CENSYS_MARK, DATA_SERVICE_PORTS, censys_mark, greeted
from ...runner import StageCancelled
from ...safe_http import pinned_opener as _opener
from ..context import Ctx, StageSkip
from ..intake import RISKY_PORTS, _busy, _clear, _finding
from ._common import _addresses, _earlier, _own_ips
from .port_check import _closed

STAGE = "service_auth"
TOOL = "service-auth"
MAX_TARGETS = 50
TIMEOUT_S = 5
MAX_BYTES = 4096                  # a greeting answer is tiny; never read more


def _bson_hello() -> bytes:
    """OP_MSG {hello: 1, $db: "admin"}: the handshake any server answers before authentication."""
    doc = b"\x10hello\x00" + struct.pack("<i", 1) + b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00"
    doc = struct.pack("<i", len(doc) + 5) + doc + b"\x00"
    body = struct.pack("<I", 0) + b"\x00" + doc                       # flagBits, then one kind-0 section
    return struct.pack("<iiii", 16 + len(body), 1, 0, 2013) + body


def _connect(ip: str, port: int) -> socket.socket:
    return socket.create_connection((ip, port), TIMEOUT_S)


def _raw(ip: str, port: int, greeting: bytes) -> bytes:
    with _connect(ip, port) as s:
        s.settimeout(TIMEOUT_S)
        s.sendall(greeting)
        data = s.recv(MAX_BYTES)
        if not data:
            raise ConnectionResetError      # hung up without a word: no answer
        return data


def _http(ip: str, port: int, path: str, ua: str) -> tuple[int, bytes]:
    req = urllib.request.Request(f"http://{ip}:{port}{path}", headers={"User-Agent": ua})
    try:
        r = _opener(ip).open(req, timeout=TIMEOUT_S)
    except urllib.error.HTTPError as e:
        r = e
    with r:
        body = r.read(MAX_BYTES)
        if r.length and len(body) < MAX_BYTES:       # short of its Content-Length: read() doesn't raise for that
            raise ConnectionResetError
        return r.getcode(), body


def probe(ip: str, port: int, ua: str) -> tuple[str, str]:
    """(auth_required, what answered): auth_required is "no", "yes" or "unknown" (no recognisable answer)."""
    try:
        if port == 6379:
            data = _raw(ip, port, b"PING\r\n")
            if data.startswith((b"-LOADING", b"-BUSY", b"-MASTERDOWN", b"-MISCONF", b"-ERR max number of clients")):
                return "unknown", "no answer (Redis busy)"
            return ("no", "Redis PING answered +PONG") if data.startswith(b"+PONG") else \
                   ("yes", "Redis refused PING (authentication or protected mode)") if data.startswith((b"-NOAUTH", b"-DENIED", b"-ERR")) else \
                   ("unknown", "no Redis answer")
        if port == 11211:
            data = _raw(ip, port, b"version\r\n")
            if data.startswith(b"ERROR Too many open connections"):
                return "unknown", "no answer (Memcached busy)"
            return ("no", "Memcached answered version") if data.startswith(b"VERSION ") else ("unknown", "no Memcached answer")
        if port == 27017:
            data = _raw(ip, port, _bson_hello())
            # hello is answered before authentication, so it shows a MongoDB server but not whether auth is on
            return ("unknown", "MongoDB answered hello (answered before login: auth not determinable)") \
                if len(data) > 16 and struct.unpack("<i", data[12:16])[0] in (1, 2013) else ("unknown", "no MongoDB answer")
        code, body = _http(ip, port, "/version" if port == 2375 else "/", ua)
        if _busy(code):
            return "unknown", f"no answer (HTTP {code})"
        if code in (401, 403):
            return "yes", f"HTTP {code}"
        marker = b'"ApiVersion"' if port == 2375 else b'"cluster_name"'
        return ("no", f"HTTP {code} with the service's own banner") if code == 200 and marker in body else ("unknown", f"HTTP {code}")
    except Exception as e:  # noqa: BLE001 - any network failure is a result to log, not a stage failure
        return "unknown", f"no answer ({type(getattr(e, 'reason', e)).__name__})"


def _unanswered(said: str) -> bool:
    """A refused connection is an answer: nothing listens there."""
    return said.startswith("no answer") and said != "no answer (ConnectionRefusedError)"


def targets(c: Ctx) -> list[tuple[str, int, list[str], str]]:
    """(ip, port, hosts, mark) for each data-service port reported open on that very IP, which is one of your own public IPs.
    mark: set when only Censys led here (see age.censys_mark).
    The per-IP record is the port stages' "ip:port" findings: a host's ports are pooled over its IPs, so they can't say which."""
    own = _own_ips(c)
    db = c.db()
    try:
        rows = db.all("SELECT source_tool, evidence_ref FROM findings WHERE scan_id = ? AND source_tool IN ('internetdb', 'internetdb-extra', 'censys', 'naabu')",
                      c.scan_id)
    finally:
        db.close()
    seen: dict[tuple[str, int], str] = {}
    for r in rows:
        ref = str(r["evidence_ref"] or "")
        ip, _, port = ref.rpartition(" ")[2].rpartition(":")
        if ip in own and port.isdigit() and int(port) in DATA_SERVICE_PORTS:
            key = (ip, int(port))
            mark = censys_mark([ip]) if r["source_tool"] == "censys" else ref[:ref.index(") ") + 2] if ref.startswith(CENSYS_MARK) else ""
            seen[key] = mark if seen.get(key, mark) else ""      # any other source for it: not Censys's doing
    return c.first(STAGE, [(ip, p, own[ip], mark) for (ip, p), mark in sorted(seen.items())], MAX_TARGETS, "open ports in the data-service check")


def _not_targeted(c: Ctx, asked: set[str]) -> dict[str, list[int]]:
    """"ip:port" -> finding ids, for earlier findings on ports this run didn't greet (not reported open, or over the cap) that may
    still stand (#467). Not one whose host has left that address or the scan, or whose port the port scan found closed."""
    addresses = {ip: [ip] for ip in _own_ips(c)} | _addresses(c)     # a pasted IP may have no asset row
    out: dict[str, list[int]] = {}
    for r in _earlier(c, TOOL):
        target = greeted(r["evidence_ref"])
        ip, _, port = target.rpartition(":")
        now = addresses.get(r["host"])
        if target in asked or now is None or now and ip not in now or _closed(c, ip, int(port)):
            continue
        out.setdefault(target, []).append(r["id"])
    return out


async def st_service_auth(c: Ctx) -> dict:
    found = targets(c)
    if not found:
        raise StageSkip("no open data-service ports (Redis, Elasticsearch, MongoDB, Memcached, Docker API) on your own IPs")
    await c.runner.await_confirmation(STAGE, f"Waiting for you to confirm the service auth check: one protocol greeting to "
                                             f"{len(found)} open data-service port(s) on your own IPs. Other stages carry on meanwhile.")
    c.runner.event(STAGE, "ACTIVE: one greeting per data-service port. Nothing is read or written beyond it.", "warn")
    log_path = c.file("services/service-auth-log.jsonl")
    results = []
    for ip, port, hosts, mark in found:        # one at a time: a check, not a scan
        await c.runner.wait_while_paused()
        if c.runner.cancelled:
            raise StageCancelled()
        auth, said = await asyncio.to_thread(probe, ip, port, c.settings.user_agent)
        with log_path.open("a") as f:
            f.write(json.dumps({"ts": datetime.now(UTC).isoformat(timespec="seconds"), "ip": ip, "port": port,
                                "auth_required": auth, "result": said}) + "\n")
        c.runner.event(STAGE, f"{ip}:{port}: auth_required {auth}")
        results.append((ip, port, hosts, auth, said, mark))
    silent = [f"{ip}:{port}" for ip, port, _, _, said, _ in results if _unanswered(said)]
    missed = _not_targeted(c, {f"{ip}:{port}" for ip, port, *_ in results})
    kept = {i for ids in missed.values() for i in ids}
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, TOOL, keep=[r["id"] for r in db.all("SELECT id, evidence_ref FROM findings WHERE scan_id = ? AND source_tool = ?",
                                                                      c.scan_id, TOOL) if greeted(r["evidence_ref"]) in silent or r["id"] in kept])
            for ip, port, hosts, auth, said, mark in results:
                if auth == "no":
                    label = RISKY_PORTS[port][1]
                    _finding(db, c.scan_id, "exposure", "high", f"{label} on port {port} answers without authentication",
                             hosts or ip, TOOL, f"{mark}{ip}:{port} auth_required: no ({said}). Nothing was read or written.",
                             efile="services/service-auth-log.jsonl", confidence="confirmed")
    finally:
        db.close()
    count = lambda a: sum(1 for r in results if r[3] == a)   # noqa: E731
    return {"checked": len(results), "unauthenticated": count("no"), "auth_required": count("yes"), "unknown": count("unknown"),
            "undecided": sum(auth == "unknown" and not said.startswith("no answer") for *_, auth, said, _ in results), **({"no_answer": silent} if silent else {}),
            **({"not_targeted": [f"greeting:{t}" for t in sorted(missed)]} if missed else {})}
