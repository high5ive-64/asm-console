"""The only way out for the screenshot browser (#337), and for ZAP and its browser (#356).

A scanned page can send gowitness's Chrome anywhere by script or a meta refresh, including to loopback, private and
cloud metadata addresses, and what it lands on would be saved as a screenshot. The image's Chrome wrapper sends its
requests to this proxy, and turns off WebRTC's UDP, which would go around it. The proxy resolves each name once, refuses
anything that isn't public and connects only to addresses it checked, so a second DNS answer can't change them. If it isn't
running, the browser loads nothing. ZAP is pointed here by the zap stage: a page it crawls can load a .js or .css file from any host.
"""
from __future__ import annotations

import asyncio
import collections
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from .safe_http import public_ip

HEAD_LIMIT = 64 * 1024
# its own threads: a page full of slow names must not hold up the app's
_lookups = ThreadPoolExecutor(max_workers=32, thread_name_prefix="browser-proxy")
_connect = asyncio.open_connection      # replaced in tests
# requests refused since the app started, by why ("lookup", "private"): the zap stage warns about failed lookups
refused: collections.Counter[str] = collections.Counter()
MAX_ADDRESSES = 4       # a name can list any number of addresses, and each one tried is a connection


def _refusal(status: str, why: str) -> bytes:
    text = f"Outsider ASM did not load this page: {why}.".encode()
    return b"HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (status.encode(), len(text), text)


def _parse(head: bytes) -> tuple[str, int, bytes]:
    """(host, port, bytes to send on first) for a proxy request. No bytes for a CONNECT tunnel. ValueError if it isn't one."""
    first, *headers = head.decode("latin-1").split("\r\n")
    method, target, version = first.split(" ")
    if method == "CONNECT":
        url = urllib.parse.urlsplit("//" + target)
        if not url.hostname or not url.port:
            raise ValueError("no port")
        return url.hostname, url.port, b""
    url = urllib.parse.urlsplit(target)
    if url.scheme != "http" or not url.hostname:
        raise ValueError("not an http address")
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    # ask the site to hang up after one answer: whatever follows on this connection would go to the same address
    kept = [h for h in headers if h and not h.lower().startswith(("proxy-", "connection:"))]
    return url.hostname, url.port or 80, "\r\n".join([f"{method} {path} {version}", *kept, "Connection: close", "", ""]).encode("latin-1")


def _addresses(host: str) -> tuple[list[str], str]:
    """The addresses to try for `host`, or why there are none. One lookup, and every answer must pass public_ip."""
    try:
        found = list(dict.fromkeys(str(i[4][0]) for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)))
    except (OSError, ValueError):       # ValueError: a name DNS can't hold, such as a..b
        return [], "lookup"
    if not found:
        return [], "lookup"
    if not all(public_ip(ip) for ip in found):       # one private answer refuses the name
        return [], "private"
    return found[:MAX_ADDRESSES], ""


async def _dial(ips: list[str], port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    for ip in ips[:-1]:
        try:
            return await asyncio.wait_for(_connect(ip, port), 15)
        except (OSError, TimeoutError):
            pass
    return await asyncio.wait_for(_connect(ips[-1], port), 15)


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(64 * 1024):
        writer.write(data)
        await writer.drain()


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    out: asyncio.StreamWriter | None = None
    try:
        try:
            host, port, first = _parse(await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15))
        except ValueError:
            writer.write(_refusal("400 Bad Request", "the request could not be read"))
            return
        ips, why = await asyncio.get_running_loop().run_in_executor(_lookups, _addresses, host)
        if not ips:
            refused[why] += 1
            writer.write(_refusal("403 Forbidden", "its address is private, or its name could not be looked up"))
            return
        back, up = await _dial(ips, port)
        out = up
        if first:
            up.write(first)
        else:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        ways = [asyncio.create_task(_copy(reader, up)), asyncio.create_task(_copy(back, writer))]
        try:
            await asyncio.wait(ways, return_when=asyncio.FIRST_COMPLETED)      # either side hanging up ends it
        finally:
            for way in ways:
                way.cancel()
            await asyncio.gather(*ways, return_exceptions=True)
    except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass                                 # a site that doesn't answer, or a browser that went away
    finally:
        for w in (writer, out):
            if w:
                w.close()


async def start(port: int) -> asyncio.Server:
    return await asyncio.start_server(_handle, "127.0.0.1", port, limit=HEAD_LIMIT)
