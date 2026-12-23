"""The only way out for the screenshot browser (#337), and for ZAP and its browser (#356).

A scanned page can send gowitness's Chrome anywhere by script or a meta refresh, including to loopback, private and
cloud metadata addresses, and what it lands on would be saved as a screenshot. The image's Chrome wrapper sends its
requests to this proxy, and turns off WebRTC's UDP, which would go around it. The proxy resolves each name once, refuses
anything that isn't public and connects to the address it checked, so a second DNS answer can't change it. If it isn't
running, the browser loads nothing. ZAP is pointed here by the zap stage: a page it crawls can load a .js or .css file from any host.
"""
from __future__ import annotations

import asyncio
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from .safe_http import public_ip

HEAD_LIMIT = 64 * 1024
# its own threads: a page full of slow names must not hold up the app's
_lookups = ThreadPoolExecutor(max_workers=32, thread_name_prefix="browser-proxy")
_connect = asyncio.open_connection      # replaced in tests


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
        try:
            ip = await asyncio.get_running_loop().run_in_executor(_lookups, public_ip, host)
        except ValueError:                   # a name DNS can't hold, such as a..b
            ip = None
        if not ip:
            writer.write(_refusal("403 Forbidden", "its address is private, or its name could not be looked up"))
            return
        back, up = await asyncio.wait_for(_connect(ip, port), 15)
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
