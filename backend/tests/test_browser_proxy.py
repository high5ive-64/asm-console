"""#337: the screenshot browser reaches public addresses only, whatever a scanned page tells it to open."""
import asyncio
import collections
import re
import socket
from pathlib import Path

import pytest

from asm import browser_proxy

DOCKERFILE = (Path(__file__).parents[2] / "docker" / "Dockerfile").read_text()


@pytest.fixture
def ask(monkeypatch):
    """Send raw bytes through a real proxy to a local site. Names in `answers` resolve to those addresses, and each leads
    to that site unless it is in `dead`; everything else is looked up for real. The check is the real one throughout.
    Returns (what the browser got, what the site was sent, the addresses connected to)."""
    def run(request, answers=None, dead=(), body=b"hello", extra=b""):
        answers = answers or {"site.example": ["93.184.216.34"]}
        async def go():
            sent, dialled = [], []

            async def site(reader, writer):
                sent.append(await reader.read(4096))
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
                await writer.drain()
                writer.close()
            server = await asyncio.start_server(site, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            real_lookup, real_open = socket.getaddrinfo, asyncio.open_connection

            async def dial(ip, p, **kw):
                dialled.append((ip, p))
                if ip in dead:
                    raise ConnectionRefusedError
                return await real_open("127.0.0.1", port, **kw)
            monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: [(2, 1, 6, "", (ip, 0)) for ip in answers[h]] if h in answers else real_lookup(h, *a, **k))
            monkeypatch.setattr(browser_proxy, "_connect", dial)
            proxy = await browser_proxy.start(0)
            reader, writer = await real_open("127.0.0.1", proxy.sockets[0].getsockname()[1])
            writer.write(request)
            if extra:
                got = await reader.readuntil(b"\r\n\r\n")
                writer.write(extra)
            else:
                got = b""
                if not request:
                    writer.write_eof()
            try:
                got += await asyncio.wait_for(reader.read(), 5)
            except ConnectionResetError:             # it hung up with some of an oversized request unread
                pass
            writer.close()
            proxy.close()
            server.close()
            return got, b"".join(sent), dialled
        return asyncio.run(go())
    return run


def test_a_plain_page_is_fetched_from_the_checked_address(ask):
    got, sent, dialled = ask(b"GET http://site.example/a?b=1 HTTP/1.1\r\nHost: site.example\r\nProxy-Connection: keep-alive\r\n\r\n")
    assert got.endswith(b"hello") and dialled == [("93.184.216.34", 80)]
    head = sent.split(b"\r\n")
    assert head[0] == b"GET /a?b=1 HTTP/1.1" and b"Host: site.example" in head and b"Connection: close" in head
    assert not any(h.lower().startswith(b"proxy-") for h in head)


def test_https_is_tunnelled_untouched(ask):
    got, sent, dialled = ask(b"CONNECT site.example:8443 HTTP/1.1\r\nHost: site.example:8443\r\n\r\n", extra=b"\x16\x03\x01 tls bytes")
    assert got.startswith(b"HTTP/1.1 200") and got.endswith(b"hello")
    assert sent == b"\x16\x03\x01 tls bytes" and dialled == [("93.184.216.34", 8443)]


PRIVATE = ["127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1", "192.168.1.1", "172.17.0.1", "100.64.0.1", "0.0.0.0", "[::1]", "[::ffff:127.0.0.1]",
           "[fd00:ec2::254]", "2130706433", "0x7f.1", "127.1"]


@pytest.mark.parametrize("host", PRIVATE)
def test_private_loopback_and_metadata_addresses_are_refused(ask, host):
    for request in (f"GET http://{host}/latest/meta-data/ HTTP/1.1\r\nHost: {host}\r\n\r\n", f"CONNECT {host}:443 HTTP/1.1\r\n\r\n"):
        got, sent, dialled = ask(request.encode())
        assert got.startswith(b"HTTP/1.1 403") and dialled == [] and sent == b"", request


def test_a_name_that_leads_to_a_private_address_is_refused(ask, monkeypatch):
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: [(2, 1, 6, "", ("10.0.0.5", 0))] if h == "rebind.example" else real(h, *a, **k))
    got, sent, dialled = ask(b"CONNECT rebind.example:443 HTTP/1.1\r\n\r\n")
    assert got.startswith(b"HTTP/1.1 403") and dialled == [] and sent == b""


@pytest.mark.parametrize("request_bytes", [b"", b"nonsense\r\n\r\n", b"GET /relative HTTP/1.1\r\n\r\n", b"GET ftp://site.example/ HTTP/1.1\r\n\r\n", b"GET file:///etc/passwd HTTP/1.1\r\n\r\n",
                                           b"CONNECT a..b:443 HTTP/1.1\r\n\r\n", b"CONNECT " + b"a" * 70 + b".example:443 HTTP/1.1\r\n\r\n", b"GET http://a\x00b/ HTTP/1.1\r\n\r\n",
                                           b"CONNECT site.example HTTP/1.1\r\n\r\n", b"CONNECT site.example:99999 HTTP/1.1\r\n\r\n", b"GET http://[bad/ HTTP/1.1\r\n\r\n",
                                           b"GET http://site.example/ HTTP/1.1\r\n" + b"a: b\r\n" * 20_000 + b"\r\n", b"\xff\xfe \x00 \x01\r\n\r\n"])
def test_malformed_requests_are_refused_quietly(ask, caplog, request_bytes):
    got, sent, dialled = ask(request_bytes)
    assert caplog.text == ""                   # a page could repeat it to fill the log
    assert (got == b"" or got.startswith((b"HTTP/1.1 400", b"HTTP/1.1 403"))) and dialled == [] and sent == b""


GET = b"GET http://site.example/ HTTP/1.1\r\n\r\n"
TWO = {"site.example": ["93.184.216.34", "93.184.216.35"]}


def test_a_dead_first_address_is_followed_by_the_next(ask):
    got, sent, dialled = ask(GET, answers=TWO, dead={"93.184.216.34"})
    assert got.endswith(b"hello") and dialled == [("93.184.216.34", 80), ("93.184.216.35", 80)]


def test_only_a_few_addresses_are_tried(ask):
    many = [f"93.184.216.{n}" for n in range(1, 30)]
    got, sent, dialled = ask(GET, answers={"site.example": many}, dead=set(many))
    assert got == b"" and [ip for ip, _ in dialled] == many[:4]


def test_one_private_answer_among_public_ones_still_refuses_them_all(ask):
    got, sent, dialled = ask(GET, answers={"site.example": ["93.184.216.34", "10.0.0.5"]})
    assert got.startswith(b"HTTP/1.1 403") and dialled == []


def test_refusals_are_counted_by_reason(ask, monkeypatch):
    monkeypatch.setattr(browser_proxy, "refused", collections.Counter())
    real = socket.getaddrinfo

    def lookup(h, *a, **k):
        if h == "gone.example":
            raise socket.gaierror(socket.EAI_AGAIN, "try again")
        return real(h, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    for host in ("gone.example", "gone.example", "10.0.0.1"):
        got, _, dialled = ask(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
        assert got.startswith(b"HTTP/1.1 403") and dialled == []
    assert browser_proxy.refused == {"lookup": 2, "private": 1}


def test_the_image_makes_chrome_use_it():
    """Chrome leaves loopback and link-local addresses out of a proxy unless told otherwise, and cloud metadata is one."""
    port = re.search(r"ASM_BROWSER_PROXY_PORT=(\d+)", DOCKERFILE).group(1)
    wrapper = next(line for line in DOCKERFILE.splitlines() if "exec /usr/bin/chromium" in line)
    assert f"--proxy-server=http://127.0.0.1:{port}" in wrapper
    assert "--proxy-bypass-list=<-loopback>" in wrapper.replace('"', "").replace("'", "")
    assert "--webrtc-ip-handling-policy=disable_non_proxied_udp" in wrapper      # the name this Chrome knows; --force-... is ignored


def test_zaps_firefox_has_webrtc_off_in_the_image():
    assert 'pref("media.peerconnection.enabled", false, locked);\' > /etc/firefox-esr/asm.js' in DOCKERFILE


def test_the_app_starts_it_only_when_told_to(app_env, monkeypatch):
    from asm import app, config
    started = []

    async def start(port):
        started.append(port)
        return await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    monkeypatch.setattr(browser_proxy, "start", start)

    async def life():
        a = app.create_app(config.load(), check_tools=False)
        async with a.router.lifespan_context(a):
            pass
    asyncio.run(life())
    assert started == []
    monkeypatch.setenv("ASM_BROWSER_PROXY_PORT", "8899")
    asyncio.run(life())
    assert started == [8899]
