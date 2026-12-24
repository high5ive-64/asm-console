"""A server that sends its headers, a chunk size or the TLS handshake a byte at a time must not hold a fetch, or its
thread, past the overall deadline (#405). Each read has its own timeout, which a dripping server never reaches."""
import asyncio
import contextlib
import socket
import threading
import time

import pytest

from asm import discovery, safe_http

HEADERS = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n"


@contextlib.contextmanager
def dripping(first: bytes, drip: bytes = b"a"):
    """Sends `first`, then one byte every 50 ms for up to 10 s. `gone` is set when the client hangs up."""
    gone, stop = threading.Event(), threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as srv:
        def serve():
            with contextlib.suppress(OSError):
                conn, _ = srv.accept()
                with conn:
                    conn.recv(4096)
                    try:
                        conn.sendall(first)
                        for _ in range(200):
                            if stop.is_set():
                                return
                            conn.sendall(drip)
                            time.sleep(0.05)
                    except OSError:
                        gone.set()
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            yield srv.getsockname()[1], gone
        finally:
            stop.set()
            t.join(2)


def fetch(port, scheme="http", **kw):
    with safe_http.pinned_opener("127.0.0.1", **kw).open(f"{scheme}://target.example:{port}/", timeout=5) as r:
        return r.read()


@pytest.mark.parametrize("first", [b"HTTP/1.1 200 OK\r\nX-Slow: ", HEADERS + b"X-Slow: ", CHUNKED + b"0;"])
def test_a_drip_that_no_read_timeout_catches_ends_at_the_deadline(first):
    with dripping(first) as (port, gone):
        started = time.monotonic()
        with pytest.raises((OSError, discovery.http.client.HTTPException)):
            fetch(port, deadline=0.5)
        assert time.monotonic() - started < 3
        assert gone.wait(3)                        # the connection is closed, not left to the server


def test_headers_cut_by_the_deadline_are_no_answer():
    """A closed socket looks like the blank line that ends the headers, so it must not come back as a page."""
    with dripping(HEADERS + b"X-Slow: ") as (port, _), pytest.raises(OSError):
        safe_http.pinned_opener("127.0.0.1", deadline=0.5).open(f"http://target.example:{port}/", timeout=5)


def test_a_slow_tls_handshake_ends_at_the_deadline():
    with dripping(b"\x16\x03\x03\x40\x00") as (port, gone):
        started = time.monotonic()
        with pytest.raises(OSError):
            fetch(port, "https", verify=False, deadline=0.5)
        assert time.monotonic() - started < 3 and gone.wait(3)


def test_a_finished_fetch_leaves_no_timer_behind():
    before = set(threading.enumerate())
    with socket.create_server(("127.0.0.1", 0)) as srv:
        def serve():
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        t = threading.Thread(target=serve)
        t.start()
        assert fetch(srv.getsockname()[1], deadline=30) == b"hi"
        t.join(2)
    time.sleep(0.1)
    assert not [x for x in set(threading.enumerate()) - before if isinstance(x, threading.Timer)]


def test_page_fetch_gives_up_on_dripped_headers(monkeypatch, tmp_path):
    monkeypatch.setattr(discovery, "public_ip", lambda host: "127.0.0.1")
    monkeypatch.setattr(discovery, "FETCH_LIMIT", 2)
    with dripping(HEADERS + b"X-Slow: ") as (port, gone):
        providers = object.__new__(discovery.Providers)
        providers.ua = "test"
        started = time.monotonic()
        assert asyncio.run(providers.http_page(f"http://target.example:{port}/", timeout=0.5)) is None
        assert time.monotonic() - started < 4 and gone.wait(3)
