"""Outbound HTTP to scanned hosts, pinned against DNS rebinding (#172).

A host is resolved once; it must resolve, and only to public addresses. The request then connects to that address
while the URL's hostname still goes in the Host header and in TLS (SNI and certificate checks). A second lookup can't
swap in an internal address, and redirects are never followed here: a caller that follows them re-pins each hop.
"""
from __future__ import annotations

import contextlib
import functools
import http.client
import ipaddress
import socket
import ssl
import threading
import urllib.request


def public_ip(host: str) -> str | None:
    """The one address to use for `host`, or None if it doesn't resolve or any answer isn't public (loopback,
    private, link-local including 169.254.169.254 cloud metadata, reserved)."""
    if not host:
        return None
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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None               # a 3xx comes back as an HTTPError with its Location, never followed


DEADLINE_S = 60.0       # for one whole request, however many reads it takes


class _Deadline:
    """Shuts a connection down once its time is up, so a server that drips a byte at a time can't hold a thread: each
    read's own timeout never comes, but the shutdown ends the read it is blocked in (#405)."""
    def __init__(self, seconds: float):
        self.expired = False
        self.sock: socket.socket | None = None
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True

    def watch(self, sock: socket.socket) -> None:
        self.sock = sock
        if not self._timer.ident:
            self._timer.start()

    def _expire(self) -> None:
        self.expired = True
        with contextlib.suppress(OSError):          # already closed
            if self.sock is not None:               # the plain shutdown: SSLSocket's own also drops its TLS state
                socket.socket.shutdown(self.sock, socket.SHUT_RDWR)

    def check(self) -> None:
        if self.expired:                            # a shut socket reads like a normal end, so say what it was
            raise TimeoutError("the request ran past its overall deadline")

    def cancel(self) -> None:
        self._timer.cancel()


class _Response(http.client.HTTPResponse):
    """Raises instead of returning whatever a read got once the deadline has passed."""
    deadline: _Deadline

    def _checked(self, read, *args):
        try:
            got = read(*args)
        except (OSError, ValueError, http.client.HTTPException):
            self.deadline.check()
            raise
        self.deadline.check()
        return got

    def begin(self):
        return self._checked(super().begin)

    def read(self, amt=None):
        return self._checked(super().read, amt)

    def read1(self, n=-1):
        return self._checked(super().read1, n)

    def readline(self, limit=-1):
        return self._checked(super().readline, limit)

    def readinto(self, b):
        return self._checked(super().readinto, b)

    def close(self):
        self.deadline.cancel()
        super().close()

    def _close_conn(self):                  # the whole body has been read
        self.deadline.cancel()
        super()._close_conn()  # type: ignore[misc]


class _Limited:
    """What both pinned connections share: every response is under the request's deadline."""
    def _limit(self, seconds: float) -> None:
        self._deadline = _Deadline(seconds)

        def response(sock, *args, **kwargs):
            r = _Response(sock, *args, **kwargs)
            r.deadline = self._deadline
            return r
        vars(self)["response_class"] = response    # assigning it directly clashes with the base class's type

    def getresponse(self):
        try:
            return super().getresponse()  # type: ignore[misc]
        except BaseException:
            self._deadline.cancel()
            raise


class PinnedHTTP(_Limited, http.client.HTTPConnection):
    """Connects to the pinned address; the URL's hostname still goes in the Host header."""
    def __init__(self, *args, ip: str, seconds: float = DEADLINE_S, **kwargs):
        super().__init__(*args, **kwargs)
        self._ip = ip
        self._limit(seconds)

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)
        self._deadline.watch(self.sock)


class PinnedHTTPS(_Limited, http.client.HTTPSConnection):
    """Connects to the pinned address; TLS still names the URL's hostname (SNI). `context` decides how the certificate is checked."""
    def __init__(self, *args, ip: str, context: ssl.SSLContext, seconds: float = DEADLINE_S, **kwargs):
        super().__init__(*args, context=context, **kwargs)
        self._ip, self._tls = ip, context
        self._limit(seconds)

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self._deadline.watch(sock)
        # wrap first and shake hands after, so the deadline watches the socket the handshake reads from
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host, do_handshake_on_connect=False)
        self._deadline.watch(self.sock)
        try:
            self.sock.do_handshake()
        except BaseException:
            self._deadline.cancel()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, ip: str, seconds: float):
        super().__init__()
        self._ip, self._seconds = ip, seconds

    def http_open(self, req):
        return self.do_open(functools.partial(PinnedHTTP, ip=self._ip, seconds=self._seconds), req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, ip: str, verify: bool, seconds: float):
        super().__init__()
        self._seconds = seconds
        self._ip, self._tls = ip, ssl.create_default_context()      # verifies the certificate and the hostname
        if not verify:
            self._tls.check_hostname = False
            self._tls.verify_mode = ssl.CERT_NONE

    def https_open(self, req):
        return self.do_open(functools.partial(PinnedHTTPS, ip=self._ip, context=self._tls, seconds=self._seconds), req)


def pinned_opener(ip: str, *, verify: bool = True, deadline: float = DEADLINE_S) -> urllib.request.OpenerDirector:
    """An opener whose every connection goes to `ip`, with no proxy and no redirects. `verify=False` accepts any TLS
    certificate: only for reading a scanned host's page, never for a request that carries a key or a session (#332).
    Each request ends, with an OSError or HTTPException, once `deadline` seconds have passed."""
    # no proxy: through one, the proxy resolves the name and the pin would mean nothing
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect,
                                       _PinnedHTTPHandler(ip, deadline), _PinnedHTTPSHandler(ip, verify, deadline))
