"""Outbound HTTP to scanned hosts, pinned against DNS rebinding (#172).

A host is resolved once; it must resolve, and only to public addresses. The request then connects to that address
while the URL's hostname still goes in the Host header and in TLS (SNI and certificate checks). A second lookup can't
swap in an internal address, and redirects are never followed here: a caller that follows them re-pins each hop.
"""
from __future__ import annotations

import functools
import http.client
import ipaddress
import socket
import ssl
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


class PinnedHTTP(http.client.HTTPConnection):
    """Connects to the pinned address; the URL's hostname still goes in the Host header."""
    def __init__(self, *args, ip: str, **kwargs):
        super().__init__(*args, **kwargs)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to the pinned address; TLS still names the URL's hostname (SNI). `context` decides how the certificate is checked."""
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
        return self.do_open(functools.partial(PinnedHTTP, ip=self._ip), req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, ip: str, verify: bool):
        super().__init__()
        self._ip, self._tls = ip, ssl.create_default_context()      # verifies the certificate and the hostname
        if not verify:
            self._tls.check_hostname = False
            self._tls.verify_mode = ssl.CERT_NONE

    def https_open(self, req):
        return self.do_open(functools.partial(PinnedHTTPS, ip=self._ip, context=self._tls), req)


def pinned_opener(ip: str, *, verify: bool = True) -> urllib.request.OpenerDirector:
    """An opener whose every connection goes to `ip`, with no proxy and no redirects. `verify=False` accepts any TLS
    certificate: only for reading a scanned host's page, never for a request that carries a key or a session (#332)."""
    # no proxy: through one, the proxy resolves the name and the pin would mean nothing
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect,
                                       _PinnedHTTPHandler(ip), _PinnedHTTPSHandler(ip, verify))
