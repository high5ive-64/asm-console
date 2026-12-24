"""SSRF guard on outbound page fetches (safe_http.public_ip + discovery.Providers.http_page).

A scanned target must not be able to point our fetch at an internal or metadata address: not with its first answer,
not by re-resolving between the check and the connect (DNS rebinding, #172), and not with a redirect.
"""
import asyncio
import time
import contextlib
import http.server
import re
import socket
import ssl
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from asm import discovery, safe_http
from asm.scope import is_public_ip


def _addr(ip):
    return lambda host, port=None, *a, **k: [(2, 1, 6, "", (ip, 0))]


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "::1", "192.168.1.1", "172.16.0.1"])
def test_private_and_metadata_blocked(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", _addr(ip))
    assert safe_http.public_ip("target.example") is None


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_allowed(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", _addr(ip))
    assert safe_http.public_ip("target.example") == ip


def test_mixed_resolution_rejected(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 0)), (2, 1, 6, "", ("127.0.0.1", 0))])
    assert safe_http.public_ip("rebind.example") is None


def test_nxdomain_is_none(monkeypatch):
    def boom(*a, **k):
        raise OSError("nxdomain")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    assert safe_http.public_ip("nope.example") is None


# ---- http_page end to end: a local server stands in for every public address -------------------------------------

class _Site(http.server.BaseHTTPRequestHandler):
    routes: dict = {}
    hosts: list = []
    sent: list = []

    def do_GET(self):
        self.hosts.append(self.headers.get("Host"))
        self.sent.append({k.lower() for k in self.headers})
        status, headers, body = self.routes.get(self.path, (404, {}, b"missing"))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def site(monkeypatch):
    """Serve `routes` on 127.0.0.1; record each lookup and each address a connection was made to."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    real_connect = socket.create_connection
    net: dict = {"dns": {}, "lookups": [], "connects": []}

    real_resolve = socket.getaddrinfo

    def resolve(host, *a, **k):
        if host == "127.0.0.1":                                      # the redirected connect itself
            return real_resolve(host, *a, **k)
        host.encode("idna")                                          # the real lookup raises UnicodeError on a bad name
        net["lookups"].append(host)
        answers = net["dns"].get(host)
        if answers is None:
            raise OSError("no such host")
        ip = answers.pop(0) if len(answers) > 1 else answers[0]      # a list of answers is served in turn
        return [(2, 1, 6, "", (ip, 0))]

    def connect(addr, *a, **k):
        net["connects"].append(addr[0])
        return real_connect(("127.0.0.1", addr[1]), *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "create_connection", connect)
    _Site.routes, _Site.hosts, _Site.sent = {}, [], []
    net["port"], net["routes"], net["hosts"], net["srv"] = port, _Site.routes, _Site.hosts, srv
    yield net
    srv.shutdown()
    srv.server_close()


def _get(url):
    return asyncio.run(discovery.Providers("asm-test").http_page(url))


def test_cookie_values_come_without_their_attributes(site):
    site["dns"]["site.example"] = ["93.184.216.34"]
    site["routes"]["/"] = (200, {"Set-Cookie": "sid = a=b ; Path=/; HttpOnly"}, b"")
    assert _get(f"http://site.example:{site['port']}/")["cookies"] == {"sid": "a=b"}


def test_a_name_that_rebinds_after_the_check_is_still_fetched_from_the_checked_address(site):
    site["dns"]["site.example"] = ["93.184.216.34", "10.0.0.5"]       # public first, internal on any second lookup
    site["routes"]["/"] = (200, {"Set-Cookie": "sid=1"}, b"hello")
    r = _get(f"http://site.example:{site['port']}/")
    assert r and r["status"] == 200 and r["body"] == "hello" and r["cookies"] == {"sid": "1"}
    assert site["lookups"] == ["site.example"]                       # resolved once
    assert site["connects"] == ["93.184.216.34"]                     # and connected to that answer
    assert site["hosts"] == [f"site.example:{site['port']}"]          # still naming the host


def test_each_redirect_hop_is_checked_and_pinned(site):
    p = site["port"]
    site["dns"].update({"site.example": ["93.184.216.34"], "other.example": ["8.8.8.8"]})
    site["routes"]["/start"] = (302, {"Location": f"http://other.example:{p}/end"}, b"")
    site["routes"]["/end"] = (200, {}, b"landed")
    r = _get(f"http://site.example:{p}/start")
    assert r and r["body"] == "landed" and r["url"] == f"http://other.example:{p}/end"
    assert site["connects"] == ["93.184.216.34", "8.8.8.8"]


@pytest.mark.parametrize("userinfo", ["", "site.example:x@"])           # a name before the @ is not the host
def test_a_redirect_the_caller_refuses_is_returned_not_followed(site, userinfo):
    p = site["port"]
    site["dns"].update({"site.example": ["93.184.216.34"], "other.example": ["8.8.8.8"]})
    site["routes"]["/.env"] = (302, {"Location": f"http://{userinfo}other.example:{p}/.env"}, b"moved")
    url = f"http://site.example:{p}/.env"
    r = asyncio.run(discovery.Providers("asm-test").http_page(url, follow=lambda h: h == "site.example"))
    assert r and r["status"] == 302 and r["url"] == url
    assert site["connects"] == ["93.184.216.34"] and site["lookups"] == ["site.example"]   # the other host got nothing


def test_a_body_that_breaks_off_is_no_answer(site):
    site["dns"]["site.example"] = ["93.184.216.34"]
    site["routes"]["/cut"] = (200, {"Transfer-Encoding": "chunked"}, b"not a chunk size")
    assert _get(f"http://site.example:{site['port']}/cut") is None


def test_a_relative_redirect_is_followed(site):
    p = site["port"]
    site["dns"]["site.example"] = ["93.184.216.34"]
    site["routes"]["/a"] = (301, {"Location": "/b"}, b"")
    site["routes"]["/b"] = (200, {}, b"b")
    r = _get(f"http://site.example:{p}/a")
    assert r and r["body"] == "b" and r["url"] == f"http://site.example:{p}/b"


@pytest.mark.parametrize("location", ["http://internal.example:{p}/", "http://unresolvable.example/", "file:///etc/passwd", "http://[broken/", "http://a..site.example/"])
def test_a_redirect_to_an_internal_unresolvable_or_non_http_target_is_refused(site, location):
    p = site["port"]
    site["dns"].update({"site.example": ["93.184.216.34"], "internal.example": ["10.0.0.5"]})
    site["routes"]["/"] = (302, {"Location": location.format(p=p)}, b"")
    assert _get(f"http://site.example:{p}/") is None
    assert site["connects"] == ["93.184.216.34"]                     # the second hop never connected


def test_a_non_public_first_host_is_never_contacted(site):
    site["dns"]["intranet.example"] = ["192.168.1.10"]
    assert _get(f"http://intranet.example:{site['port']}/") is None
    assert site["connects"] == []


def test_a_redirect_loop_gives_up(site):
    p = site["port"]
    site["dns"]["site.example"] = ["93.184.216.34"]
    site["routes"]["/loop"] = (302, {"Location": "/loop"}, b"")
    assert _get(f"http://site.example:{p}/loop") is None
    assert len(site["connects"]) == discovery.MAX_REDIRECTS + 1


def test_an_error_status_is_returned_not_swallowed(site):
    site["dns"]["site.example"] = ["93.184.216.34"]
    r = _get(f"http://site.example:{site['port']}/nope")
    assert r and r["status"] == 404 and r["body"] == "missing"


# ---- certificates (#332) ------------------------------------------------------------------------------------------

@pytest.fixture
def tls_site(site, tmp_path):
    """The same site behind a certificate that is self-signed, expired and for another name."""
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "appliance.local")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=9)).not_valid_after(now - timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = tmp_path / "site.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    site["sni"] = []
    ctx.sni_callback = lambda sock, server_name, _: site["sni"].append(server_name)
    site["srv"].socket = ctx.wrap_socket(site["srv"].socket, server_side=True)
    site["dns"]["site.example"] = ["93.184.216.34", "10.0.0.5"]
    site["routes"]["/"] = (200, {}, b"console")
    return site


def test_a_page_behind_a_bad_certificate_is_read_from_the_checked_address(tls_site):
    r = _get(f"https://site.example:{tls_site['port']}/")
    assert r and r["status"] == 200 and r["body"] == "console" and r["bad_cert"] is True
    assert tls_site["lookups"] == ["site.example"] and set(tls_site["connects"]) == {"93.184.216.34"}     # still pinned
    assert set(tls_site["sni"]) == {"site.example"}
    assert len(tls_site["hosts"]) == 1                               # the verified attempt stops before it sends a request


def test_a_bad_certificate_earlier_in_a_redirect_still_counts(tls_site):
    p = tls_site["port"]
    tls_site["dns"]["site.example"] = ["93.184.216.34"]
    tls_site["routes"]["/"] = (302, {"Location": "/end", "Set-Cookie": "sid=1"}, b"")
    tls_site["routes"]["/end"] = (200, {}, b"landed")
    r = _get(f"https://site.example:{p}/")
    assert r and r["body"] == "landed" and r["bad_cert"] is True
    assert all(h <= {"host", "user-agent", "accept", "accept-encoding", "connection"} for h in _Site.sent)     # no cookie, no key


def test_a_page_with_no_certificate_problem_says_so(site):
    site["dns"]["site.example"] = ["93.184.216.34"]
    assert _get(f"http://site.example:{site['port']}/")["bad_cert"] is False


def test_a_bad_certificate_doesnt_open_internal_addresses(tls_site):
    p = tls_site["port"]
    tls_site["dns"]["internal.example"] = ["10.0.0.5"]
    tls_site["routes"]["/"] = (302, {"Location": f"https://internal.example:{p}/"}, b"")
    assert _get(f"https://site.example:{p}/") is None
    assert set(tls_site["connects"]) == {"93.184.216.34"}


def test_every_other_caller_still_verifies_the_certificate(tls_site):
    with pytest.raises(urllib.error.URLError, match="CERTIFICATE_VERIFY_FAILED"):
        safe_http.pinned_opener("93.184.216.34").open(urllib.request.Request(f"https://site.example:{tls_site['port']}/"), timeout=5)
    assert tls_site["hosts"] == []                                    # refused before the request was sent


def test_only_the_page_fetcher_turns_verification_off():
    asm = Path(safe_http.__file__).parent
    off = [f.relative_to(asm).as_posix() for f in asm.rglob("*.py") if re.search(r"\bverify\s*=|CERT_NONE|_create_unverified", f.read_text())]
    assert sorted(off) == ["discovery.py", "safe_http.py"]


@pytest.mark.parametrize("status", [200, 404])
def test_a_body_shorter_than_it_says_is_marked_as_cut(site, monkeypatch, status):
    """#351: a connection dropped part-way must not pass for a whole page, though what did arrive is still worth reading."""
    site["dns"]["site.example"] = ["93.184.216.34"]
    site["routes"]["/"] = (status, {}, b"hello")
    url = f"http://site.example:{site['port']}/"
    assert (_get(url)["body"], _get(url)["cut"]) == ("hello", False)
    real = _Site.send_header
    monkeypatch.setattr(_Site, "send_header", lambda self, k, v: real(self, k, "500" if k == "Content-Length" else v))
    assert (_get(url)["body"], _get(url)["cut"]) == ("hello", True)


def test_a_page_that_drips_is_cut_off(site, monkeypatch):
    """#380: every read ends well inside its own time limit, so only an overall one stops it."""
    monkeypatch.setattr(discovery, "FETCH_LIMIT", 0.5)
    site["dns"]["site.example"] = ["93.184.216.34"]

    def drip(self):
        self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
        with contextlib.suppress(OSError):
            for _ in range(40):
                self.wfile.write(b"x")
                time.sleep(0.1)
    monkeypatch.setattr(_Site, "do_GET", drip)

    async def timed():
        began = time.monotonic()
        r = await discovery.Providers("asm-test").http_page(f"http://site.example:{site['port']}/", timeout=1)
        return r, time.monotonic() - began
    r, took = asyncio.run(timed())
    assert took < 2.5 and r["cut"] and set(r["body"]) == {"x"}


def test_a_body_cut_at_our_own_limit_is_still_an_answer(site):
    site["dns"]["site.example"] = ["93.184.216.34"]
    site["routes"]["/"] = (200, {}, b"x" * 100)
    r = asyncio.run(discovery.Providers("asm-test").http_page(f"http://site.example:{site['port']}/", max_bytes=10))
    assert r and r["body"] == "x" * 10 and not r["cut"]


# Python calls these global, but none is a public host (#357)
INTERNAL_ANYWAY = [
    "168.63.129.16",                                   # Azure's platform address
    "64:ff9b::a00:1", "64:ff9b::7f00:1",               # NAT64 forms of 10.0.0.1 and 127.0.0.1
    "64:ff9b::a83f:8110", "::ffff:168.63.129.16",      # the Azure address, translated and mapped
    "::a00:1", "::7f00:1",                             # outside global unicast
    "224.0.0.1", "ff02::1",                            # multicast
    "192.0.0.192", "2002:a00:1::1",                    # Oracle metadata and 6to4, global on older 3.11
]


@pytest.mark.parametrize("ip", INTERNAL_ANYWAY)
def test_internal_addresses_python_calls_global(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", _addr(ip))
    assert safe_http.public_ip("target.example") is None
    assert not is_public_ip(ip)


@pytest.mark.parametrize("ip", ["64:ff9b::808:808", "::ffff:8.8.8.8", "168.63.129.17"])
def test_public_addresses_in_the_same_forms_stay_allowed(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", _addr(ip))
    assert safe_http.public_ip("target.example") == ip
    assert is_public_ip(ip)
