"""The theme URL fetch (#182): a theme file is fetched only from a public https address, with no redirects and a size cap.
The browser validates the theme itself (frontend/src/themeFormat.ts); this is only the transport, so the cases here are
the ways the transport could be turned against the server."""
import io
import json
import urllib.error

import pytest

from asm import api_themes
from asm.api_themes import MAX_BYTES, ThemeFetchError, fetch_theme_json


class _Opener:
    def __init__(self, body=b"{}", error=None):
        self.body, self.error, self.urls = body, error, []

    def open(self, req, timeout=None):
        self.urls.append(req.full_url)
        if self.error:
            raise self.error
        return io.BytesIO(self.body)


def _public(monkeypatch, body=b'{"format":1}', error=None):
    op = _Opener(body, error)
    monkeypatch.setattr(api_themes, "public_ip", lambda host: "93.184.216.34")
    monkeypatch.setattr(api_themes, "pinned_opener", lambda ip: op)
    return op


@pytest.mark.parametrize("url,why", [
    (None, "address of a theme"), ("", "address of a theme"), ("x" * 3000, "address of a theme"),
    ("http://themes.example/a.json", "https"), ("ftp://themes.example/a.json", "https"), ("file:///etc/passwd", "https"),
    ("https://user:pw@themes.example/a.json", "user name"), ("https://themes.example:8443/a.json", "standard https port"),
    ("https://themes.example:abc/a.json", "invalid port"),
])
def test_refused_before_any_request(monkeypatch, url, why):
    op = _public(monkeypatch)
    with pytest.raises(ThemeFetchError) as e:
        fetch_theme_json(url)
    assert e.value.status == 422 and why in e.value.message and op.urls == []


def test_private_addresses_are_refused(monkeypatch):
    monkeypatch.setattr(api_themes, "public_ip", lambda host: None)       # what safe_http answers for loopback, private, metadata
    opener = _Opener()
    monkeypatch.setattr(api_themes, "pinned_opener", lambda ip: opener)
    with pytest.raises(ThemeFetchError) as e:
        fetch_theme_json("https://internal.example/a.json")
    assert e.value.status == 422 and "public host" in e.value.message and opener.urls == []


def test_a_theme_is_returned_as_parsed_json(monkeypatch):
    op = _public(monkeypatch, json.dumps({"format": 1, "id": "x"}).encode())
    assert fetch_theme_json(" https://themes.example/x.json ") == {"format": 1, "id": "x"}
    assert op.urls == ["https://themes.example/x.json"]


def test_a_body_that_breaks_off_is_a_502_not_a_crash(monkeypatch):     # the overall deadline raises here (#405)
    class Cut(io.BytesIO):
        def read(self, *a):
            raise TimeoutError
    op = _public(monkeypatch)
    op.open = lambda req, timeout=None: Cut()
    with pytest.raises(ThemeFetchError) as e:
        fetch_theme_json("https://themes.example/x.json")
    assert e.value.status == 502


def test_redirects_are_not_followed(monkeypatch):
    _public(monkeypatch, error=urllib.error.HTTPError("u", 302, "Found", {}, None))
    with pytest.raises(ThemeFetchError) as e:
        fetch_theme_json("https://themes.example/x.json")
    assert e.value.status == 502 and "redirects" in e.value.message


@pytest.mark.parametrize("body,status", [(b"x" * (MAX_BYTES + 1), 413), (b"not json", 422), (b"[1, 2]", 422), (b"\xff\xfe", 422)])
def test_oversized_or_not_an_object(monkeypatch, body, status):
    _public(monkeypatch, body)
    with pytest.raises(ThemeFetchError) as e:
        fetch_theme_json("https://themes.example/x.json")
    assert e.value.status == status


def test_unreachable_and_http_errors(monkeypatch):
    _public(monkeypatch, error=OSError("boom"))
    with pytest.raises(ThemeFetchError) as e:
        fetch_theme_json("https://themes.example/x.json")
    assert e.value.status == 502
    _public(monkeypatch, error=urllib.error.HTTPError("u", 404, "Not Found", {}, None))
    with pytest.raises(ThemeFetchError) as e:
        fetch_theme_json("https://themes.example/x.json")
    assert e.value.status == 502 and "404" in e.value.message


def test_endpoint(authed, monkeypatch):
    client, h, _ = authed
    assert client.post("/api/themes/fetch", json={"url": "http://themes.example/a.json"}).status_code in (401, 403)   # signed in and CSRF only
    assert client.post("/api/themes/fetch", json={"url": "http://themes.example/a.json"}, headers=h).status_code == 422
    assert client.post("/api/themes/fetch", data=b"{", headers=h).status_code == 400
    _public(monkeypatch, b'{"format":1}')
    r = client.post("/api/themes/fetch", json={"url": "https://themes.example/a.json"}, headers=h)
    assert r.status_code == 200 and r.json() == {"theme": {"format": 1}}
