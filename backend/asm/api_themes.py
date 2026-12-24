"""Fetch a theme file from a URL for the Appearance installer (#182).

The browser can't do this itself (the CSP allows connect-src 'self' only, and most hosts send no CORS headers), so the
server does, with the same guard as every other outbound request: https only, standard port, no credentials in the URL,
public addresses only and pinned against DNS rebinding (safe_http), no redirects, a size cap and a timeout. It returns the
parsed JSON and nothing else. It does NOT judge the theme: the browser validates every theme against its token allowlist
before it is stored or applied (frontend/src/themeFormat.ts), whether it came from a URL, a file or pasted text.
"""
from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .safe_http import pinned_opener, public_ip

MAX_BYTES = 64 * 1024          # a theme is a few dozen colour tokens; anything bigger is not a theme
MAX_URL = 2048
TIMEOUT_S = 10


class ThemeFetchError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def fetch_theme_json(url: object) -> dict:
    """The JSON object served at `url`. Raises ThemeFetchError with the HTTP status the caller should answer."""
    if not isinstance(url, str) or not url.strip() or len(url) > MAX_URL:
        raise ThemeFetchError(422, "enter the address of a theme file")
    parts = urllib.parse.urlsplit(url.strip())
    try:
        port = parts.port
    except ValueError:
        raise ThemeFetchError(422, "that address has an invalid port") from None
    if parts.scheme != "https" or not parts.hostname:
        raise ThemeFetchError(422, "themes can only be installed from an https address")
    if parts.username or parts.password:
        raise ThemeFetchError(422, "the address can't contain a user name or password")
    if port not in (None, 443):
        raise ThemeFetchError(422, "themes can only be installed from the standard https port")
    ip = public_ip(parts.hostname)
    if ip is None:
        raise ThemeFetchError(422, "that address doesn't resolve to a public host")
    req = urllib.request.Request(parts.geturl(), headers={"User-Agent": "outsider-asm-theme-installer", "Accept": "application/json"})
    try:
        r = pinned_opener(ip).open(req, timeout=TIMEOUT_S)
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            raise ThemeFetchError(502, "that address redirects; use the final address") from None
        raise ThemeFetchError(502, f"the server answered {e.code}") from None
    except Exception:
        raise ThemeFetchError(502, "couldn't reach that address") from None
    try:
        with r:
            raw = r.read(MAX_BYTES + 1)
    except (OSError, http.client.HTTPException):
        raise ThemeFetchError(502, "couldn't read that file") from None
    if len(raw) > MAX_BYTES:
        raise ThemeFetchError(413, f"that file is larger than {MAX_BYTES // 1024} KB, so it isn't a theme")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ThemeFetchError(422, "that address didn't return valid JSON") from None
    if not isinstance(data, dict):
        raise ThemeFetchError(422, "a theme file is a JSON object")
    return data


def routes(state) -> list[Route]:
    from .web import err

    async def theme_fetch(request: Request) -> Response:
        try:
            body = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        url = body.get("url") if isinstance(body, dict) else None
        try:
            theme = await run_in_threadpool(fetch_theme_json, url)
        except ThemeFetchError as e:
            return err(e.status, e.message)
        return JSONResponse({"theme": theme})

    return [Route("/api/themes/fetch", theme_fetch, methods=["POST"])]
