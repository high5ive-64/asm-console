"""Shared plumbing for ticket providers: the error type, the HTTP call and the issue body lines."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import urlsplit


class ConnectorError(Exception):
    """A provider call failed; carries an HTTP status to surface to the caller."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only within the same host, so credentials in the headers never go somewhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).netloc != urlsplit(req.full_url).netloc:
            return None   # urllib then raises HTTPError with the 3xx code
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_SameHostRedirects)


def request(url: str, *, method: str, headers: dict, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    try:
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
    except ValueError:
        raise ConnectorError(422, "the configured address isn't a valid URL")
    if urlsplit(url).scheme not in ("http", "https"):
        raise ConnectorError(422, "the configured address must start with http:// or https://")
    try:
        with _opener.open(req, timeout=15) as resp:
            raw = resp.read().decode()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            payload = json.loads(e.read().decode())
            detail = payload.get("message") or "; ".join(payload.get("errorMessages") or []) or str(payload.get("errors") or "")
        except Exception:
            pass
        raise ConnectorError(502, f"{e.code}: {detail}".strip(": "))
    except urllib.error.URLError as e:
        raise ConnectorError(502, f"couldn't reach the server: {e.reason}")


def issue_lines(host: str, summary: str, findings: list[dict], scan_id: str) -> list[str]:
    out = [f"External attack-surface findings for {host} (Outsider ASM scan {scan_id}).", "", f"Summary: {summary}", ""]
    for f in findings[:50]:
        out.append(f"- {f['severity']}: {f['title']}")
    if len(findings) > 50:
        out.append(f"...and {len(findings) - 50} more.")
    out += ["", "Opened from Outsider ASM. Review authentication, exposure and remediation for each."]
    return out
