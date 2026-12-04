"""Outbound ticketing connectors (CTEM Mobilize). MVP: open a GitHub issue from a host's findings.

Credentials are operator-set secrets (github_token, github_repo = owner/repo). One-way push for now —
the issue is created and linked back on triage.ticket; there's no status sync back yet. The target is a
fixed host (api.github.com), so no SSRF guard is needed.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

GITHUB_API = "https://api.github.com"


class ConnectorError(Exception):
    """A provider call failed; carries an HTTP status to surface to the caller."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def create_github_issue(token: str, repo: str, title: str, body: str) -> dict:
    """Create an issue in owner/repo. Returns {"url", "number"}. Raises ConnectorError on failure."""
    data = json.dumps({"title": title, "body": body}).encode()
    req = urllib.request.Request(
        f"{GITHUB_API}/repos/{repo}/issues",
        data=data,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "outsider-asm",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            out = json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = json.loads(e.read().decode()).get("message", "")
        except Exception:
            pass
        if e.code in (401, 403):
            raise ConnectorError(502, "GitHub rejected the token (needs permission to create issues in the repo)")
        if e.code == 404:
            raise ConnectorError(502, f"GitHub repo not found or no access: {repo}")
        raise ConnectorError(502, f"GitHub error {e.code}: {detail}".strip())
    except urllib.error.URLError as e:
        raise ConnectorError(502, f"Couldn't reach GitHub: {e.reason}")
    return {"url": out.get("html_url"), "number": out.get("number")}
