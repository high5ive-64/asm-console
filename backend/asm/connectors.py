"""Outbound ticketing connectors (CTEM Mobilize).

Open a ticket from a host's findings and report its open/closed state back. Providers: GitHub Issues
and Jira. Credentials are operator-set secrets. Create is one-way push; status is polled on demand.
Fixed/operator-set hosts (api.github.com, the Jira base URL), so no SSRF guard is needed.
"""
from __future__ import annotations

import base64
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


def _request(url: str, *, method: str, headers: dict, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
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


# ---- issue body -------------------------------------------------------------

def _lines(host: str, summary: str, findings: list[dict], scan_id: str) -> list[str]:
    out = [f"External attack-surface findings for {host} (Outsider ASM scan {scan_id}).", "", f"Summary: {summary}", ""]
    for f in findings[:50]:
        out.append(f"- {f['severity']}: {f['title']}")
    if len(findings) > 50:
        out.append(f"...and {len(findings) - 50} more.")
    out += ["", "Opened from Outsider ASM. Review authentication, exposure and remediation for each."]
    return out


# ---- GitHub -----------------------------------------------------------------

def _gh_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "outsider-asm",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _github_create(creds: dict, title: str, host: str, summary: str, findings: list[dict], scan_id: str) -> dict:
    token, repo = creds.get("github_token"), creds.get("github_repo")
    if not token or not repo:
        raise ConnectorError(409, "GitHub token and repo are not configured")
    md = [l if l.startswith(("- ", "...")) else l for l in _lines(host, summary, findings, scan_id)]
    body = "\n".join(md)
    try:
        out = _request(f"{GITHUB_API}/repos/{repo}/issues", method="POST", headers=_gh_headers(token), body={"title": title, "body": body})
    except ConnectorError as e:
        raise ConnectorError(502, _friendly_gh(e.message, repo))
    return {"url": out.get("html_url"), "ref": str(out.get("number")), "provider": "github"}


def _friendly_gh(msg: str, repo: str) -> str:
    if msg.startswith(("401", "403")):
        return "GitHub rejected the token (needs permission to create issues in the repo)"
    if msg.startswith("404"):
        return f"GitHub repo not found or no access: {repo}"
    return f"GitHub error {msg}"


def _github_status(creds: dict, url: str) -> str:
    token = creds.get("github_token")
    # url: https://github.com/<owner>/<repo>/issues/<n>
    try:
        tail = url.split("github.com/", 1)[1]
        repo, num = tail.split("/issues/")
    except Exception:
        return "unknown"
    if not token:
        return "unknown"
    try:
        out = _request(f"{GITHUB_API}/repos/{repo}/issues/{num}", method="GET", headers=_gh_headers(token))
    except ConnectorError:
        return "unknown"
    return "closed" if out.get("state") == "closed" else "open"


# ---- Jira -------------------------------------------------------------------

def _jira_headers(email: str, token: str) -> dict:
    auth = base64.b64encode(f"{email}:{token}".encode()).decode()
    return {"Authorization": f"Basic {auth}", "Accept": "application/json", "Content-Type": "application/json"}


def _adf(lines: list[str]) -> dict:
    content = [{"type": "paragraph", "content": [{"type": "text", "text": l}]} for l in lines if l.strip()]
    return {"type": "doc", "version": 1, "content": content or [{"type": "paragraph", "content": [{"type": "text", "text": " "}]}]}


def _jira_create(creds: dict, title: str, host: str, summary: str, findings: list[dict], scan_id: str) -> dict:
    base = (creds.get("jira_base_url") or "").rstrip("/")
    email, token, project = creds.get("jira_email"), creds.get("jira_token"), creds.get("jira_project")
    if not (base and email and token and project):
        raise ConnectorError(409, "Jira base URL, email, token and project are not all configured")
    issuetype = (creds.get("jira_issue_type") or "Task").strip() or "Task"
    fields = {"project": {"key": project}, "summary": title[:254], "issuetype": {"name": issuetype},
              "description": _adf(_lines(host, summary, findings, scan_id))}
    out = _request(f"{base}/rest/api/3/issue", method="POST", headers=_jira_headers(email, token), body={"fields": fields})
    key = out.get("key")
    if not key:
        raise ConnectorError(502, "Jira did not return an issue key")
    return {"url": f"{base}/browse/{key}", "ref": key, "provider": "jira"}


def _jira_status(creds: dict, url: str) -> str:
    base = (creds.get("jira_base_url") or "").rstrip("/")
    email, token = creds.get("jira_email"), creds.get("jira_token")
    if not (base and email and token and "/browse/" in url):
        return "unknown"
    key = url.rsplit("/browse/", 1)[1]
    try:
        out = _request(f"{base}/rest/api/2/issue/{key}?fields=status", method="GET", headers=_jira_headers(email, token))
    except ConnectorError:
        return "unknown"
    cat = (((out.get("fields") or {}).get("status") or {}).get("statusCategory") or {}).get("key")
    return "closed" if cat == "done" else "open"


# ---- dispatch ---------------------------------------------------------------

def create_issue(provider: str, creds: dict, *, title: str, host: str, summary: str, findings: list[dict], scan_id: str) -> dict:
    if provider == "github":
        return _github_create(creds, title, host, summary, findings, scan_id)
    if provider == "jira":
        return _jira_create(creds, title, host, summary, findings, scan_id)
    raise ConnectorError(400, f"unknown ticket provider: {provider}")


def issue_status(creds: dict, url: str) -> str:
    """Poll the provider for a ticket's state: 'open', 'closed' or 'unknown'. Never raises."""
    if not url:
        return "unknown"
    if "github.com/" in url and "/issues/" in url:
        return _github_status(creds, url)
    if "/browse/" in url:
        return _jira_status(creds, url)
    return "unknown"
