"""Jira Cloud adapter. The base URL is operator-set, so no SSRF guard is needed."""
from __future__ import annotations

import base64

from . import common
from .common import ConnectorError

key = "jira"
cred_keys = ("jira_base_url", "jira_email", "jira_token", "jira_project", "jira_issue_type")


def configured(creds: dict) -> bool:
    return bool(creds.get("jira_base_url") and creds.get("jira_email") and creds.get("jira_token") and creds.get("jira_project"))


def owns(url: str) -> bool:
    return "/browse/" in url


def _headers(email: str, token: str) -> dict:
    auth = base64.b64encode(f"{email}:{token}".encode()).decode()
    return {"Authorization": f"Basic {auth}", "Accept": "application/json", "Content-Type": "application/json"}


def _adf(lines: list[str]) -> dict:
    content = [{"type": "paragraph", "content": [{"type": "text", "text": l}]} for l in lines if l.strip()]
    return {"type": "doc", "version": 1, "content": content or [{"type": "paragraph", "content": [{"type": "text", "text": " "}]}]}


def create_issue(creds: dict, *, title: str, host: str, summary: str, findings: list[dict], scan_id: str) -> dict:
    base = (creds.get("jira_base_url") or "").rstrip("/")
    email, token, project = creds.get("jira_email"), creds.get("jira_token"), creds.get("jira_project")
    if not (base and email and token and project):
        raise ConnectorError(409, "Jira base URL, email, token and project are not all configured")
    issuetype = (creds.get("jira_issue_type") or "Task").strip() or "Task"
    fields = {"project": {"key": project}, "summary": title[:254], "issuetype": {"name": issuetype},
              "description": _adf(common.issue_lines(host, summary, findings, scan_id))}
    out = common.request(f"{base}/rest/api/3/issue", method="POST", headers=_headers(email, token), body={"fields": fields})
    issue_key = out.get("key")
    if not issue_key:
        raise ConnectorError(502, "Jira did not return an issue key")
    return {"url": f"{base}/browse/{issue_key}", "ref": issue_key, "provider": key}


def check(creds: dict) -> str:
    """Read-only connection test (#93): the account can see the project."""
    base, project = (creds.get("jira_base_url") or "").rstrip("/"), creds.get("jira_project") or ""
    try:
        out = common.request(f"{base}/rest/api/2/project/{project}", method="GET",
                             headers=_headers(creds.get("jira_email") or "", creds.get("jira_token") or ""))
    except ConnectorError as e:
        if e.message.startswith(("401", "403")):
            raise ConnectorError(502, "Jira rejected the email or API token")
        if e.message.startswith("404"):
            raise ConnectorError(502, f"Jira project not found or no access: {project}")
        raise ConnectorError(502, f"Jira error {e.message}")
    return f"Connected: project {out.get('key') or project} is reachable"


def issue_status(creds: dict, url: str) -> str:
    base = (creds.get("jira_base_url") or "").rstrip("/")
    email, token = creds.get("jira_email"), creds.get("jira_token")
    if not (base and email and token and "/browse/" in url):
        return "unknown"
    issue_key = url.rsplit("/browse/", 1)[1]
    try:
        out = common.request(f"{base}/rest/api/2/issue/{issue_key}?fields=status", method="GET", headers=_headers(email, token))
    except ConnectorError:
        return "unknown"
    cat = (((out.get("fields") or {}).get("status") or {}).get("statusCategory") or {}).get("key")
    return "closed" if cat == "done" else "open"
