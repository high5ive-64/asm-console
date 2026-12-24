"""Jira Cloud adapter. The base URL is operator-set, so no SSRF guard is needed.

Create, comment and transition write to the issue; status is read from its status category.
"""
from __future__ import annotations

import base64

from . import common
from .common import ConnectorError
from .compose import LIMITS, fit, to_adf

key = "jira"
cred_keys = ("jira_base_url", "jira_email", "jira_token", "jira_project", "jira_issue_type")
STATUSES = ("open", "in_progress", "closed")
CATEGORY = {"open": "new", "in_progress": "indeterminate", "closed": "done"}   # Jira status categories
MORE = "(Cut to fit Jira's size limit: the full detail is in Outsider ASM.)"


def configured(creds: dict) -> bool:
    return bool(creds.get("jira_base_url") and creds.get("jira_email") and creds.get("jira_token") and creds.get("jira_project"))


def owns(url: str) -> bool:
    return "/browse/" in url


def _headers(email: str, token: str) -> dict:
    auth = base64.b64encode(f"{email}:{token}".encode()).decode()
    return {"Authorization": f"Basic {auth}", "Accept": "application/json", "Content-Type": "application/json"}


def create_issue(creds: dict, *, title: str, body: str) -> dict:
    """`body` is the ticket Markdown, sent as the same structure in Atlassian Document Format."""
    base = (creds.get("jira_base_url") or "").rstrip("/")
    email, token, project = creds.get("jira_email"), creds.get("jira_token"), creds.get("jira_project")
    if not (base and email and token and project):
        raise ConnectorError(409, "Jira base URL, email, token and project are not all configured")
    issuetype = (creds.get("jira_issue_type") or "Task").strip() or "Task"
    fields = {"project": {"key": project}, "summary": title[:254], "issuetype": {"name": issuetype},
              "description": to_adf(fit(body, LIMITS[key], MORE))}
    out = common.request(f"{base}/rest/api/3/issue", method="POST", headers=_headers(email, token), body={"fields": fields})
    issue_key = out.get("key")
    if not issue_key:
        raise ConnectorError(502, "Jira did not return an issue key")
    return {"url": f"{base}/browse/{issue_key}", "ref": issue_key, "provider": key}


def _writable(creds: dict, url: str) -> tuple[str, dict, str]:
    base = (creds.get("jira_base_url") or "").rstrip("/")
    email, token = creds.get("jira_email"), creds.get("jira_token")
    if not (base and email and token):
        raise ConnectorError(409, "Jira base URL, email and token are not all configured")
    if "/browse/" not in url:
        raise ConnectorError(422, f"not a Jira issue address: {url}")
    return base, _headers(email, token), url.rsplit("/browse/", 1)[1]


def _friendly(msg: str) -> str:
    if msg.startswith(("401", "403")):
        return "Jira rejected the email or API token (the account needs to edit and transition the issue)"
    if msg.startswith("404"):
        return "Jira issue not found or no access"
    return f"Jira error {msg}"


def add_comment(creds: dict, url: str, body: str) -> None:
    base, headers, issue_key = _writable(creds, url)
    try:
        common.request(f"{base}/rest/api/3/issue/{issue_key}/comment", method="POST", headers=headers,
                       body={"body": to_adf(fit(body, LIMITS[key], MORE))})
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message)) from e


def set_status(creds: dict, url: str, status: str, note: str = "") -> str:
    """Move the issue to a status in the wanted category (To Do / In Progress / Done) through one of the
    transitions its workflow allows from where it is now. A note goes on as a comment first."""
    if status not in STATUSES:
        raise ConnectorError(422, f"unknown status: {status}")
    base, headers, issue_key = _writable(creds, url)
    want = CATEGORY[status]
    if note.strip():
        add_comment(creds, url, note)
    try:
        cur = common.request(f"{base}/rest/api/2/issue/{issue_key}?fields=status", method="GET", headers=headers)
        now_cat = (((cur.get("fields") or {}).get("status") or {}).get("statusCategory") or {}).get("key")
        if now_cat != want:
            out = common.request(f"{base}/rest/api/3/issue/{issue_key}/transitions", method="GET", headers=headers)
            pick = next((t for t in out.get("transitions") or []
                         if (((t.get("to") or {}).get("statusCategory") or {}).get("key")) == want), None)
            if pick is None:
                label = {"new": "to-do", "indeterminate": "in-progress", "done": "done"}[want]
                raise ConnectorError(409, f"Jira's workflow has no transition from this issue's status to a {label} status")
            common.request(f"{base}/rest/api/3/issue/{issue_key}/transitions", method="POST", headers=headers,
                           body={"transition": {"id": str(pick["id"])}})
    except ConnectorError as e:
        if e.status == 409:
            raise
        raise ConnectorError(502, _friendly(e.message)) from e
    return "closed" if want == "done" else "open"


def check(creds: dict) -> str:
    """Read-only connection test (#93): the account can see the project."""
    base, project = (creds.get("jira_base_url") or "").rstrip("/"), creds.get("jira_project") or ""
    try:
        out = common.request(f"{base}/rest/api/2/project/{project}", method="GET",
                             headers=_headers(creds.get("jira_email") or "", creds.get("jira_token") or ""))
    except ConnectorError as e:
        if e.message.startswith(("401", "403")):
            raise ConnectorError(502, "Jira rejected the email or API token") from e
        if e.message.startswith("404"):
            raise ConnectorError(502, f"Jira project not found or no access: {project}") from e
        raise ConnectorError(502, f"Jira error {e.message}") from e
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
