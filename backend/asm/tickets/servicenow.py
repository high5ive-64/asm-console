"""ServiceNow adapter: incidents through the Table API (/api/now/table/incident), Basic auth.

The instance URL is operator-set (no SSRF guard, as for Jira), but it must be https, so the password never
crosses the network in the clear; plain http is allowed only to this machine (a local test instance).
The ticket URL carries the incident number, which is what status looks up, so no sys_id is stored.
"""
from __future__ import annotations

import base64
from urllib.parse import quote, urlsplit

from . import common
from .common import ConnectorError

key = "servicenow"
cred_keys = ("servicenow_instance", "servicenow_user", "servicenow_password", "servicenow_assignment_group")

# Incident state codes from the base system: 6 Resolved and 7 Closed are done; 8 Canceled is not a fix, so it
# reports "unknown" (no auto-resolve, and no reopen either); 1-3 New / In Progress / On Hold are open.
CLOSED_STATES = {"6", "7"}
CANCELED = "8"
URL_MARK = "/incident.do?sysparm_query=number="


def configured(creds: dict) -> bool:
    return bool(creds.get("servicenow_instance") and creds.get("servicenow_user") and creds.get("servicenow_password"))


def owns(url: str) -> bool:
    return URL_MARK in url


def _base(creds: dict) -> str:
    base = (creds.get("servicenow_instance") or "").strip().rstrip("/")
    parts = urlsplit(base)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ConnectorError(422, "ServiceNow instance URL must start with https://")
    if not parts.hostname or parts.path or parts.query:
        raise ConnectorError(422, "ServiceNow instance URL must be just the site, e.g. https://your-org.service-now.com")
    return base


def _headers(creds: dict) -> dict:
    auth = base64.b64encode(f"{creds.get('servicenow_user')}:{creds.get('servicenow_password')}".encode()).decode()
    return {"Authorization": f"Basic {auth}", "Accept": "application/json", "Content-Type": "application/json"}


def _friendly(msg: str) -> str:
    if msg.startswith(("401", "403")):
        return "ServiceNow rejected the user or password (the account needs to create incidents)"
    return f"ServiceNow error {msg}"


def create_issue(creds: dict, *, title: str, host: str, summary: str, findings: list[dict], scan_id: str) -> dict:
    if not configured(creds):
        raise ConnectorError(409, "ServiceNow instance URL, user and password are not all configured")
    base = _base(creds)
    body = {"short_description": title[:160], "description": "\n".join(common.issue_lines(host, summary, findings, scan_id))}
    group = (creds.get("servicenow_assignment_group") or "").strip()
    if group:
        body["assignment_group"] = group
    try:
        out = common.request(f"{base}/api/now/table/incident", method="POST", headers=_headers(creds), body=body)
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message))
    number = (out.get("result") or {}).get("number")
    if not number:
        raise ConnectorError(502, "ServiceNow did not return an incident number")
    return {"url": f"{base}{URL_MARK}{quote(number)}", "ref": number, "provider": key}


def check(creds: dict) -> str:
    """Read-only connection test (#93): the user can sign in and read incidents."""
    base = _base(creds)
    try:
        common.request(f"{base}/api/now/table/incident?sysparm_limit=1&sysparm_fields=number", method="GET", headers=_headers(creds))
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message))
    return "Connected: signed in and incidents are readable"


def issue_status(creds: dict, url: str) -> str:
    if not configured(creds) or not owns(url):
        return "unknown"
    try:
        base = _base(creds)
    except ConnectorError:
        return "unknown"
    number = url.split(URL_MARK, 1)[1]
    if not url.startswith(base + "/"):
        return "unknown"           # a ticket on another instance: don't send these credentials there
    try:
        out = common.request(f"{base}/api/now/table/incident?sysparm_query=number%3D{quote(number)}&sysparm_fields=state&sysparm_limit=1",
                             method="GET", headers=_headers(creds))
    except ConnectorError:
        return "unknown"
    rows = out.get("result") or []
    state = str(rows[0].get("state")) if rows else ""
    if not state or state == CANCELED:
        return "unknown"
    return "closed" if state in CLOSED_STATES else "open"
