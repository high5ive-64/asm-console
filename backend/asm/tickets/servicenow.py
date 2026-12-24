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
from .compose import LIMITS, fit, to_text

key = "servicenow"
cred_keys = ("servicenow_instance", "servicenow_user", "servicenow_password", "servicenow_assignment_group")

# Incident state codes from the base system: 6 Resolved and 7 Closed are done; 8 Canceled is not a fix, so it
# reports "unknown" (no auto-resolve, and no reopen either); 1-3 New / In Progress / On Hold are open.
CLOSED_STATES = {"6", "7"}
CANCELED = "8"
URL_MARK = "/incident.do?sysparm_query=number="
STATUSES = ("open", "in_progress", "closed")
# Resolving needs a close code and notes. The Table API takes the value as given; "Solution provided" is the
# base-system code on current releases (older instances listed "Solved (Permanently)").
CLOSE_CODE = "Solution provided"
MORE = "(Continued in the work notes: the description field holds 4,000 characters.)"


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


def create_issue(creds: dict, *, title: str, body: str) -> dict:
    """`body` is the ticket Markdown, sent as plain text. ServiceNow's description holds 4,000 characters, so a
    longer body is cut there and the whole of it goes on as the first work note."""
    if not configured(creds):
        raise ConnectorError(409, "ServiceNow instance URL, user and password are not all configured")
    base = _base(creds)
    text = to_text(body)
    desc = fit(text, LIMITS[key], MORE)
    rec = {"short_description": title[:160], "description": desc}
    if desc != text:
        rec["work_notes"] = text
    group = (creds.get("servicenow_assignment_group") or "").strip()
    if group:
        rec["assignment_group"] = group
    try:
        out = common.request(f"{base}/api/now/table/incident", method="POST", headers=_headers(creds), body=rec)
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message)) from e
    number = (out.get("result") or {}).get("number")
    if not number:
        raise ConnectorError(502, "ServiceNow did not return an incident number")
    return {"url": f"{base}{URL_MARK}{quote(number)}", "ref": number, "provider": key}


def _sys_id(creds: dict, url: str) -> tuple[str, str]:
    """(instance, sys_id) of the incident a ticket URL names, refusing a URL on any other instance."""
    if not configured(creds):
        raise ConnectorError(409, "ServiceNow instance URL, user and password are not all configured")
    base = _base(creds)
    if not owns(url) or not url.startswith(base + "/"):
        raise ConnectorError(422, "that ticket isn't on the configured ServiceNow instance")
    number = url.split(URL_MARK, 1)[1]
    try:
        out = common.request(f"{base}/api/now/table/incident?sysparm_query=number%3D{quote(number)}&sysparm_fields=sys_id&sysparm_limit=1",
                             method="GET", headers=_headers(creds))
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message)) from e
    rows = out.get("result") or []
    if not rows or not rows[0].get("sys_id"):
        raise ConnectorError(404, f"ServiceNow incident {number} not found")
    return base, str(rows[0]["sys_id"])


def _update(creds: dict, url: str, fields: dict) -> dict:
    base, sys_id = _sys_id(creds, url)
    try:
        out = common.request(f"{base}/api/now/table/incident/{quote(sys_id)}", method="PATCH", headers=_headers(creds), body=fields)
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message)) from e
    return out.get("result") or {}


def add_comment(creds: dict, url: str, body: str) -> None:
    """A work note: the incident's internal journal, for the people working it."""
    _update(creds, url, {"work_notes": to_text(body)})


def set_status(creds: dict, url: str, status: str, note: str = "") -> str:
    """Resolve (state 6, with a close code and notes) or set In Progress (state 2, which is also how an incident is
    reopened). A note goes into the close notes when resolving, else into the work notes."""
    if status not in STATUSES:
        raise ConnectorError(422, f"unknown status: {status}")
    text = to_text(note) if note.strip() else ""
    if status == "closed":
        fields = {"state": "6", "close_code": CLOSE_CODE, "close_notes": text or "Resolved from Outsider ASM."}
    else:
        fields = {"state": "2", **({"work_notes": text} if text else {})}
    out = _update(creds, url, fields)
    return "closed" if str(out.get("state", fields["state"])) in CLOSED_STATES else "open"


CMDB_TABLE = "cmdb_ci"
# busines_criticality is ServiceNow's own (misspelt) field; business_criticality covers instances that added the other
CMDB_FIELDS = ("name", "fqdn", "ip_address", "owned_by", "support_group", "busines_criticality", "business_criticality")
CMDB_BATCH = 50                       # names or IPs per query, to keep the URL short
CMDB_MAX = 5000                       # records in one sync


def _display(v) -> str | None:
    """A field's display value: plain with sysparm_exclude_reference_link, a {display_value} object without it."""
    if isinstance(v, dict):
        v = v.get("display_value") or v.get("value")
    return v.strip() if isinstance(v, str) and v.strip() else None


def cmdb_records(creds: dict, names: list[str], ips: list[str]) -> list[dict]:
    """Read-only CMDB lookup (#36): the configuration items whose FQDN, name or IP is one of ours, with their
    owner, support group and business criticality as display values. GET only; nothing is written."""
    if not configured(creds):
        raise ConnectorError(409, "ServiceNow instance URL, user and password are not all configured")
    base = _base(creds)
    queries = [f"fqdnIN{','.join(b)}^ORnameIN{','.join(b)}" for b in _batches(sorted(set(names)))]
    queries += [f"ip_addressIN{','.join(b)}" for b in _batches(sorted(set(ips)))]
    out: list[dict] = []
    for q in queries:
        url = (f"{base}/api/now/table/{CMDB_TABLE}?sysparm_query={quote(q, safe='')}&sysparm_fields={','.join(CMDB_FIELDS)}"
               f"&sysparm_display_value=true&sysparm_exclude_reference_link=true&sysparm_limit={CMDB_MAX}")
        try:
            res = common.request(url, method="GET", headers=_headers(creds))
        except ConnectorError as e:
            raise ConnectorError(502, _cmdb_friendly(e.message)) from e
        for r in res.get("result") or []:
            if isinstance(r, dict):
                out.append({"name": _display(r.get("name")), "fqdn": _display(r.get("fqdn")), "ip": _display(r.get("ip_address")),
                            "owner": _display(r.get("owned_by")), "team": _display(r.get("support_group")),
                            "criticality": _display(r.get("busines_criticality")) or _display(r.get("business_criticality"))})
        if len(out) >= CMDB_MAX:
            break
    return out[:CMDB_MAX]


REL_TABLE = "cmdb_rel_ci"


def cmdb_relations(creds: dict, names: list[str]) -> list[dict]:
    """Read-only lookup of the relationships (cmdb_rel_ci) where one of these configuration items is the parent or the
    child: {parent, child, type} as display values, type being "Depends on::Used by" style. GET only; nothing is written."""
    if not configured(creds):
        raise ConnectorError(409, "ServiceNow instance URL, user and password are not all configured")
    base = _base(creds)
    out: list[dict] = []
    for b in _batches(sorted(set(names))):
        q = f"parent.nameIN{','.join(b)}^ORchild.nameIN{','.join(b)}"
        url = (f"{base}/api/now/table/{REL_TABLE}?sysparm_query={quote(q, safe='')}&sysparm_fields=parent,child,type"
               f"&sysparm_display_value=true&sysparm_exclude_reference_link=true&sysparm_limit={CMDB_MAX}")
        try:
            res = common.request(url, method="GET", headers=_headers(creds))
        except ConnectorError as e:
            if e.message.startswith(("401", "403")):
                raise ConnectorError(502, f"ServiceNow refused the relationships read (the account needs read access to {REL_TABLE})") from e
            raise ConnectorError(502, f"ServiceNow error {e.message}") from e
        for r in res.get("result") or []:
            if isinstance(r, dict):
                out.append({"parent": _display(r.get("parent")), "child": _display(r.get("child")), "type": _display(r.get("type"))})
        if len(out) >= CMDB_MAX:
            break
    return [r for r in out if r["parent"] and r["child"]][:CMDB_MAX]


def _batches(items: list[str]) -> list[list[str]]:
    # a comma would split one value into two in an IN list; hostnames and IPs never contain one
    items = [i for i in items if i and "," not in i and "^" not in i]
    return [items[i:i + CMDB_BATCH] for i in range(0, len(items), CMDB_BATCH)]


def _cmdb_friendly(msg: str) -> str:
    if msg.startswith(("401", "403")):
        return "ServiceNow refused the CMDB read (the account needs read access to cmdb_ci)"
    return f"ServiceNow error {msg}"


def check(creds: dict) -> str:
    """Read-only connection test (#93): the user can sign in and read incidents."""
    base = _base(creds)
    try:
        common.request(f"{base}/api/now/table/incident?sysparm_limit=1&sysparm_fields=number", method="GET", headers=_headers(creds))
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message)) from e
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
