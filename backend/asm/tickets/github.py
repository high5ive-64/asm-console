"""GitHub Issues adapter. Fixed host (api.github.com), so no SSRF guard is needed.

Create, comment and close/reopen write to the issue; status is read. The token needs issues read and write on the repo.
"""
from __future__ import annotations

from . import common
from .common import ConnectorError
from .compose import LIMITS, fit

GITHUB_API = "https://api.github.com"

key = "github"
cred_keys = ("github_token", "github_repo")
STATUSES = ("open", "closed")         # GitHub issues have no in-progress state
MORE = "(Cut to fit GitHub's size limit: the full detail is in Outsider ASM.)"


def configured(creds: dict) -> bool:
    return bool(creds.get("github_token") and creds.get("github_repo"))


def owns(url: str) -> bool:
    return "github.com/" in url and "/issues/" in url


def _headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "outsider-asm",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _friendly(msg: str, repo: str) -> str:
    if msg.startswith(("401", "403")):
        return "GitHub rejected the token (needs permission to create issues in the repo)"
    if msg.startswith("404"):
        return f"GitHub repo not found or no access: {repo}"
    return f"GitHub error {msg}"


def create_issue(creds: dict, *, title: str, body: str) -> dict:
    """`body` is the ticket Markdown (compose.py's subset), which GitHub renders as is."""
    token, repo = creds.get("github_token"), creds.get("github_repo")
    if not token or not repo:
        raise ConnectorError(409, "GitHub token and repo are not configured")
    try:
        out = common.request(f"{GITHUB_API}/repos/{repo}/issues", method="POST", headers=_headers(token),
                             body={"title": title, "body": fit(body, LIMITS[key], MORE)})
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message, repo)) from e
    return {"url": out.get("html_url"), "ref": str(out.get("number")), "provider": key}


def _issue(url: str) -> tuple[str, str] | None:
    """(owner/repo, number) from https://github.com/<owner>/<repo>/issues/<n>."""
    try:
        repo, num = url.split("github.com/", 1)[1].split("/issues/")
    except (IndexError, ValueError):
        return None
    return (repo, num) if num.isdigit() else None


def _writable(creds: dict, url: str) -> tuple[str, str, str]:
    token, it = creds.get("github_token"), _issue(url)
    if not token:
        raise ConnectorError(409, "GitHub token is not configured")
    if not it:
        raise ConnectorError(422, f"not a GitHub issue address: {url}")
    return token, it[0], it[1]


def add_comment(creds: dict, url: str, body: str) -> None:
    token, repo, num = _writable(creds, url)
    try:
        common.request(f"{GITHUB_API}/repos/{repo}/issues/{num}/comments", method="POST", headers=_headers(token),
                       body={"body": fit(body, LIMITS[key], MORE)})
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message, repo)) from e


def set_status(creds: dict, url: str, status: str, note: str = "") -> str:
    """Close (completed) or reopen the issue; a note goes on as a comment first. Returns 'open' or 'closed'."""
    if status not in STATUSES:
        raise ConnectorError(422, "GitHub issues can only be open or closed")
    token, repo, num = _writable(creds, url)
    if note.strip():
        add_comment(creds, url, note)
    body = {"state": "closed", "state_reason": "completed"} if status == "closed" else {"state": "open", "state_reason": "reopened"}
    try:
        out = common.request(f"{GITHUB_API}/repos/{repo}/issues/{num}", method="PATCH", headers=_headers(token), body=body)
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message, repo)) from e
    return "closed" if out.get("state") == "closed" else "open"


def check(creds: dict) -> str:
    """Read-only connection test (#93): the token can see the repo."""
    repo = creds.get("github_repo") or ""
    try:
        out = common.request(f"{GITHUB_API}/repos/{repo}", method="GET", headers=_headers(creds.get("github_token") or ""))
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message, repo)) from e
    return f"Connected: {out.get('full_name') or repo} is reachable"


def issue_status(creds: dict, url: str) -> str:
    token, it = creds.get("github_token"), _issue(url)
    if not token or not it:
        return "unknown"
    try:
        out = common.request(f"{GITHUB_API}/repos/{it[0]}/issues/{it[1]}", method="GET", headers=_headers(token))
    except ConnectorError:
        return "unknown"
    return "closed" if out.get("state") == "closed" else "open"
