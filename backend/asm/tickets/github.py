"""GitHub Issues adapter. Fixed host (api.github.com), so no SSRF guard is needed."""
from __future__ import annotations

from . import common
from .common import ConnectorError

GITHUB_API = "https://api.github.com"

key = "github"
cred_keys = ("github_token", "github_repo")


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


def create_issue(creds: dict, *, title: str, host: str, summary: str, findings: list[dict], scan_id: str) -> dict:
    token, repo = creds.get("github_token"), creds.get("github_repo")
    if not token or not repo:
        raise ConnectorError(409, "GitHub token and repo are not configured")
    body = "\n".join(common.issue_lines(host, summary, findings, scan_id))
    try:
        out = common.request(f"{GITHUB_API}/repos/{repo}/issues", method="POST", headers=_headers(token), body={"title": title, "body": body})
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message, repo))
    return {"url": out.get("html_url"), "ref": str(out.get("number")), "provider": key}


def check(creds: dict) -> str:
    """Read-only connection test (#93): the token can see the repo."""
    repo = creds.get("github_repo") or ""
    try:
        out = common.request(f"{GITHUB_API}/repos/{repo}", method="GET", headers=_headers(creds.get("github_token") or ""))
    except ConnectorError as e:
        raise ConnectorError(502, _friendly(e.message, repo))
    return f"Connected: {out.get('full_name') or repo} is reachable"


def issue_status(creds: dict, url: str) -> str:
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
        out = common.request(f"{GITHUB_API}/repos/{repo}/issues/{num}", method="GET", headers=_headers(token))
    except ConnectorError:
        return "unknown"
    return "closed" if out.get("state") == "closed" else "open"
