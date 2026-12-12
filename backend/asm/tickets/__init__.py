"""Outbound ticketing (CTEM Mobilize): one interface, one adapter module per provider.

Open a ticket for a host (body from draft.py, rendered per provider by compose.py), add comments to it, change
its status, and read its open/closed state back. Credentials are operator-set secrets. Adding a provider means
adding a module that satisfies TicketProvider and listing it in PROVIDERS; no dispatch changes.
"""
from __future__ import annotations

from typing import Protocol

from . import github, jira, servicenow
from .common import ConnectorError

__all__ = ["ConnectorError", "TicketProvider", "PROVIDERS", "CRED_KEYS", "load_creds", "get_provider"]


class TicketProvider(Protocol):
    key: str
    cred_keys: tuple[str, ...]
    STATUSES: tuple[str, ...]        # what set_status accepts: open, in_progress (if the provider has it), closed

    def configured(self, creds: dict) -> bool: ...
    def owns(self, url: str) -> bool: ...
    def check(self, creds: dict) -> str:
        """Read-only connection test: a short success message, or ConnectorError with a readable reason."""
        ...
    def create_issue(self, creds: dict, *, title: str, body: str) -> dict:
        """Open a ticket whose body is compose.py Markdown; {url, ref, provider}."""
        ...
    def add_comment(self, creds: dict, url: str, body: str) -> None:
        """Post compose.py Markdown as a comment (a work note on ServiceNow). Never rewrites the description."""
        ...
    def set_status(self, creds: dict, url: str, status: str, note: str = "") -> str:
        """Move the ticket to `status`; 'open' or 'closed' after. ConnectorError when the provider can't."""
        ...
    def issue_status(self, creds: dict, url: str) -> str:
        """'open', 'closed' or 'unknown'. Never raises."""
        ...


# Order matters: it is the auto-detect order when no ticket_provider secret is set.
PROVIDERS: tuple[TicketProvider, ...] = (github, jira, servicenow)  # type: ignore[assignment]
CRED_KEYS = tuple(k for p in PROVIDERS for k in p.cred_keys) + ("ticket_provider",)


def load_creds(store) -> dict:
    return {k: store.get(k) for k in CRED_KEYS}


def get_provider(creds: dict | None = None, *, url: str | None = None) -> TicketProvider | None:
    """By ticket URL when given, else the ticket_provider secret, else the first fully configured provider."""
    if url is not None:
        return next((p for p in PROVIDERS if url and p.owns(url)), None)
    creds = creds or {}
    pref = (creds.get("ticket_provider") or "").strip().lower()
    for p in PROVIDERS:
        if p.key == pref:
            return p
    return next((p for p in PROVIDERS if p.configured(creds)), None)
