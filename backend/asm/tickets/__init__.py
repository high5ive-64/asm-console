"""Outbound ticketing (CTEM Mobilize): one interface, one adapter module per provider.

Open a ticket from a host's findings and report its open/closed state back. Credentials are
operator-set secrets. Create is a one-way push; status is polled on demand. Adding a provider means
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

    def configured(self, creds: dict) -> bool: ...
    def owns(self, url: str) -> bool: ...
    def check(self, creds: dict) -> str:
        """Read-only connection test: a short success message, or ConnectorError with a readable reason."""
        ...
    def create_issue(self, creds: dict, *, title: str, host: str, summary: str, findings: list[dict], scan_id: str) -> dict: ...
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
