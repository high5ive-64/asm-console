"""Which hosts' front pages ask people to sign in? Read from the page the tech stage already fetched (#381).

No extra request is made and no sign-in is tried. It is a list, not a finding: a sign-in page is usually meant to be there, so
it must not move a score or start a deadline. A second step (MFA) is noted when the page shows signs of one; that there is
none can't be seen from outside, so nothing may claim it. shortcut: a page drawn by JavaScript shows no field here.

Product markers: the detection rules in projectdiscovery/nuclei-templates v10.5.4 (MIT), http/exposed-panels/, those that
a front page can show. They were not checked against live products.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path

FILE = "tech/sign_in.json"
KINDS = ("remote", "form", "prompt", "provider")
_SCAN = 300_000

VPNS = (                                      # (product, where to look, lower-cased marker)
    ("Palo Alto GlobalProtect", "body", "<title>globalprotect portal</title>"),
    ("Ivanti Connect Secure", "body", "<title>ivanti connect secure</title>"),
    ("Ivanti Connect Secure", "body", "/dana-na/css/ds"),
    ("Citrix Gateway", "body", "<title>citrix gateway</title>"),
    ("Citrix Gateway", "body", "<title>netscaler gateway</title>"),
    ("Citrix Gateway", "body", "<title>netscaler aaa</title>"),
    ("Fortinet SSL VPN", "body", 'top.location="/remote/login"'),
    ("Cisco SSL VPN", "body", "/+cscou+/portal.css"),
    ("Check Point SSL Network Extender", "body", "<title>ssl network extender login</title>"),
    ("SonicWall SSL VPN", "server", "sonicwall ssl"),
    ("OpenVPN", "body", "<title>openvpn connect</title>"),
    ("Pritunl", "body", "<title>pritunl</title>"),
    ("Microsoft Remote Desktop", "body", "<rdp-client-top-view>"),
)
PROVIDERS = (                                 # (identity provider, its sign-in host, or the domain its customers' sign-in hosts are under)
    ("Microsoft Entra ID", "login.microsoftonline.com"), ("Okta", "okta.com"), ("Okta", "oktapreview.com"), ("Google", "accounts.google.com"),
    ("OneLogin", "onelogin.com"), ("Auth0", "auth0.com"), ("Duo", "duosecurity.com"), ("Ping Identity", "pingone.com"), ("Ping Identity", "pingone.eu"),
    ("Amazon Cognito", "amazoncognito.com"),
)
_FIELD = re.compile(r"""<input\b[^<>]{0,1000}?(?<![\w-])type\s{0,9}=\s{0,9}["']?password\b""")
_PROMPT = re.compile(r"(?:^|,)\s*(?:basic|digest|ntlm|negotiate)\b", re.I)
_SECOND_STEP = re.compile(r"\bone-time-code\b|\bwebauthn\b|\bpasskeys?\b")


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError:                        # such as http://[bad
        return ""


def _provider(host: str) -> str | None:
    exact = ("login.microsoftonline.com", "accounts.google.com")           # the others' own site is at the domain itself and www
    return next((name for name, domain in PROVIDERS if (host == domain if domain in exact else host.endswith("." + domain) and host != "www." + domain)), None)


def sign_in_page(host: str, page: dict) -> dict | None:
    """How this answer to the host's front page asks for a sign-in: kind (remote, form, prompt or provider), the product's or
    provider's name, and whether it mentions a one-time code or passkey. Nothing the page says is repeated."""
    headers, status = page.get("headers") or {}, page.get("status") or 0
    if _host(page.get("url") or "") not in ("", host.lower()):      # it moved to another host in the scope: that one is listed if this stage visits it
        return None
    if 300 <= status < 400:
        provider = _provider(_host(headers.get("location", "")))
        return {"kind": "provider", "name": provider, "second_step": False} if provider else None
    if status == 401 and _PROMPT.search(headers.get("www-authenticate", "")):
        return {"kind": "prompt", "name": None, "second_step": False}
    if status != 200:
        return None
    look = {"body": (page.get("body") or "")[:_SCAN].lower(), "server": headers.get("server", "").lower()}
    product = next((name for name, where, marker in VPNS if marker in look[where]), None)
    if not product and not _FIELD.search(look["body"]):
        return None
    return {"kind": "remote" if product else "form", "name": product, "second_step": bool(_SECOND_STEP.search(look["body"]))}


def has_list(run_dir: Path) -> bool:
    """Whether the scan kept a list that can be read: without one, no page says nothing."""
    try:
        return isinstance(json.loads((run_dir / FILE).read_text(encoding="utf-8")), dict)
    except (OSError, ValueError, RecursionError):
        return False


def saved_pages(run_dir: Path) -> list[dict]:
    """The scan's list, remote access first; empty when the stage hasn't run or the file can't be read."""
    try:
        saved = json.loads((run_dir / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return []
    out = [{"host": h, "kind": p["kind"], "name": p.get("name"), "second_step": p["second_step"]} for h, p in (saved.items() if isinstance(saved, dict) else ())
           if isinstance(p, dict) and p.get("kind") in KINDS and isinstance(p.get("name"), str | None) and isinstance(p.get("second_step"), bool)]
    return sorted(out, key=lambda p: (p["kind"] != "remote", p["host"]))
