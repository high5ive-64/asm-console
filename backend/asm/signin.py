"""Does a host's front page ask people to sign in? Read from the page the tech stage already fetched (#381).

No extra request is made and no sign-in is tried. A second step (MFA) is mentioned when the page shows signs of one; that
there is none can't be seen from outside, so it is never claimed. shortcut: a page drawn by JavaScript shows no field here.

Product markers: the detection rules in projectdiscovery/nuclei-templates v10.5.4 (MIT), http/exposed-panels/, those that
a front page can show. Their titles were not checked against live products.
"""
from __future__ import annotations

import re
import urllib.parse

TOOL = "sign-in-pages"
REMOTE = "Remote access sign-in page: "       # then the product
SIGN_IN = "Sign-in page"
_SCAN = 300_000

VPNS = (                                      # (product, marker in the lower-cased page or its "server: " header)
    ("Palo Alto GlobalProtect", "<title>globalprotect portal</title>"),
    ("Ivanti Connect Secure", "<title>ivanti connect secure</title>"),
    ("Ivanti (Pulse) Connect Secure", "/dana-na/auth/welcome.cgi"),
    ("Citrix Gateway", "<title>citrix gateway</title>"),
    ("NetScaler Gateway", "<title>netscaler gateway</title>"),
    ("NetScaler AAA", "netscaler aaa</title>"),
    ("Fortinet SSL VPN", 'top.location="/remote/login"'),
    ("Cisco SSL VPN", "/+cscou+/portal.css"),
    ("Check Point SSL Network Extender", "<title>ssl network extender login</title>"),
    ("SonicWall SSL VPN", "server: sonicwall ssl"),
    ("OpenVPN", "<title>openvpn connect</title>"),
    ("Pritunl", "<title>pritunl</title>"),
    ("Microsoft Remote Desktop", "<rdp-client-top-view>"),
)
PROVIDERS = (                                 # (identity provider, its host or parent domain)
    ("Microsoft Entra ID", "login.microsoftonline.com"), ("Okta", "okta.com"), ("Okta", "oktapreview.com"), ("Google", "accounts.google.com"),
    ("OneLogin", "onelogin.com"), ("Auth0", "auth0.com"), ("Duo", "duosecurity.com"), ("Ping Identity", "pingone.com"), ("Ping Identity", "pingone.eu"),
    ("Amazon Cognito", "amazoncognito.com"),
)
_FIELD = re.compile(r"""<input\b[^<>]{0,1000}?\btype\s{0,9}=\s{0,9}["']?password\b""")
_PROMPT = re.compile(r"(?:^|,)\s*(?:basic|digest|ntlm|negotiate)\b", re.I)
_SECOND_STEP = re.compile(r"\bone-time-code\b|\bwebauthn\b|\bpasskeys?\b")


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError:                        # such as http://[bad
        return ""


def _provider(host: str) -> str | None:
    return next((name for name, domain in PROVIDERS if host == domain or host.endswith("." + domain)), None)


def sign_in_page(host: str, page: dict) -> tuple[str, str] | None:
    """(title, evidence) if this answer to the host's front page asks for a sign-in. Nothing the page says is repeated."""
    headers, status = page.get("headers") or {}, page.get("status") or 0
    final = _host(page.get("url") or "")
    provider = _provider(_host(headers.get("location", "")) if 300 <= status < 400 else final)
    body = (page.get("body") or "")[:_SCAN].lower()
    title = SIGN_IN
    if provider:
        how = f"The front page sends visitors to {provider} to sign in."
    elif final and final != host.lower():     # another host's page: that host gets its own visit
        return None
    elif status == 401 and _PROMPT.search(headers.get("www-authenticate", "")):
        how = "The front page answers with a browser sign-in prompt."
    elif status == 200:
        text = f"{body}\nserver: {headers.get('server', '').lower()}"
        product = next((name for name, marker in VPNS if marker in text), None)
        if not product and not _FIELD.search(body):
            return None
        title = REMOTE + product if product else SIGN_IN
        how = "The front page carries that product's marker." if product else "The front page has a password field."
    else:
        return None
    step = ("It mentions a one-time code or passkey, so a second step may be in use." if status == 200 and not provider and _SECOND_STEP.search(body)
            else "Whether a second step (MFA) is required can't be seen from outside.")
    return title, f"{how} {step} No sign-in was tried."
