"""Encrypted API-key storage (AES-256-GCM). Values are write-only from the API's point of view."""
from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .db import DB, now

# Tool keys the app knows about. AI provider keys use the prefix "ai:".
# tier: "free" (free account key), "freemium" (free tier, paid tiers add more), "paid" (needs a paid plan)
SECRET_INFO: dict[str, dict] = {
    "shodan": {"label": "Shodan", "tier": "freemium", "group": "intel",
               "note": "Free key: host lookups (banners, versions, CVEs). Search needs the one-time $49 membership (paid).",
               "signup": "https://account.shodan.io/register"},
    "leakix": {"label": "LeakIX", "tier": "free", "group": "intel",
               "note": "Free key: ~50 searches a day. Exposed services and data leaks seen on your domains, and subdomains for discovery.",
               "signup": "https://leakix.net/auth/register"},
    "netlas": {"label": "Netlas", "tier": "freemium", "group": "intel",
               "note": "Free key: 50 requests a day, used sparingly (5 per scan by default). Paid plans from ~$49/month raise the quota.",
               "signup": "https://app.netlas.io/registration/"},
    "censys": {"label": "Censys (personal access token)", "tier": "freemium", "group": "intel",
               "note": "Free account: open ports and software seen on up to 5 of your public IPs per scan. Uses one credit per lookup.",
               "signup": "https://platform.censys.io/"},
    "nvd": {"label": "NVD API key (NIST)", "tier": "free", "group": "intel",
            "note": "Optional. Raises the NVD CVE-enrichment rate limit (CVSS, CWE, affected versions) from ~5 to ~50 "
                    "requests/30s. CVE enrichment works without a key, just slower on the first scan.",
            "signup": "https://nvd.nist.gov/developers/request-an-api-key"},
    "urlscan": {"label": "urlscan.io", "tier": "free", "group": "intel",
                "note": "Free key: ~1,000 searches a day. Search only; Outsider ASM never submits scans. Works without a key at a lower rate.",
                "signup": "https://urlscan.io/user/signup"},
    "hibp": {"label": "Have I Been Pwned", "tier": "paid", "group": "intel",
             "note": "Breach exposure for your domains (domain must be verified on HIBP). Paid subscription.",
             "signup": "https://haveibeenpwned.com/API/Key"},
    "xposedornot": {"label": "XposedOrNot (domain key)", "tier": "free", "group": "intel",
                    "note": "Free per-domain breach exposure (verify the domain on XposedOrNot to get a key). "
                            "Known-breach lookups per domain work without any key.",
                    "signup": "https://xposedornot.com/data-breaches-dashboard"},
    "opensquat": {"label": "openSquat premium", "tier": "paid", "group": "intel",
                  "note": "Optional premium feed/API key. The free community feed is used without it.",
                  "signup": "https://opensquat.com"},
    "securitytrails": {"label": "SecurityTrails", "tier": "freemium", "group": "discovery",
                       "note": "Historical DNS for subdomain discovery."},
    "virustotal": {"label": "VirusTotal", "tier": "free", "group": "discovery", "note": "Passive DNS for subdomain discovery."},
    "chaos": {"label": "Chaos (ProjectDiscovery)", "tier": "free", "group": "discovery",
              "note": "ProjectDiscovery's public subdomain dataset."},
    "github": {"label": "GitHub personal access token (read-only)", "tier": "free", "group": "discovery",
               "note": "Finds your organisation's public code repositories and leaked references."},
    "dnsdumpster": {"label": "DNSDumpster", "tier": "freemium", "group": "discovery",
                    "note": "Free account: 50 requests a day. DNS records for subdomain discovery.",
                    "signup": "https://dnsdumpster.com/my-account/"},
    "fullhunt": {"label": "FullHunt", "tier": "freemium", "group": "discovery",
                 "note": "Subdomain discovery. The free plan is 10 credits a month, for evaluation use only.",
                 "signup": "https://fullhunt.io/pricing/console/"},
    "whoisxml": {"label": "WhoisXML (reverse WHOIS)", "tier": "paid", "group": "discovery",
                 "note": "Reverse WHOIS for the related-domains source."},
    # cloud_aws and cloud_azure are stored as their parts joined with ':' (the Settings page has a field per part)
    # Read-only cloud credentials for cloudlist (and dnsReaper's Cloudflare zone check). Optional: you can upload
    # cloudlist output instead and store nothing here.
    "cloud_aws": {"label": "AWS", "tier": "free", "group": "cloud",
                  "note": "Read-only IAM user (e.g. ViewOnlyAccess / SecurityAudit)."},
    "cloud_gcp": {"label": "Google Cloud (service account JSON)", "tier": "free", "group": "cloud",
                  "note": "Service-account JSON with Cloud Asset Viewer: paste the whole file."},
    "cloud_azure": {"label": "Azure", "tier": "free", "group": "cloud",
                    "note": "App registration with the Reader role on the subscription."},
    "cloud_cloudflare": {"label": "Cloudflare (API token)", "tier": "free", "group": "cloud",
                         "note": "Token with Zone:Read and DNS:Read. Also lets dnsReaper check every record in your zones."},
    "cloud_do": {"label": "DigitalOcean (read token)", "tier": "free", "group": "cloud", "note": "Read-only personal access token."},
    "notify_webhook": {"label": "Notification webhook (Slack / Teams / generic)", "tier": "free", "group": "notify",
                       "note": "POST a JSON summary here when a scan finishes with new exposure (new high/critical findings, new live hosts, newly opened ports, or a worse overall status). A first scan is sent only when it finds something (a status worse than GREEN, or high/critical findings); improvements are never sent. Slack/Teams incoming webhooks accept it as-is."},
    "notify_events_webhook": {"label": "Events webhook (new critical findings, JSON)", "tier": "free", "group": "notify",
                              "note": "POST one JSON event per new critical finding when a scan finishes (type finding.critical.new, schema in the README), for a SIEM, SOAR or automation. Separate from the summary webhook above; at most 20 events per scan."},
    "github_token": {"label": "GitHub token (Issues)", "tier": "free", "group": "ticketing",
                     "note": "Token with permission to create issues in the target repo. Used by 'Create ticket' on a host to open a GitHub issue summarising its findings.",
                     "signup": "https://github.com/settings/tokens"},
    "github_repo": {"label": "GitHub repo for issues (owner/repo)", "tier": "free", "group": "ticketing",
                    "note": "Target repository that created issues are opened in, e.g. your-org/security-findings."},
    "jira_base_url": {"label": "Jira base URL", "tier": "free", "group": "ticketing",
                      "note": "Your Jira site, e.g. https://your-org.atlassian.net"},
    "jira_email": {"label": "Jira account email", "tier": "free", "group": "ticketing",
                   "note": "The email of the account the API token belongs to."},
    "jira_token": {"label": "Jira API token", "tier": "free", "group": "ticketing",
                   "note": "API token for the account above; used with it as Basic auth to create issues.",
                   "signup": "https://id.atlassian.com/manage-profile/security/api-tokens"},
    "jira_project": {"label": "Jira project key", "tier": "free", "group": "ticketing",
                     "note": "Project that issues are created in, e.g. SEC."},
    "jira_issue_type": {"label": "Jira issue type", "tier": "free", "group": "ticketing",
                        "note": "Issue type to create, matching your project (e.g. Task, Bug, Story). Defaults to Task if blank."},
    "servicenow_instance": {"label": "ServiceNow instance URL", "tier": "paid", "group": "ticketing",
                            "note": "Your instance, e.g. https://your-org.service-now.com (https only). 'Create ticket' opens an incident through the Table API."},
    "servicenow_user": {"label": "ServiceNow user", "tier": "paid", "group": "ticketing",
                        "note": "An integration user that can create and read incidents (e.g. the itil role)."},
    "servicenow_password": {"label": "ServiceNow password", "tier": "paid", "group": "ticketing",
                            "note": "The user's password; sent as Basic auth over https."},
    "servicenow_assignment_group": {"label": "ServiceNow assignment group (optional)", "tier": "paid", "group": "ticketing",
                                    "note": "Group name or sys_id that new incidents are assigned to. Leave blank for your instance's default."},
    "ticket_provider": {"label": "Preferred ticket provider (github / jira / servicenow)", "tier": "free", "group": "ticketing",
                        "note": "Which provider 'Create ticket' uses. Leave blank to auto-pick the one you've configured."},
}
# Integration settings that aren't secrets (#93): the UI shows them as plain fields and /api/secrets returns
# their saved value. Everything else is a secret: masked, write-only, never echoed. All are stored encrypted.
FIELD_KIND: dict[str, str] = {
    "github_repo": "text", "jira_base_url": "url", "jira_email": "text", "jira_project": "text", "jira_issue_type": "text",
    "servicenow_instance": "url", "servicenow_user": "text", "servicenow_assignment_group": "text", "ticket_provider": "choice",
}
CHOICES: dict[str, tuple[str, ...]] = {"ticket_provider": ("github", "jira", "servicenow")}
# Shape checks for settings that end up in a request URL, so a typo fails on save, not as a 500 later (#93).
URL_NAMES = {n for n, k in FIELD_KIND.items() if k == "url"} | {"notify_webhook", "notify_events_webhook"}
FORMATS: dict[str, tuple[re.Pattern, str]] = {
    "github_repo": (re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"), "owner/repo, e.g. your-org/security-findings"),
    "jira_project": (re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,49}$"), "a project key, e.g. SEC"),
}
TOOL_SECRETS: dict[str, str] = {k: v["label"] for k, v in SECRET_INFO.items()}
NAME_RE = re.compile(r"^(?:[a-z0-9_]{2,32}|ai:[a-z0-9_-]{2,40})$")
MAX_SECRET_LEN = 4096


class SecretError(ValueError):
    pass


def load_or_create_master_key(path: Path) -> bytes:
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise SecretError(f"Master key at {path} is not 32 bytes")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


def valid_name(name: str) -> bool:
    return bool(NAME_RE.match(name)) and (name.startswith("ai:") or name in TOOL_SECRETS)


class SecretStore:
    def __init__(self, db: DB, key: bytes):
        self.db = db
        self.aes = AESGCM(key)

    def set(self, name: str, value: str) -> None:
        if not valid_name(name):
            raise SecretError("unknown secret name")
        value = value.strip()
        if not value or len(value) > MAX_SECRET_LEN or any(c in value for c in "\r\n\x00"):
            raise SecretError("invalid secret value")
        if name in CHOICES and value not in CHOICES[name]:
            raise SecretError(f"{name} must be one of: {', '.join(CHOICES[name])}")
        if name in URL_NAMES:
            try:
                parts = urlsplit(value)
                ok = parts.scheme in ("http", "https") and bool(parts.hostname)
            except ValueError:   # e.g. an unclosed [ipv6 bracket
                ok = False
            if not ok:
                raise SecretError(f"{TOOL_SECRETS[name]} must be a full http(s):// address")   # the value itself is never echoed
        if name in FORMATS and (not FORMATS[name][0].match(value) or ".." in value):   # ".." would walk to another API path
            raise SecretError(f"{TOOL_SECRETS[name]} must be {FORMATS[name][1]}")
        nonce = os.urandom(12)
        ct = self.aes.encrypt(nonce, value.encode(), name.encode())  # name bound as associated data
        self.db.run(
            "INSERT INTO secrets (name, ciphertext, nonce, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET ciphertext = excluded.ciphertext, nonce = excluded.nonce, "
            "updated_at = excluded.updated_at",
            name, ct, nonce, now(),
        )

    def get(self, name: str) -> str | None:
        """Decrypt for internal use only (passing to a tool). Never return this from the API."""
        row = self.db.one("SELECT ciphertext, nonce FROM secrets WHERE name = ?", name)
        if not row:
            return None
        return self.aes.decrypt(row["nonce"], row["ciphertext"], name.encode()).decode()

    def delete(self, name: str) -> bool:
        return self.db.run("DELETE FROM secrets WHERE name = ?", name).rowcount > 0

    def status(self) -> list[dict]:
        rows = {r["name"]: r["updated_at"] for r in self.db.all("SELECT name, updated_at FROM secrets")}
        out = [
            {"name": n, "label": i["label"], "tier": i["tier"], "group": i["group"], "note": i["note"],
             "signup": i.get("signup"), "set": n in rows, "updated_at": rows.get(n),
             "kind": FIELD_KIND.get(n, "secret"), "choices": CHOICES.get(n)}
            for n, i in SECRET_INFO.items()
        ]
        for s in out:
            if s["set"] and s["kind"] != "secret":
                s["value"] = self.get(s["name"])   # not a secret: shown back so it can be read and edited
        out += [{"name": n, "label": n, "set": True, "updated_at": u} for n, u in rows.items() if n.startswith("ai:")]
        return out

    def all_values(self) -> list[str]:
        """Every stored value, used only to mask secrets out of logs."""
        return [v for v in (self.get(r["name"]) for r in self.db.all("SELECT name FROM secrets")) if v]


def mask(text: str, values: list[str]) -> str:
    for v in sorted(values, key=len, reverse=True):
        if len(v) >= 6:
            text = text.replace(v, "****")
    return text
