"""Validated, non-secret application settings with defaults."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .risk import DEFAULT_WEIGHTS

DEFAULT_THIRD_PARTY = [
    "cloudflare.com", "cloudflare.net", "cloudflaressl.com", "cloudflare-dns.com", "incapsula.com", "impervadns.net",
    "sucuri.net", "edgecastcdn.net", "b-cdn.net", "kxcdn.com", "stackpathdns.com", "azurefd.net", "msedge.net", "akamai.net", "akamaiedge.net", "akamaihd.net", "edgekey.net",
    "fastly.net", "cloudfront.net", "amazonaws.com", "azureedge.net", "azurewebsites.net",
    "trafficmanager.net", "googleusercontent.com", "googlehosted.com", "ghs.googlehosted.com",
    "herokuapp.com", "herokudns.com", "github.io", "netlify.app", "vercel.app", "vercel-dns.com",
    "shopify.com", "myshopify.com", "hubspot.net", "hs-sites.com", "wpengine.com", "zendesk.com",
    "freshdesk.com", "salesforce.com", "force.com", "squarespace.com", "wixdns.net", "webflow.io",
    "pantheonsite.io", "statuspage.io", "atlassian.net", "outlook.com", "office365.com",
    "google.com", "googlemail.com", "mailgun.org", "sendgrid.net", "mandrillapp.com",
    "domaincontrol.com", "googledomains.com", "nsone.net", "dynect.net", "ultradns.com", "ultradns.net",
    "ultradns.org", "ultradns.biz", "akam.net", "dnsmadeeasy.com", "cloudns.net", "registrar-servers.com",
    "name-services.com", "worldnic.com", "gandi.net", "ovh.net", "hetzner.com", "digitalocean.com",
    "linode.com", "vultr.com", "mimecast.com", "pphosted.com", "ppe-hosted.com", "messagelabs.com",
    "barracudanetworks.com", "zoho.com", "zoho.eu", "protonmail.ch", "amazonses.com", "sparkpostmail.com",
    "mailchimp.com", "mcsv.net", "mailjet.com", "postmarkapp.com", "spf.protection.outlook.com",
]


DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; Outsider-ASM)"
OLD_DEFAULT_USER_AGENTS = {"Mozilla/5.0 (compatible; ASM-Console)"}


DEFAULT_TIMEOUTS = {
    "discovery": 90, "bbot_light": 90, "zap": 240, "tls": 30, "ports": 30,
    "email": 10, "gau": 30, "lookalikes": 30, "hibp": 10, "cloud": 15, "consolidate": 10,
    "cdn": 5, "takeover": 30, "tls_deep": 60, "cloudlist": 15, "intel": 20, "feeds": 10, "squat": 20,
    "urlscan": 10, "spiderfoot": 120, "tech": 20, "dns": 15, "port_check": 30, "agent_probe": 15, "service_auth": 10, "screenshots": 90, "reenrich": 60,
}


# remediation targets per severity, in days from first seen (#28); info findings have no target
DEFAULT_SLA = {"critical": 7, "high": 30, "medium": 90, "low": 180}
DEFAULT_PRIORITY_SLA = {"P1": 7, "P2": 14, "P3": 30, "P4": 90}   # days to remediate a host by Work priority (#205)


# risk-score weights (#30): every table value in risk.py, defaults from risk.DEFAULT_WEIGHTS
_W = DEFAULT_WEIGHTS


def _pts(table: str, key: str):
    return Field(_W[table][key], ge=0, le=100)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SeverityPoints(_Strict):
    critical: int = _pts("severity", "critical")
    high: int = _pts("severity", "high")
    medium: int = _pts("severity", "medium")
    low: int = _pts("severity", "low")
    info: int = _pts("severity", "info")


class ExploitPoints(_Strict):
    act_now: int = _pts("exploit", "act_now")
    verify: int = _pts("exploit", "verify")


class ExposurePoints(_Strict):
    takeover: int = _pts("exposure", "takeover")
    risky_port: int = _pts("exposure", "risky_port")
    agent: int = _pts("exposure", "agent")
    live: int = _pts("exposure", "live")
    no_tls: int = _pts("exposure", "no_tls")
    cap: int = _pts("exposure", "cap")


class CriticalityFactors(_Strict):
    crown_jewel: float = Field(_W["criticality"]["crown_jewel"], ge=0, le=2)
    low: float = Field(_W["criticality"]["low"], ge=0, le=2)

    @field_validator("crown_jewel", "low")
    @classmethod
    def one_decimal(cls, v: float) -> float:
        return round(v, 1)   # the UI steps by 0.1; rounding avoids float noise like 1.2999999


class AgeWeight(_Strict):
    days: int = Field(_W["age"]["days"], ge=1, le=3650)
    points: int = _pts("age", "points")


class RiskWeights(_Strict):
    severity: SeverityPoints = Field(default_factory=SeverityPoints)
    exploit: ExploitPoints = Field(default_factory=ExploitPoints)
    exposure: ExposurePoints = Field(default_factory=ExposurePoints)
    criticality: CriticalityFactors = Field(default_factory=CriticalityFactors)
    age: AgeWeight = Field(default_factory=AgeWeight)

    @model_validator(mode="after")
    def documented_order(self) -> RiskWeights:
        """Keep the documented order: a worse severity, verdict or criticality never counts for less (equal is fine)."""
        s = self.severity
        if s.critical + self.exposure.live < 25:   # 25: the medium band's lower edge (risk._band)
            raise ValueError("critical severity points plus live-host points must be at least 25, "
                             "so a critical finding on a live host never reads as low")
        for hi, lo in (("critical", "high"), ("high", "medium"), ("medium", "low"), ("low", "info")):
            if getattr(s, hi) < getattr(s, lo):
                raise ValueError(f"{hi} severity points must be at least {lo}'s")
        if self.exploit.act_now < self.exploit.verify:
            raise ValueError("act-now points must be at least verify's")
        if self.criticality.crown_jewel < 1.0:
            raise ValueError("the crown-jewel factor must be at least 1.0 (a standard asset)")
        if self.criticality.low > 1.0:
            raise ValueError("the low-value factor must be at most 1.0 (a standard asset)")
        return self


class Settings(BaseModel):
    user_agent: str = Field(DEFAULT_USER_AGENT, min_length=8, max_length=300)
    company_name: str = Field("", max_length=120)
    tlsx_concurrency: int = Field(25, ge=1, le=50)
    zap_spider_minutes: int = Field(3, ge=1, le=30)
    zap_ajax_minutes: int = Field(3, ge=1, le=30)
    zap_ajax_hosts: str = Field("spa", pattern=r"^(spa|all|none)$")   # spa: AJAX-crawl JS SPA hosts only; all: every host; none: never
    shodan_lookups: bool = True
    spiderfoot_url: str = Field("http://spiderfoot:5001", max_length=200, pattern=r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?/?$")
    stage_timeout_minutes: dict[str, int] = Field(default_factory=lambda: dict(DEFAULT_TIMEOUTS))
    third_party_providers: list[str] = Field(default_factory=lambda: list(DEFAULT_THIRD_PARTY))
    large_scope_warning: int = Field(500, ge=10, le=100000)
    sla_days: dict[str, int] = Field(default_factory=lambda: dict(DEFAULT_SLA))
    priority_sla_days: dict[str, int] = Field(default_factory=lambda: dict(DEFAULT_PRIORITY_SLA))
    risk_weights: RiskWeights = Field(default_factory=RiskWeights)

    @field_validator("user_agent", "company_name")
    @classmethod
    def no_control_chars(cls, v: str) -> str:
        if any(ord(c) < 32 for c in v):
            raise ValueError("control characters are not allowed")
        return v.strip()

    @field_validator("stage_timeout_minutes")
    @classmethod
    def sane_timeouts(cls, v: dict[str, int]) -> dict[str, int]:
        v = {**DEFAULT_TIMEOUTS, **v}   # stages added in later versions get their default
        for k, m in v.items():
            if not 1 <= int(m) <= 1440:
                raise ValueError(f"timeout for {k} must be 1-1440 minutes")
        return v

    @field_validator("sla_days")
    @classmethod
    def sane_sla(cls, v: dict[str, int]) -> dict[str, int]:
        unknown = set(v) - set(DEFAULT_SLA)
        if unknown:
            raise ValueError(f"unknown severity: {', '.join(sorted(unknown))}")
        v = {**DEFAULT_SLA, **v}
        for k, d in v.items():
            if not 1 <= int(d) <= 3650:
                raise ValueError(f"SLA for {k} must be 1-3650 days")
        return v

    @field_validator("priority_sla_days")
    @classmethod
    def sane_priority_sla(cls, v: dict[str, int]) -> dict[str, int]:
        unknown = set(v) - set(DEFAULT_PRIORITY_SLA)
        if unknown:
            raise ValueError(f"unknown priority: {', '.join(sorted(unknown))}")
        v = {**DEFAULT_PRIORITY_SLA, **v}
        for k, d in v.items():
            if not 1 <= int(d) <= 3650:
                raise ValueError(f"SLA for {k} must be 1-3650 days")
        return v

    @field_validator("third_party_providers")
    @classmethod
    def clean_providers(cls, v: list[str]) -> list[str]:
        out = sorted({p.strip().lower().rstrip(".") for p in v if p.strip()})
        if len(out) > 2000:
            raise ValueError("too many provider domains")
        return out
