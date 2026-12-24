"""Redaction: replace host names, IPs and emails with stable pseudonyms (asset-01, ip-07, email-03).

One module for every output that leaves the operator's hands: the redacted report and share pack, AI
input, the AI export, and the public demo snapshot. Each picks a policy.

Two layers:
  text(s)   regex pass over a field: every email, IPv4/IPv6 and host name it finds (except standards
            reference domains such as nvd.nist.gov, so mapped links keep working)
  seal(s)   exact-value sweep over a finished document: every value the redactor knows is sensitive
            (the scan's root domain, its asset hosts and IPs, and everything already pseudonymised)
            is replaced wherever it appears. Safe on Typst/Markdown/JSON source, and it catches any
            field a section forgot to pass through text().

The scan's root domain is always asset-01. restore(s) maps pseudonyms back, so AI output generated from
redacted input can be stored with real names.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from collections.abc import Iterable

REFERENCE_DOMAINS = {"mitre.org", "nist.gov", "owasp.org", "first.org", "cisa.gov", "ietf.org",
                     "mozilla.org", "m3aawg.org", "apwg.org", "csf.tools"}

EMAIL_RE = re.compile(r"[a-z0-9._%+\-]+@(?:[a-z0-9\-]+\.)+[a-z]{2,}", re.I)
IP4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
IP6_RE = re.compile(r"(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}", re.I)
HOST_RE = re.compile(r"\b(?:[a-z0-9_-]+\.)+[a-z]{2,}\b", re.I)
PSEUDO_RE = re.compile(r"\b(?:asset|ip|email)-\d{2,}\b")


@dataclass(frozen=True)
class Policy:
    name: str
    mask_brand: bool = False      # also replace the bare brand label ("acme" of acme.com), e.g. in utm_* params


SHARE_PACK = Policy("share-pack")
AI_INPUT = Policy("ai-input")
DEMO = Policy("demo", mask_brand=True)


def _reference(host: str) -> bool:
    host = host.lower()
    return any(host == b or host.endswith("." + b) for b in REFERENCE_DOMAINS)


class Redactor:
    """Off (pass-through) when policy is None or False. `Redactor(True)` is the share-pack policy."""

    def __init__(self, policy: Policy | bool | None = None, *, root: str | None = None, known: Iterable[str] = ()):
        if policy is True:
            policy = SHARE_PACK
        self.policy: Policy | None = policy or None
        self._host: dict[str, str] = {}
        self._ip: dict[str, str] = {}
        self._email: dict[str, str] = {}
        self._known: set[str] = set()
        self._brand = None
        if root and self.on:
            self.host(root)                                   # the apex is always asset-01
            if self.policy.mask_brand and "." in root:
                self._brand = root.lower().split(".")[-2]
        for v in known:
            self.learn(v)

    @property
    def on(self) -> bool:
        return self.policy is not None

    # ---- single values -------------------------------------------------------------------------
    def host(self, h):
        if not h or not self.on:
            return h or ""
        k = h.lower().rstrip(".")
        if k not in self._host:
            self._host[k] = f"asset-{len(self._host) + 1:02d}"
        return self._host[k]

    def ip(self, v):
        if not v or not self.on:
            return v or ""
        if v not in self._ip:
            self._ip[v] = f"ip-{len(self._ip) + 1:02d}"
        return self._ip[v]

    def email(self, v):
        if not v or not self.on:
            return v or ""
        k = v.lower()
        if k not in self._email:
            self._email[k] = f"email-{len(self._email) + 1:02d}"
        return self._email[k]

    def hosts(self, hs):
        return [self.host(h) for h in hs]

    def learn(self, v: str | None) -> None:
        """Mark a value as sensitive for seal() without assigning a pseudonym yet."""
        if v and self.on and v.strip():
            self._known.add(v.strip())

    # ---- free text -----------------------------------------------------------------------------
    def _sub_ip6(self, m):
        tok = m.group(0)
        try:
            if ipaddress.ip_address(tok).version != 6:
                return tok
        except ValueError:
            return tok
        return self.ip(tok)

    def _sub_host(self, m):
        h = m.group(0)
        return h if _reference(h) else self.host(h)

    def text(self, s):
        if not s or not self.on:
            return s or ""
        # order matters: whole emails first (so a domain isn't half-redacted), then IPv4, IPv6, hosts
        s = EMAIL_RE.sub(lambda m: self.email(m.group(0)), s)
        s = IP4_RE.sub(lambda m: self.ip(m.group(0)), s)
        s = IP6_RE.sub(self._sub_ip6, s)
        s = HOST_RE.sub(self._sub_host, s)
        if self._brand:
            s = re.sub(re.escape(self._brand), "asset-01", s, flags=re.I)
        return s

    def walk(self, o: Any) -> Any:
        """text() over every string in a JSON-like structure."""
        if isinstance(o, str):
            return self.text(o)
        if isinstance(o, list):
            return [self.walk(x) for x in o]
        if isinstance(o, dict):
            # some maps are keyed by host name or address (#418); field names match none of these
            return {self.text(k) if any(r.fullmatch(k) for r in (EMAIL_RE, IP4_RE, IP6_RE, HOST_RE)) else k: self.walk(v)
                    for k, v in o.items()}
        return o

    # ---- whole documents -----------------------------------------------------------------------
    def seal(self, s: str) -> str:
        """Replace every known sensitive value, by exact match, wherever it appears in a finished document."""
        if not s or not self.on:
            return s or ""
        values = set(self._host) | set(self._ip) | set(self._email) | {v.lower() for v in self._known}
        values = sorted((v for v in values if v and not _reference(v)), key=len, reverse=True)
        if not values:
            return s
        pat = re.compile(r"(?<![A-Za-z0-9_\-])(?:" + "|".join(re.escape(v) for v in values) + r")(?![A-Za-z0-9_\-]|\.\d)",
                         re.I)
        return pat.sub(lambda m: self._pseudo(m.group(0)), s)

    def _pseudo(self, v: str) -> str:
        k = v.lower()
        if "@" in k:
            return self.email(k)
        if k in self._ip or IP4_RE.fullmatch(k) or ":" in k:
            return self.ip(k)
        return self.host(k)

    def document(self, s: str) -> str:
        """For plain-text documents (README, Markdown, JSON, prompts): field pass then seal."""
        return self.seal(self.text(s))

    @property
    def mapping(self) -> dict[str, str]:
        """pseudonym -> original."""
        out = {p: h for h, p in self._host.items()}
        out.update({p: v for v, p in self._ip.items()})
        out.update({p: v for v, p in self._email.items()})
        return out

    def restore(self, s: str) -> str:
        if not s or not self.on:
            return s or ""
        m = self.mapping
        return PSEUDO_RE.sub(lambda x: m.get(x.group(0), x.group(0)), s)


def for_scan(policy: Policy | bool | None, d: dict) -> Redactor:
    """A redactor primed with everything a collected scan (reports.collect) knows to be sensitive."""
    R = Redactor(policy, root=d["scan"]["root_domain"])
    if not R.on:
        return R
    import json
    for a in d.get("assets", []):
        R.learn(a.get("host"))
        ips = a.get("ips")
        for ip in (json.loads(ips) if isinstance(ips, str) else ips or []):
            R.learn(ip)
    for f in d.get("findings", []):
        for h in f.get("hosts") or ([f["host"]] if f.get("host") else []):
            R.learn(h)
    return R
