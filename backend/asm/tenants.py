"""Microsoft (Entra ID) tenants, read from the AZURE_TENANT records BBOT's azure_tenant module leaves in its saved
output (the scan's "tenant" pass, or discovery in scans made before #324). Read when asked for, never stored: nothing is fetched. The values come from Microsoft and azmap.dev
answers, so each is checked for the shape it should have and dropped if it hasn't."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

MAX_TENANTS = 20
HOST_RE = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,62})\.)+[a-z0-9-]{2,63}")
SIGNALS = {"directory-sync-enabled": "Directory sync", "desktop-sso-enabled": "Seamless single sign-on",
           "certificate-auth-enabled": "Certificate sign-in", "exchange-online": "Exchange Online"}


def _match(value: object, pattern: str) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(pattern, value) else None


def _hosts(values: object) -> set[str]:
    names = (v.lower().rstrip(".") for v in values if isinstance(v, str) and v.isascii()) if isinstance(values, list) else ()
    return {n for n in names if HOST_RE.fullmatch(n)}


def _idp_host(url: object) -> str | None:
    """Where a federated tenant signs people in: the host only, because the address carries an account name."""
    try:
        host = (urlsplit(url).hostname or "") if isinstance(url, str) else ""
    except ValueError:
        return None
    return host if HOST_RE.fullmatch(host) else None


def read_tenants(records: Iterable[object]) -> list[dict]:
    """One entry per tenant; the same tenant found from two domains is merged."""
    found: dict[str, dict] = {}
    for r in records:
        if not isinstance(r, dict):
            continue
        tid = _match(r.get("tenant-id"), r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
        raw_names = r.get("tenant-names")
        names = [n for n in raw_names if _match(n, r"[A-Za-z0-9-]{1,64}")][:MAX_TENANTS] if isinstance(raw_names, list) else []
        key = tid or (names[0].lower() if names else "")
        if not key or (key not in found and len(found) >= MAX_TENANTS):
            continue
        domains = {d for d in _hosts(r.get("domains")) if not d.endswith(".onmicrosoft.com")}
        brand = r.get("federation-brand-name")
        new = {"id": tid, "names": names,
                      "brand": "".join(ch for ch in brand if ch.isprintable())[:120] or None if isinstance(brand, str) else None,
                      "region": _match(r.get("tenant-region"), r"[A-Za-z]{2,8}"), "cloud": _match(r.get("cloud-type"), r"[a-z-]{2,20}"),
                      "sign_in": _match(r.get("account-type"), r"Managed|Federated"), "idp_host": _idp_host(r.get("federation-redirect-url")),
                      "signals": [label for k, label in SIGNALS.items() if r.get(k) is True], "domains": sorted(domains)}
        old = found.setdefault(key, new)
        if old is not new:                          # each record answers for the domain it was asked about: keep what any of them saw
            for field, value in new.items():
                old[field] = sorted({*old[field], *value}) if isinstance(value, list) else old[field] or value
            if new["sign_in"] == "Federated":       # sign-in is set per domain: one federated domain is what matters
                old["sign_in"] = "Federated"
    return list(found.values())


def entra_tenants(run_dir: Path) -> list[dict]:
    records = []
    for path in sorted([*(run_dir / "bbot").glob("discovery_*/output.json"), *(run_dir / "bbot").glob("tenant/output.json")]):
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if '"AZURE_TENANT"' not in line:
                    continue
                try:
                    ev = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(ev, dict) and ev.get("type") == "AZURE_TENANT":
                    records.append(ev.get("data_json"))
    return read_tenants(records)
