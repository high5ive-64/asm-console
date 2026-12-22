"""cloudlist: cloud inventory (import, or read-only keys)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

import yaml

from ..context import Ctx, StageSkip
from ...scope import is_ip, is_public_ip
from ..intake import _clear, _finding, _upsert_asset
from ._common import _under


def cloudlist_import_path(c_or_state) -> Path:
    cfg = c_or_state.state.cfg if hasattr(c_or_state, "state") else c_or_state.cfg
    return cfg.data_dir / "imports" / "cloudlist.jsonl"


def parse_cloudlist(text: str) -> list[dict]:
    """cloudlist -json lines, or a plain list of IPs/hostnames (what `cloudlist -silent` prints)."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                r = json.loads(line)
            except (ValueError, RecursionError):
                continue
            out.append({
                "provider": str(r.get("provider") or ""), "service": str(r.get("service") or ""), "id": str(r.get("id") or ""),
                "ip": str(r.get("public_ipv4") or r.get("ip") or r.get("public_ipv6") or ""),
                "host": str(r.get("dns_name") or r.get("host") or r.get("hostname") or "").lower().rstrip("."),
            })
        else:
            tok = line.split()[0].strip(",")
            if is_ip(tok):
                if is_public_ip(tok):
                    out.append({"provider": "", "service": "", "id": "", "ip": tok, "host": ""})
            elif re.fullmatch(r"[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\.?", tok):
                out.append({"provider": "", "service": "", "id": "", "ip": "", "host": tok.lower().rstrip(".")})
    return [r for r in out if r["ip"] or r["host"]]


def cloudlist_provider_config(secrets: dict[str, str]) -> list[dict]:
    cfg = []
    if secrets.get("cloud_aws") and ":" in secrets["cloud_aws"]:
        k, s = secrets["cloud_aws"].split(":", 1)
        cfg.append({"provider": "aws", "id": "outsider", "aws_access_key": k, "aws_secret_key": s})
    if secrets.get("cloud_gcp"):
        cfg.append({"provider": "gcp", "id": "outsider", "gcp_service_account_key": secrets["cloud_gcp"]})
    if secrets.get("cloud_azure") and secrets["cloud_azure"].count(":") >= 3:
        t, cl, sec, sub = secrets["cloud_azure"].split(":", 3)
        cfg.append({"provider": "azure", "id": "outsider", "tenant_id": t, "client_id": cl, "client_secret": sec,
                    "subscription_id": sub})
    if secrets.get("cloud_cloudflare"):
        cfg.append({"provider": "cloudflare", "id": "outsider", "api_token": secrets["cloud_cloudflare"]})
    if secrets.get("cloud_do"):
        cfg.append({"provider": "do", "id": "outsider", "digitalocean_token": secrets["cloud_do"]})
    return cfg


async def st_cloudlist(c: Ctx) -> dict:
    items: list[dict] = []
    sources = []
    imp = cloudlist_import_path(c)
    if imp.exists():
        items += [r | {"via": "import"} for r in parse_cloudlist(imp.read_text(errors="replace"))]
        sources.append("upload")
    providers = cloudlist_provider_config(c.secrets)
    if providers:
        cfg = c.file("cloud/.provider-config.yaml")
        fd = os.open(cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            yaml.safe_dump(providers, fh)
        out = c.file("cloud/cloudlist.jsonl")
        try:
            await c.runner.run("cloudlist", ["cloudlist", "-pc", str(cfg), "-json", "-silent", "-duc", "-o", str(out)],
                               c.timeout("cloudlist", 15))
        finally:
            cfg.unlink(missing_ok=True)       # never leave keys on disk
        if out.exists():
            items += [r | {"via": "keys"} for r in parse_cloudlist(out.read_text(errors="replace"))]
        sources.append("keys (" + ", ".join(p["provider"] for p in providers) + ")")
    if not items and not providers and not imp.exists():
        raise StageSkip("no cloudlist upload and no cloud keys saved")
    db = c.db()
    try:
        known_ips = {ip for r in db.all("SELECT ips FROM assets WHERE scan_id = ?", c.scan_id) for ip in json.loads(r["ips"])}
        known_hosts = {r["host"] for r in db.all("SELECT host FROM assets WHERE scan_id = ?", c.scan_id)} | c.all_hosts
    finally:
        db.close()
    ips = sorted({r["ip"] for r in items if r["ip"] and is_public_ip(r["ip"])})
    c.file("cloud/cloudlist_ips.txt").write_text("\n".join(ips) + ("\n" if ips else ""))
    unknown_ips = [ip for ip in ips if ip not in known_ips]
    outside = sorted({r["host"] for r in items if r["host"] and r["host"] not in known_hosts})
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "cloudlist")
            for r in items:
                if r["ip"] and r["ip"] in unknown_ips:
                    _upsert_asset(db, c.scan_id, r["ip"], ips=[r["ip"]], found_by=["cloudlist"])
            if unknown_ips:
                label = lambda ip: next((f"{r['provider']} {r['service']}".strip() for r in items if r["ip"] == ip), "cloud")
                for ip in unknown_ips[:300]:
                    _finding(db, c.scan_id, "surface", "low", "Public cloud IP that no DNS name points to", ip, "cloudlist",
                             label(ip) or None, efile="cloud/cloudlist.jsonl")
            for h in outside[:300]:
                sev = "low" if _under(h, c.roots) else "info"
                _finding(db, c.scan_id, "surface", sev,
                         "Cloud DNS name not found by discovery" if _under(h, c.roots) else "Cloud DNS name outside the scan's root domains",
                         h, "cloudlist", efile="cloud/cloudlist.jsonl")
    finally:
        db.close()
    return {"sources": ", ".join(sources) or "none", "assets": len(items), "public_ips": len(ips),
            "ips_without_dns": len(unknown_ips), "names_not_discovered": len(outside)}
