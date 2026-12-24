"""One module per stage, and the registry that maps a stage key to its function.

The stage list itself is not duplicated here: `asm/stages.py` stays the single source of truth for
`STAGES` / `STAGE_DEPS` / `StageDef`, and this package only consumes it. What the registry adds is the
one place that knows *which module holds a stage's body* — a stage function is `st_<key>` in exactly
one module below, resolved once at import, so a missing or renamed function fails loudly here instead
of being silently looked up elsewhere at call time.
"""
from __future__ import annotations

from types import ModuleType
from collections.abc import Awaitable, Callable

from ...stages import STAGES   # `...` is the asm package: asm.stages, not this package
from ..context import Ctx
from . import (admin_pages, agent_probe, api_docs, attacker_ips, service_auth, bbot_light, buckets, cdn, cloudlist, code_secrets, consolidate, dns, email, feeds, gau, hibp, intel, js_keys, lookalikes, new_certs, new_hosts,
               port_check, ports, registration, spiderfoot, squat, takeover, tech, tls, tls_deep, urlscan, webfiles, zap)

# stage key -> the module that defines its `st_<key>` (screenshots/reenrich share bbot_light; cloud shares ports)
STAGE_MODULES: dict[str, ModuleType] = {
    "bbot_light": bbot_light, "screenshots": bbot_light, "reenrich": bbot_light, "tech": tech, "dns": dns,
    "cdn": cdn, "takeover": takeover, "tls": tls, "tls_deep": tls_deep, "zap": zap, "webfiles": webfiles,
    "admin_pages": admin_pages, "api_docs": api_docs, "attacker_ips": attacker_ips, "buckets": buckets, "code_secrets": code_secrets, "js_keys": js_keys,
    "ports": ports, "port_check": port_check, "agent_probe": agent_probe, "service_auth": service_auth, "cloudlist": cloudlist, "cloud": ports, "feeds": feeds,
    "intel": intel, "email": email, "registration": registration, "new_certs": new_certs, "new_hosts": new_hosts, "gau": gau, "lookalikes": lookalikes, "squat": squat,
    "urlscan": urlscan, "hibp": hibp, "spiderfoot": spiderfoot, "consolidate": consolidate,
}


def stage_fn(key: str) -> Callable[[Ctx], Awaitable[dict]]:
    """A stage's function is `st_<key>` in the one module that owns it."""
    module = STAGE_MODULES.get(key)
    if module is None:
        raise LookupError(f"stage {key!r} has no module in asm.scan_run.stages")
    return getattr(module, f"st_{key}")


STAGE_FUNCS: dict[str, Callable[[Ctx], Awaitable[dict]]] = {s.key: stage_fn(s.key) for s in STAGES}

