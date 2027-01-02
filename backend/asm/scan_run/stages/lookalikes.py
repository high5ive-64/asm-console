"""The lookalikes stage's judgement call: which look-alike domains are worth a person's time."""
from __future__ import annotations

from ...runner import StageFailed
from ..context import Ctx
from ..intake import _clear, _finding
from ._common import _load_json_any


def lookalike_severity(root: str, domain: str, fuzzer: str) -> tuple[str, str]:
    """Short brands collide with many real, unrelated names (acne.com, acmi.com); one-letter edits of
    those are usually someone else's business. Brand-plus-word and look-alike characters are the ones
    worth a person's time."""
    brand = root.split(".")[0].replace("-", "")
    label = domain.split(".")[0]
    flat = label.replace("-", "")
    if label.startswith("xn--") or fuzzer == "homoglyph":
        return "medium", " (look-alike characters)"
    if brand in flat and len(flat) >= len(brand) + 3:
        return "medium", " (brand plus extra words)"
    if len(brand) <= 5:
        return "low", " (one-letter variant; often an unrelated business)"
    return "medium", ""


async def st_lookalikes(c: Ctx) -> dict:
    reg, with_mx = 0, 0
    unread = []
    for d in c.roots:
        out = c.file(f"lookalikes/{d}.json")
        probe = ["--banners", "--mxcheck"] if c.options.get("lookalike_probe") else []
        if probe and d == c.roots[0]:
            c.runner.event("lookalikes", "Probing is ON: dnstwist will connect to registered lookalike domains (HTTP/SMTP banners "
                                         "and a mail-interception check). Those are other people's servers.", "warn")
        await c.runner.run("lookalikes", ["dnstwist", "--registered", *probe, "--format", "json", d],
                           c.timeout("lookalikes", 30), stdout_file=out)
        try:
            rows = _load_json_any(out)
        except StageFailed as exc:
            unread.append(d)
            c.runner.event("lookalikes", f"{d}: {exc}; earlier findings kept.", "warn")
            continue
        db = c.db()
        try:
            _clear(db, c.scan_id, "dnstwist", d)
            for r in rows if isinstance(rows, list) else [rows]:
                if not isinstance(r, dict) or r.get("fuzzer") == "*original":
                    continue
                reg += 1
                if r.get("dns_mx"):
                    with_mx += 1
                    sev, note = lookalike_severity(d, str(r.get("domain", "")), str(r.get("fuzzer", "")))
                    _finding(db, c.scan_id, "brand", sev, f"Registered lookalike with mail servers{note}: {r.get('domain')}",
                             d, "dnstwist", r.get("fuzzer"), efile=f"lookalikes/{d}.json")
        finally:
            db.close()
    if len(unread) == len(c.roots):
        raise StageFailed("dnstwist's output could not be read")
    return {"registered": reg, "with_mx": with_mx, "unanswered": len(unread)}
