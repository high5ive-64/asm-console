"""openSquat: newly registered lookalike domains (free community feed)."""
from __future__ import annotations

import re

from ..context import Ctx, StageSkip
from ..intake import _clear, _finding, _rotate
from ._common import _load_json_any, _under
from .lookalikes import lookalike_severity


def parse_opensquat(data) -> list[dict]:
    rows = data if isinstance(data, list) else (data.get("results") or data.get("domains") or []) if isinstance(data, dict) else []
    out = []
    for r in rows:
        if isinstance(r, str):
            out.append({"domain": r.lower().strip(), "keyword": "", "confidence": ""})
        elif isinstance(r, dict) and (r.get("domain") or r.get("name")):
            out.append({"domain": str(r.get("domain") or r.get("name")).lower().strip(), "keyword": str(r.get("keyword") or ""),
                        "confidence": str(r.get("confidence") or r.get("level") or "")})
    return [r for r in out if "." in r["domain"]]


async def st_squat(c: Ctx) -> dict:
    brands = sorted({r.split(".")[0] for r in c.roots if len(r.split(".")[0]) >= 3})
    if not brands:
        raise StageSkip("root domains too short to use as keywords")
    kw = c.file("squat/keywords.txt")
    kw.write_text("\n".join(brands) + "\n")
    out = c.file("squat/opensquat.json")
    _rotate(out)
    argv = ["opensquat", "-k", str(kw), "-o", str(out), "-t", "json", "-c", str(int(c.options.get("opensquat_confidence", 1)))]
    env = {}
    if c.options.get("opensquat_portcheck"):
        argv.append("--portcheck")
        c.runner.event("squat", "Port check is ON: openSquat will connect to suspected lookalike domains on 80/443. Those are "
                                "someone else's servers (possibly an attacker's) and will see this machine's IP.", "warn")
    if c.options.get("opensquat_premium") and c.secrets.get("opensquat"):
        argv.append("--premium")
        env["OPENSQUAT_API_KEY"] = c.secrets["opensquat"]
    await c.runner.run("squat", argv, c.timeout("squat", 20), env=env, cwd=c.file("squat/work/.keep").parent)
    rows = [r for r in parse_opensquat(_load_json_any(out)) if not _under(r["domain"], c.roots)]
    db = c.db()
    try:
        known = {m.group(1) for r in db.all("SELECT title FROM findings WHERE scan_id = ? AND source_tool = 'dnstwist'", c.scan_id)
                 for m in [re.search(r": (\S+)$", r["title"])] if m}
        with db.tx():
            _clear(db, c.scan_id, "opensquat")
            new = 0
            for r in rows[:300]:
                if r["domain"] in known:
                    continue
                root = next((x for x in c.roots if x.split(".")[0] in r["domain"]), c.roots[0])
                sev, note = lookalike_severity(root, r["domain"], "")
                sev = "low" if sev == "medium" and not note else sev
                _finding(db, c.scan_id, "brand", sev, f"Newly registered lookalike{note}: {r['domain']}", root, "opensquat",
                         f"keyword {r['keyword']}" + (f", confidence {r['confidence']}" if r["confidence"] else ""), efile="squat/opensquat.json")
                new += 1
    finally:
        db.close()
    return {"keywords": len(brands), "matches": len(rows), "new_vs_dnstwist": new,
            "port_check": bool(c.options.get("opensquat_portcheck"))}
