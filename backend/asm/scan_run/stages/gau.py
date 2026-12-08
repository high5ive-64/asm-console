"""gau: historical URLs from the wayback/commoncrawl/otx/urlscan archives."""
from __future__ import annotations

import re
import shutil

from ..context import Ctx
from ...scope import in_scope


INTERESTING_URL = re.compile(
    r"/api/|/v[0-9]+/|/admin|/internal|/graphql|swagger|openapi|api-docs|actuator|/debug|/console|phpinfo|"
    r"\.env($|[?/])|\.git/|\.bak($|\?)|\.sql($|\?)|\.zip($|\?)|\.log($|\?)|backup|wp-admin|jenkins|kibana|grafana|/server-status",
    re.I)


async def st_gau(c: Ctx) -> dict:
    raw = c.file("urls/gau_raw.txt")
    await c.runner.run("gau", ["gau", "--subs", "--threads", "5", "--providers", "wayback,commoncrawl,otx,urlscan",
                               "--blacklist", "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,mp4,webp",
                               "--o", str(raw), *c.roots], c.timeout("gau", 30), line_filter=lambda l: False)
    urls = in_scope(raw.read_text(errors="replace").splitlines() if raw.exists() else [], c.roots, c.exclusions)
    inscope = c.file("urls/gau_inscope.txt")
    inscope.write_text("\n".join(urls) + "\n")
    dedup = c.file("urls/historical.txt")
    if shutil.which("uro"):
        await c.runner.run("gau", ["uro", "-i", str(inscope), "-o", str(dedup)], 600, line_filter=lambda l: False)
    if not dedup.exists() or dedup.stat().st_size == 0:
        dedup.write_text("\n".join(sorted(set(urls))) + "\n")
    hist = [u for u in dedup.read_text(errors="replace").splitlines() if u]
    interesting = sorted({u for u in hist if INTERESTING_URL.search(u)})
    c.file("urls/interesting.txt").write_text("\n".join(interesting) + "\n")
    return {"historical_urls": len(hist), "interesting": len(interesting)}
