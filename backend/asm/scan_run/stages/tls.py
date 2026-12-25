"""tlsx: TLS certificate posture on the live web hosts."""
from __future__ import annotations

from datetime import datetime, UTC

from ..context import Ctx, StageSkip
from ..intake import _clear, _finding, _upsert_asset
from ._common import _addresses, _load_json_any
from .port_check import kept_ids, not_targeted


async def st_tls(c: Ctx) -> dict:
    if not c.light_hosts:
        raise StageSkip("no hosts")
    hosts_file = c.file("tls/hosts.txt")
    hosts_file.write_text("\n".join(c.light_hosts) + "\n")
    out = c.file("tls/tlsx.json")
    conc = int(c.options.get("tlsx_concurrency", c.settings.tlsx_concurrency))
    await c.runner.run("tls", ["tlsx", "-l", str(hosts_file), "-p", "443", "-c", str(conc), "-tv", "-cipher",
                               "-ex", "-ss", "-mm", "-json", "-silent", "-o", str(out)], c.timeout("tls", 30))
    counts = {"hosts": 0, "expired": 0, "expiring_30d": 0, "self_signed": 0, "mismatched": 0, "legacy_tls": 0}
    soon = datetime.now(UTC).timestamp() + 30 * 86400
    rows = _load_json_any(out)
    # a name with no asset row and no answer is most likely a lookup that failed, so it wasn't checked (#496)
    answered = {str(r.get("host", "")).lower() for r in (rows if isinstance(rows, list) else [rows]) if isinstance(r, dict)}
    missed = not_targeted(c, "tlsx", set(c.light_hosts) & (set(_addresses(c)) | answered), port=443)
    db = c.db()
    try:
        with db.tx():
            _clear(db, c.scan_id, "tlsx", keep=kept_ids(missed))
            for r in rows if isinstance(rows, list) else [rows]:
                if not isinstance(r, dict):
                    continue
                host = str(r.get("host", "")).lower()
                if host not in c.all_hosts:
                    continue
                counts["hosts"] += 1
                info = {k: r.get(k) for k in ("tls_version", "cipher", "not_after", "expired", "self_signed", "mismatched", "subject_cn")}
                _upsert_asset(db, c.scan_id, host, tls=info)
                if r.get("expired"):
                    counts["expired"] += 1; _finding(db, c.scan_id, "tls", "high", "Expired TLS certificate", host, "tlsx", r.get("not_after"), efile="tls/tlsx.json")
                else:
                    try:
                        na = datetime.fromisoformat(str(r.get("not_after")).replace("Z", "+00:00")).timestamp()
                        if na < soon:
                            counts["expiring_30d"] += 1
                            _finding(db, c.scan_id, "tls", "medium", "TLS certificate expires within 30 days", host, "tlsx", r.get("not_after"), efile="tls/tlsx.json")
                    except (ValueError, TypeError):
                        pass
                if r.get("self_signed"):
                    counts["self_signed"] += 1; _finding(db, c.scan_id, "tls", "medium", "Self-signed TLS certificate", host, "tlsx", efile="tls/tlsx.json")
                if r.get("mismatched"):
                    counts["mismatched"] += 1; _finding(db, c.scan_id, "tls", "low", "Certificate name doesn't match host", host, "tlsx", efile="tls/tlsx.json")
                if r.get("tls_version") in ("tls10", "tls11"):
                    counts["legacy_tls"] += 1
                    _finding(db, c.scan_id, "tls", "medium", f"Legacy protocol negotiated ({r.get('tls_version')})", host, "tlsx", efile="tls/tlsx.json")
    finally:
        db.close()
    return counts | ({"not_targeted": sorted(missed)} if missed else {})
