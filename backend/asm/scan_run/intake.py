"""Row intake: how a stage writes what it found, and the small helpers around those writes.

Stages never talk to the database directly for findings or assets — they call `_finding`,
`_upsert_asset` and `_clear`, which own the shape of those rows (severity bucketing, the merge rules
for asset columns, the "tool prefix" convention for re-runs). Keeping them together is what makes the
write path one thing instead of every stage re-deriving it.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Collection
from datetime import datetime, UTC
from pathlib import Path

from ..db import DB
from .. import findings
from ..stages import stage_of_tool

# Ports whose mere reachability is worth a person's time, with the severity and label a finding carries.
RISKY_PORTS = {
    3389: ("high", "RDP"), 445: ("high", "SMB"), 139: ("high", "NetBIOS/SMB"), 135: ("high", "MS RPC"),
    23: ("high", "Telnet"), 2375: ("high", "Docker API"), 6379: ("high", "Redis"),
    9200: ("high", "Elasticsearch"), 27017: ("high", "MongoDB"), 11211: ("high", "Memcached"),
    5900: ("high", "VNC"), 1433: ("high", "MSSQL"), 1521: ("high", "Oracle DB"), 3306: ("high", "MySQL"),
    5432: ("high", "PostgreSQL"), 5985: ("high", "WinRM"), 21: ("medium", "FTP"), 22: ("medium", "SSH"),
    25: ("low", "SMTP"), 110: ("medium", "POP3"), 143: ("medium", "IMAP"), 8443: ("low", "Alternate HTTPS / admin portal"),
}


def status_rank(code: int | None) -> int:
    """Which root responses are worth a crawler's time: content first, then login prompts, then redirects."""
    if code is None:
        return 5
    if code == 204:
        return 9      # "No Content": nothing to crawl
    if 200 <= code < 300:
        return 0
    if code == 401:
        return 1
    if 300 <= code < 400:
        return 2
    return 9          # 403 / 404 / 405 / 5xx: a bucket, CDN default or dead end; nothing to crawl


def _valid_web_url(u: str | None) -> bool:
    try:
        p = urllib.parse.urlsplit(u or "")
        return p.scheme in ("http", "https") and bool(p.hostname)
    except ValueError:
        return False


def _upsert_asset(db: DB, scan_id: str, host: str, **fields) -> None:
    row = db.one("SELECT * FROM assets WHERE scan_id = ? AND host = ?", scan_id, host)
    if not row:
        db.run("INSERT INTO assets (scan_id, host) VALUES (?, ?)", scan_id, host)
        row = db.one("SELECT * FROM assets WHERE scan_id = ? AND host = ?", scan_id, host)
    sets, args = [], []
    for k, v in fields.items():
        if k in ("ips", "tech", "ports", "found_by"):
            merged = sorted(set(json.loads(row[k])) | set(v), key=str)
            sets.append(f"{k} = ?"); args.append(json.dumps(merged))
        elif k in ("tls", "edge"):
            sets.append(f"{k} = ?"); args.append(json.dumps(v))
        elif k == "cdn_exact":           # cdncheck's verdict replaces the tag-based guess
            sets.append("cdn = ?"); args.append(int(bool(v)))
        elif k in ("is_live", "cdn", "third_party", "in_cmdb"):
            sets.append(f"{k} = MAX({k}, ?)"); args.append(int(bool(v)))
        elif k == "http_status" and v:
            if row["http_status"] is None or status_rank(int(v)) < status_rank(int(row["http_status"])):
                sets.append("http_status = ?"); args.append(int(v))
        elif k == "web_url":
            if v and not _valid_web_url(v):
                continue
            if v and (not row["web_url"] or (v.startswith("https://") and not row["web_url"].startswith("https://"))):
                sets.append("web_url = ?"); args.append(v)
        elif k == "security_txt":
            if v:
                sets.append("security_txt = ?"); args.append(str(v)[:200])
    if sets:
        db.run(f"UPDATE assets SET {', '.join(sets)} WHERE scan_id = ? AND host = ?", *args, scan_id, host)


def _finding(db: DB, scan_id: str, area: str, severity: str, title: str, host, tool: str,
             evidence: str | None = None, efile: str | None = None, **facts) -> None:
    """One finding; `host` is a host or a list of every affected host. Facts (kev, epss, cves, confidence)
    are fields: see findings.record."""
    findings.record(db, scan_id, area, severity, title, host, tool, evidence, efile, **facts)


# added to the evidence of a page read with http_page()'s `bad_cert`
BAD_CERT = " The site's TLS certificate didn't verify, so check that this server is yours."


# added to the evidence of a finding kept because a re-run's probe got no answer (#455)
NOT_ASKED = " Not checked on the last run, so this is kept from an earlier run."


def _busy(status: int) -> bool:
    """An HTTP status that says the server couldn't deal with the question, not what the answer is (#455)."""
    return status in (408, 429) or status >= 500 and status != 501      # 501: it says it doesn't do that


def _clear(db: DB, scan_id: str, tool: str, host: str | None = None, *, keep: Collection[int] = ()) -> None:
    """Delete the earlier findings of this stage for the exact label it records under (never a prefix), or only one host's.
    `keep`: ids a probe didn't ask about or got no answer about; they stay, marked NOT_ASKED."""
    sql, args = "DELETE FROM findings WHERE scan_id = ? AND source_tool = ? AND (? IS NULL OR host = ?)", [scan_id, tool, host, host]
    stage = stage_of_tool(tool)
    if stage and stage.traffic in ("light", "active") and stage.key != "takeover":   # it visits hosts, so it won't look at a moved one again
        sql, args = sql + _NOT_ALL_MOVED, [*args, scan_id]
    if keep:
        ids = json.dumps(list(keep))      # one parameter: SQLite limits how deep an expression nests
        sql, args = sql + " AND id NOT IN (SELECT value FROM json_each(?))", [*args, ids]
        db.run("UPDATE findings SET evidence_ref = COALESCE(evidence_ref, '') || ? WHERE id IN (SELECT value FROM json_each(?)) "
               "AND scan_id = ? AND instr(COALESCE(evidence_ref, ''), ?) = 0", NOT_ASKED, ids, scan_id, NOT_ASKED)      # never an earlier scan's
    db.run(sql, *args)


# A finding stays when every host it names is now on someone else's servers: a re-run has no way to check it again (#398).
_NOT_ALL_MOVED = (" AND NOT (EXISTS (SELECT 1 FROM finding_hosts fh WHERE fh.finding_id = findings.id) AND NOT EXISTS (SELECT 1 "
                  "FROM finding_hosts fh WHERE fh.finding_id = findings.id AND fh.host NOT IN "
                  "(SELECT host FROM assets WHERE scan_id = ? AND third_party = 1)))")

# st_reenrich and st_bbot_light both record under bbot:{mod}; only the evidence file (relative to the run folder)
# tells them apart. shortcut: POSIX separators, upgrade if the run folder ever lives on Windows.
REENRICH_PASS = "reenrich"   # noqa: S105 -- a stage pass name, not a password
REENRICH_EVIDENCE = f"bbot/{REENRICH_PASS}/"


def _in_pass(folder: str) -> tuple[str, str]:
    """LIKE patterns for a pass's output, "bbot/<pass>/": the current folder's and the moved-aside ones'."""
    return folder + "%", folder.rstrip("/") + ".prev.%"


def _repoint(db: DB, scan_id: str, name: str, folder: str) -> None:
    """Pass `name`'s output was moved aside to bbot/`folder`: the findings read from it follow (#435)."""
    old = f"bbot/{name}/"
    db.run("UPDATE findings SET evidence_file = ? || substr(evidence_file, ?) WHERE scan_id = ? AND substr(evidence_file, 1, ?) = ?",
           f"bbot/{folder}/", len(old) + 1, scan_id, len(old), old)


def _clear_prefix(db: DB, scan_id: str, tool_prefix: str, *, only_efile: str | None = None,
                  except_efile: str | tuple[str, ...] | None = None, host: str | None = None) -> None:
    """Delete a family of labels one stage owns but cannot enumerate (BBOT bbot:* labels), optionally only the
    rows whose evidence file is from the pass folder `only_efile`, or all but those (rows with no evidence file count as "all but"),
    or only one host's."""
    sql, args = "DELETE FROM findings WHERE scan_id = ? AND source_tool LIKE ?", [scan_id, tool_prefix + "%"]
    if only_efile:
        sql += " AND (evidence_file LIKE ? OR evidence_file LIKE ?)"; args += _in_pass(only_efile)
    for kept in (except_efile,) if isinstance(except_efile, str) else except_efile or ():
        sql += " AND (evidence_file IS NULL OR (evidence_file NOT LIKE ? AND evidence_file NOT LIKE ?))"; args += _in_pass(kept)
    if host:
        sql += " AND host = ?"; args.append(host)
    if tool_prefix == "bbot:":    # as in _clear; the takeover check and the DNS-only pass still cover a moved host
        sql += (" AND (source_tool = 'bbot:baddns' OR COALESCE(evidence_file, '') LIKE 'bbot/dnsonly%' OR (1=1" + _NOT_ALL_MOVED + "))")
        args.append(scan_id)
    db.run(sql, *args)


def _last_finding(db: DB) -> int:
    """Read it after any clearing: what's recorded from here on has a higher id, for _drop_repeats."""
    return db.one("SELECT COALESCE(MAX(id), 0) AS n FROM findings")["n"]


def _drop_repeats(db: DB, scan_id: str, upto: int) -> None:
    """Delete the findings kept from before `upto` that have since been recorded again, where a partial pass meant not clearing them."""
    # the title too: the fingerprint ignores what follows " Confidence: [", and two such findings mustn't remove each other
    db.run("DELETE FROM findings WHERE scan_id = ? AND id <= ? AND (fingerprint, title) IN (SELECT fingerprint, title FROM findings WHERE scan_id = ? AND id > ? "
           "UNION SELECT substr(fingerprint, 1, 16), title FROM findings WHERE scan_id = ? AND id > ?)",   # a row from before secret tags (#304)
           scan_id, upto, scan_id, upto, scan_id, upto)


def _sev(raw: str | None) -> str:
    r = (raw or "").lower()
    for s in ("critical", "high", "medium", "low"):
        if r.startswith(s):
            return s
    return "info"


_BBOT_CONFIDENCE_RE = re.compile(r"Confidence: \[([A-Za-z]+)\]")


def bbot_confidence(d: dict, desc: str) -> str:
    """A BBOT/baddns finding's own confidence as a findings confidence: CONFIRMED -> confirmed, HIGH or
    PROBABLE -> probable, anything else or none -> unconfirmed. BBOT puts it in the data or the description."""
    m = _BBOT_CONFIDENCE_RE.search(desc or "")
    raw = str(d.get("confidence") or (m.group(1) if m else "")).upper()
    return "confirmed" if raw == "CONFIRMED" else "probable" if raw in ("HIGH", "PROBABLE") else "unconfirmed"


def _rotate(path: Path) -> str | None:
    """Move an earlier run's output aside; the name it now has, if there was one."""
    if not path.exists():
        return None
    return path.rename(path.with_name(path.name + ".prev." + datetime.now(UTC).strftime("%Y%m%d%H%M%S%f"))).name
