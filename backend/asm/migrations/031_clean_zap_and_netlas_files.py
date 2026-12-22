"""Remove the page contents that earlier scans kept from ZAP and Netlas, which can hold a secret (#302, #303). Only saved
files hold them: a finding stores the rule's number, not its evidence. Can't be undone. Safe to run again."""
import json
import os
from pathlib import Path

from asm.scan_run.stages import zap
from asm.scan_run.stages.feeds import stored_feeds


def _clean_feeds(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        return
    try:
        data = stored_feeds(json.loads(path.read_text(encoding="utf-8", errors="replace")))
    except (ValueError, AttributeError, TypeError, RecursionError):
        data = {}                                           # cut off at its size limit, or not the expected shape
    tmp = path.with_name(path.name + ".scrub")
    tmp.write_text(json.dumps(data, indent=1))
    os.replace(tmp, path)


def upgrade(conn) -> None:
    runs = Path(next(r["file"] for r in conn.execute("PRAGMA database_list") if r["name"] == "main")).parent / "runs"
    for r in conn.execute("SELECT id, run_dir FROM scans").fetchall():
        run_dir, errors = runs / (Path(r["run_dir"]).name or "-"), []
        for clean, path in ((zap.clean_reports, run_dir / "zap"), (_clean_feeds, run_dir / "intel" / "feeds_raw.json")):
            try:
                clean(path)
            except Exception as exc:                        # this only happens once, and must not stop the app from starting
                errors.append(type(exc).__name__)
        if errors:
            conn.execute("INSERT INTO events (scan_id, stage_key, ts, level, message) VALUES (?, NULL, strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), 'warn', ?)",
                         (r["id"], f"Couldn't remove page contents, which can hold secrets, from some of this scan's saved files ({', '.join(errors)}). "
                                   "Delete the scan if they matter."))
