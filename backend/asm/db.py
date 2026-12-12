"""SQLite access: one connection per call site, WAL mode, versioned SQL migrations."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, UTC
from pathlib import Path
from typing import Any
from collections.abc import Iterator

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def migrate(db_path: Path) -> int:
    """Apply any migrations not yet recorded. Returns the schema version."""
    conn = connect(db_path)
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        row = conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
        current = row["v"] or 0
        # NNN_name.sql runs its statements; NNN_name.py runs its upgrade(conn), for data backfills SQL can't express
        paths = [p for p in MIGRATIONS_DIR.iterdir() if p.suffix in (".sql", ".py") and p.name[:3].isdigit()]
        for path in sorted(paths, key=lambda p: p.name):
            version = int(path.name.split("_", 1)[0])
            if version <= current:
                continue
            conn.execute("BEGIN")
            try:
                if path.suffix == ".py":
                    _load_py(path).upgrade(conn)
                else:
                    for statement in _split_sql(path.read_text()):
                        conn.execute(statement)
                conn.execute("INSERT INTO schema_version (version) VALUES (?)", (version,))
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            current = version
        return current
    finally:
        conn.close()


def _load_py(path: Path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(f"asm_migration_{path.stem}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _split_sql(sql: str) -> list[str]:
    lines = [ln for ln in sql.splitlines() if not ln.strip().startswith("--")]
    return [s.strip() for s in "\n".join(lines).split(";") if s.strip()]


class DB:
    """Thin helper around a sqlite3 connection."""

    def __init__(self, db_path: Path):
        self.path = db_path
        self.conn = connect(db_path)

    def close(self) -> None:
        self.conn.close()

    def one(self, sql: str, *args: Any) -> sqlite3.Row | None:
        return self.conn.execute(sql, args).fetchone()

    def all(self, sql: str, *args: Any) -> list[sqlite3.Row]:
        return self.conn.execute(sql, args).fetchall()

    def run(self, sql: str, *args: Any) -> sqlite3.Cursor:
        return self.conn.execute(sql, args)

    @contextmanager
    def tx(self) -> Iterator[DB]:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    # JSON settings helpers
    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self.one("SELECT value FROM settings WHERE key = ?", key)
        return json.loads(row["value"]) if row else default

    def set_setting(self, key: str, value: Any) -> None:
        self.run(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            key, json.dumps(value),
        )
