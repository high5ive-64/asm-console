"""host_clock.start: when a host's clock first began (#383). `since` moves when a priority is raised, so lowering it again
needs the original. For a clock raised before this, `since` is the best that is known. Safe to run again."""


def upgrade(conn) -> None:
    if "start" not in {r["name"] for r in conn.execute("PRAGMA table_info(host_clock)")}:
        conn.execute("ALTER TABLE host_clock ADD COLUMN start TEXT")
    conn.execute("UPDATE host_clock SET start = since WHERE start IS NULL")
