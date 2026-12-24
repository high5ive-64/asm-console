"""The Options screen's per-stage readiness notes."""
import pytest

from asm.api_run import readiness
from asm.db import DB, migrate


@pytest.mark.parametrize("keys,source", [
    ((), "No key: XposedOrNot"),
    (("xposedornot",), "XposedOrNot domain key"),
    (("hibp",), "HIBP key"),
])
def test_breach_exposure_works_without_a_paid_key(tmp_path, keys, source):
    migrate(tmp_path / "asm.db")

    class State:
        cfg = type("Cfg", (), {"data_dir": tmp_path})()

        def db(self):
            return DB(tmp_path / "asm.db")

    db = State().db()
    for k in keys:
        db.run("INSERT INTO secrets (name, ciphertext, nonce, updated_at) VALUES (?, x'00', x'00', 'now')", k)
    db.close()
    note = readiness(State())["hibp"]
    assert note["ok"] and source in note["message"]
