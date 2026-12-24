"""#304: two weak secrets of one type on one host are two findings, told apart by a keyed tag, never by the value or a plain hash."""
import hashlib
import json

import pytest

from asm import findings as fmod
from asm import leaked_secrets
from asm.db import DB, migrate
from asm.scan_view import stamp_first_seen
from asm.scan_view.grouping import aligned_keys

ONE, TWO = "Planted-Value-7731", "Planted-Value-8842"


def desc(secret):
    return f"Known Secret Found. Secret Type: [HMAC/RSA Key] Secret: [{secret}] Product Type: [JSON Web Token (JWT)] Product: [x.y]"


@pytest.fixture(autouse=True)
def tag_key():
    leaked_secrets.set_tag_key(b"k" * 32)      # conftest clears it before each test


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "asm.db"
    migrate(p)
    d = DB(p)
    yield d
    d.close()


def scan(db, sid, month, *descs, verdict=None):
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
           sid, f"2026-{month}-01T00:00:00+00:00", f"2026-{month}-01T01:00:00+00:00")
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    ids = [fmod.record(db, sid, "web", "high", d, "app.acme.com", "bbot:badsecrets") for d in descs]
    stamp_first_seen(db, sid)
    if verdict:
        db.run("UPDATE findings SET status = 'false_positive', note = 'known' WHERE id = ?", ids[0])
    return [dict(db.one("SELECT * FROM findings WHERE id = ?", i)) for i in ids]


def test_a_different_secret_does_not_inherit_the_verdict(db):
    scan(db, "a", "01", desc(ONE), verdict=True)
    other, = scan(db, "b", "02", desc(TWO))
    assert other["status"] == "observation" and other["first_seen"].startswith("2026-02")


def test_the_same_secret_keeps_it_and_the_title_is_unchanged(db):
    first, = scan(db, "a", "01", desc(ONE), verdict=True)
    again, = scan(db, "b", "02", desc(ONE))
    assert again["status"] == "false_positive" and again["fingerprint"] == first["fingerprint"]
    assert "Secret: [removed] Product Type" in again["title"] and "#" not in again["title"]


def test_scrubbing_first_gives_the_same_tag_and_scrubbing_twice_changes_nothing(db):
    once = leaked_secrets.hide(desc(ONE))       # what scrub_tree leaves in BBOT's output, which is what gets parsed
    assert ONE not in once and leaked_secrets.hide(once) == once
    a, b = scan(db, "a", "01", once, desc(ONE))
    assert a["fingerprint"] == b["fingerprint"]


def test_the_value_and_plain_hashes_of_it_are_nowhere(db):
    row, = scan(db, "a", "01", desc(ONE))
    stored = json.dumps(row) + leaked_secrets.hide(desc(ONE))
    plain = hashlib.sha256(ONE.encode()).hexdigest()
    assert ONE not in stored and plain[:16] not in stored


def test_a_verdict_saved_before_the_upgrade_still_carries(db):
    leaked_secrets.set_tag_key(None)
    old, = scan(db, "a", "01", desc(ONE), verdict=True)
    leaked_secrets.set_tag_key(b"k" * 32)
    new, = scan(db, "b", "02", desc(ONE))
    assert new["status"] == "false_positive" and new["note"] == "known"
    assert aligned_keys([new], [(old, aligned_keys([old])[0])]) == aligned_keys([old])
    other, = scan(db, "c", "03", desc(TWO))                  # once tagged, another secret is new
    assert other["status"] == "observation"


def test_text_after_a_removed_marker_is_still_cut():
    assert ONE not in leaked_secrets.hide(f"Secret: [removed] {ONE}")


def test_a_partial_rerun_replaces_the_untagged_row_but_not_another_secrets(db):
    from asm.scan_run.intake import _drop_repeats, _last_finding
    leaked_secrets.set_tag_key(None)
    old, = scan(db, "a", "01", desc(ONE))
    leaked_secrets.set_tag_key(b"k" * 32)
    other = fmod.record(db, "a", "web", "high", desc(TWO), "app.acme.com", "bbot:badsecrets")
    upto = _last_finding(db)
    fmod.record(db, "a", "web", "high", desc(ONE), "app.acme.com", "bbot:badsecrets")
    _drop_repeats(db, "a", upto)
    kept = [r["id"] for r in db.all("SELECT id FROM findings WHERE scan_id = 'a'")]
    assert old["id"] not in kept and other in kept and len(kept) == 2


def test_only_bbot_findings_are_told_apart(db):
    scan(db, "a", "01")
    fid = fmod.record(db, "a", "intel", "low", f"feed said [removed #{'0' * 16}]", "app.acme.com", "spiderfoot")
    assert ":" not in db.one("SELECT fingerprint FROM findings WHERE id = ?", fid)["fingerprint"]
    fid = fmod.record(db, "a", "intel", "low", desc(ONE), "app.acme.com", "spiderfoot")
    row = db.one("SELECT title, fingerprint FROM findings WHERE id = ?", fid)
    assert ":" not in row["fingerprint"] and "#" not in row["title"]


def test_one_old_verdict_goes_to_one_secret_only(db):
    leaked_secrets.set_tag_key(None)
    old, = scan(db, "a", "01", desc(ONE), verdict=True)
    leaked_secrets.set_tag_key(b"k" * 32)
    first, second, copy = scan(db, "b", "02", desc(ONE), desc(TWO), desc(ONE))
    assert [first["status"], second["status"], copy["status"]] == ["false_positive", "observation", "false_positive"]
    assert second["first_seen"].startswith("2026-02")
    keys = aligned_keys([first, second], [(old, aligned_keys([old])[0])])
    assert keys[0] == aligned_keys([old])[0] and keys[1] != keys[0]


def test_app_startup_sets_the_tag_key(app_env):
    assert leaked_secrets._tag_key


@pytest.mark.parametrize("tail", ["KDF: [PBKDF1_MS] HMAC: [True]. Version unknown.", "KDF: [PBKDF2] HMAC: [False]", "KDF: [PBKDF1_MS] Version: [2017.1] (source: page)",
                                  "KDF: [PBKDF2]. Version detection was attempted but failed."])
def test_a_telerik_key_tag_ignores_what_follows_it(tail):
    """The shapes bbot/modules/telerik.py prints: the cut must end at the next label, so only the key is tagged."""
    tags = leaked_secrets.untag(leaked_secrets.hide(f"Hash key: [{ONE}] Encryption key: [{TWO}] {tail}"))[1]
    assert tags == leaked_secrets.untag(leaked_secrets.hide(f"Hash key: [{ONE}] Encryption key: [{TWO}] KDF: [x]"))[1] and len(tags) == 2


def test_an_untagged_code_secret_keeps_its_verdict_for_one_key(db):     # 461
    title = "Verified AWS secret in GitHub repository acme/infra"

    def run(sid, month, *tags):
        db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, 'acme.com', 'completed', ?, ?, '/tmp')",
               sid, f"2026-{month}-01T00:00:00+00:00", f"2026-{month}-01T01:00:00+00:00")
        db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
        ids = [fmod.record(db, sid, "exposure", "critical", title, "acme.com", "trufflehog", secret_tag=t) for t in tags]
        stamp_first_seen(db, sid)
        return [db.one("SELECT status FROM findings WHERE id = ?", i)["status"] for i in ids], ids

    _, ids = run("a", "01", None)
    db.run("UPDATE findings SET status = 'false_positive' WHERE id = ?", ids[0])
    assert run("b", "02", leaked_secrets.secret_tag(ONE), leaked_secrets.secret_tag(TWO))[0] == ["false_positive", "observation"]
