"""A false positive needs a reason (#516): what is refused, what is stored, and where it goes afterwards."""
import shutil

import pytest

from asm import db as dbmod
from asm import findings as fmod
from asm.db import DB, migrate
from asm.scan_view import build_finding_view, build_findings_view, stamp_first_seen

HOST = "www.acme.com"
KEV = "Known-exploited vulnerability reported: CVE-2021-41773"


@pytest.fixture
def api(authed):
    """(patch(ids, **body), rows(), ids): one scan with two ordinary findings and a top-priority one, and a finding of another scan."""
    from asm.app import state
    client, h = authed[0], authed[1]
    sid, other = (client.post("/api/scans", json={"root_domain": d}, headers=h).json()["id"] for d in ("acme.com", "acme.org"))
    d = state.db()
    ids = {"a": fmod.record(d, sid, "web", "medium", "Swagger is public", HOST, "test-tool"),
           "b": fmod.record(d, sid, "web", "medium", "Swagger is public", "api.acme.com", "test-tool"),
           "top": fmod.record(d, sid, "vulns", "high", KEV, HOST, "intel-cve", "192.0.2.1", kev=True, confidence="confirmed"),
           "else": fmod.record(d, other, "web", "medium", "Swagger is public", "www.acme.org", "test-tool")}
    d.run("UPDATE findings SET note = 'before'")

    def patch(keys, **body):
        return client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [ids[k] for k in keys], **body}, headers=h)

    def rows():
        return {k: tuple(d.one("SELECT status, status_reason, note, status_at FROM findings WHERE id = ?", i)) for k, i in ids.items()}
    patch.raw = lambda body: client.request("PATCH", f"/api/scans/{sid}/findings", json=body, headers=h)
    patch.get = lambda path: client.get(f"/api/scans/{sid}{path}", headers=h).json()
    patch.sid = sid
    yield patch, rows, ids
    d.close()


@pytest.mark.parametrize("keys, body, says", [
    ("a", {}, "backport, version, shared, expected, config, other"),
    ("a", {"reason": None}, "backport"),
    ("a", {"reason": ""}, "backport"),
    ("a", {"reason": "because"}, "backport"),
    ("a", {"reason": ["backport"]}, "backport"),
    ("a", {"reason": {"key": "backport"}}, "backport"),
    ("a", {"reason": 1}, "backport"),
    ("a", {"reason": "other"}, "note"),
    ("a", {"reason": "other", "note": "  \n"}, "note"),
    ("a", {"reason": "backport", "note": 5}, "note"),
    (["top"], {"reason": "backport"}, "note"),
    (["top"], {"reason": "backport", "note": " "}, "note"),
    (["a", "top", "b"], {"reason": "backport", "note": "checked"}, "on its own"),
])
def test_a_refused_dismissal_changes_nothing(api, keys, body, says):
    patch, rows, _ = api
    before = rows()
    r = patch(keys, status="false_positive", **body)
    assert r.status_code == 422 and says in r.text
    assert rows() == before


@pytest.mark.parametrize("body", [{"status": "verified", "reason": "backport"}, {"status": "resolved", "reason": "backport"},
                                  {"note": "x", "reason": "backport"}, {"reason": "backport"}])
def test_a_reason_goes_only_with_a_false_positive(api, body):
    patch, rows, _ = api
    before = rows()
    r = patch("a", **body)
    assert r.status_code == 422 and "false_positive" in r.text and rows() == before


@pytest.mark.parametrize("body", [[], "x", None, {"ids": [True], "status": "verified"}, {"ids": ["1"], "status": "verified"}])
def test_a_body_of_the_wrong_type_is_refused(api, body):
    patch, rows, _ = api
    before = rows()
    assert patch.raw(body).status_code == 422 and rows() == before


@pytest.mark.parametrize("reason", list(fmod.FP_REASONS))
def test_each_reason_is_stored_and_served(api, reason):
    patch, rows, ids = api
    assert patch("ab", status="false_positive", reason=reason, note=" looked ").json() == {"updated": 2}
    assert [rows()[k][:3] for k in "ab"] == [("false_positive", reason, "looked")] * 2 and rows()["a"][3]
    assert rows()["else"][:3] == ("observation", None, "before")
    body = patch.get("/findings")
    assert [r["key"] for r in body["fp_reasons"]] == list(fmod.FP_REASONS) and all(r["label"] and r["help"] for r in body["fp_reasons"])
    assert next(f for f in body["findings"] if f["id"] == ids["a"])["status_reason"] == reason
    page = patch.get(f"/findings/{ids['a']}")
    assert (page["status_reason"], page["note"]) == (reason, "looked")


def test_without_a_note_the_one_there_stays(api):
    patch, rows, _ = api
    assert patch("a", status="false_positive", reason="expected").status_code == 200
    assert rows()["a"][:3] == ("false_positive", "expected", "before")


def test_a_top_priority_finding_goes_alone_with_a_note(api):
    patch, rows, ids = api
    assert patch(["top"], status="false_positive", reason="backport", note="hotfix 12 is on").status_code == 200
    assert rows()["top"][:3] == ("false_positive", "backport", "hotfix 12 is on")
    # it is still one once closed: neither a new reason nor a blanked note gets round the rule
    assert patch(["top"], status="false_positive", reason="version").status_code == 422
    assert patch(["top"], note="").status_code == 422
    assert patch(["top", "a"], note=" ").status_code == 422
    assert rows()["top"][:3] == ("false_positive", "backport", "hotfix 12 is on") and rows()["a"][2] == "before"
    marks = {f["id"]: f["top_priority"] for f in patch.get("/findings")["findings"]}
    assert marks == {ids["a"]: False, ids["b"]: False, ids["top"]: True}


def test_another_scans_finding_is_never_touched(api):
    patch, rows, _ = api
    before = rows()
    assert patch(["else"], status="false_positive", reason="shared").json() == {"updated": 0}
    assert rows() == before


@pytest.mark.parametrize("status", ["observation", "verified", "resolved"])
def test_another_status_clears_the_reason(api, status):
    patch, rows, _ = api
    patch("a", status="false_positive", reason="other", note="see ticket")
    assert patch("a", note="").status_code == 422             # "something else" keeps the note that says what
    assert patch("a", status=status).status_code == 200
    assert rows()["a"][:3] == (status, None, "see ticket")
    assert patch("a", note="").status_code == 200


def test_the_reason_leaves_the_rating_as_it_was(api):
    patch, _, _ = api
    from asm.app import state
    before = patch.get("/overview")
    patch("a", status="false_positive", reason="expected")
    with_reason = patch.get("/overview")
    assert with_reason["severity"] == {**before["severity"], "medium": before["severity"]["medium"] - 1}   # dismissing takes out that finding only
    assert with_reason["rag"] == before["rag"] == "red"                                                     # the top-priority one still sets the rating
    d = state.db()
    d.run("UPDATE findings SET status_reason = NULL")
    d.close()
    assert patch.get("/overview") == with_reason


# ---- later scans -----------------------------------------------------------------------------------------------------

@pytest.fixture
def db(tmp_path):
    migrate(tmp_path / "asm.db")
    d = DB(tmp_path / "asm.db")
    yield d
    d.close()


def scan(db, n, root="acme.com", ips=("192.0.2.1",)):
    sid = f"{root}{n}"
    db.run("INSERT INTO scans (id, root_domain, status, created_at, finished_at, run_dir) VALUES (?, ?, 'completed', ?, ?, '/tmp/x')",
           sid, root, f"2026-0{n}-01T00:00:00+00:00", f"2026-0{n}-01T01:00:00+00:00")
    db.run("INSERT INTO metrics (scan_id, metrics) VALUES (?, '{}')", sid)
    db.run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, 'intel', 'done')", sid)
    return [fmod.record(db, sid, "vulns", "high", KEV, HOST, "intel-cve", f"{ip} · Apache", kev=True, confidence="unconfirmed") for ip in ips]


FP = ("false_positive", "backport", "hotfix 12", "2026-01-02T09:00:00+00:00")


def dismiss(db, fid, how=FP):
    db.run("UPDATE findings SET status = ?, status_reason = ?, note = ?, status_at = ? WHERE id = ?", *how, fid)


def verdict(db, fid):
    return tuple(db.one("SELECT status, status_reason, note, status_at FROM findings WHERE id = ?", fid))


@pytest.mark.parametrize("how", [FP, ("false_positive", None, "hotfix 12", None)])
def test_the_reason_carries_to_later_scans_and_an_old_row_stays_without(db, how):
    dismiss(db, scan(db, 1)[0], how)
    for n in (2, 3):
        fid, = scan(db, n)
        stamp_first_seen(db, f"acme.com{n}")
        assert verdict(db, fid) == how
    assert build_findings_view(db, "acme.com3")["findings"][0]["status_reason"] == how[1]
    assert build_finding_view(db, "acme.com3", fid, lambda _s: None)["status_reason"] == how[1]


def test_the_reason_carries_when_every_copy_at_several_addresses_was_dismissed(db):
    for fid in scan(db, 1, ips=("192.0.2.1", "192.0.2.2")):
        dismiss(db, fid)
    now = scan(db, 2, ips=("192.0.2.1", "192.0.2.2"))
    stamp_first_seen(db, "acme.com2")
    assert [verdict(db, f) for f in now] == [FP, FP]


def test_an_open_copy_keeps_the_finding_open_without_a_reason(db):
    first, _ = scan(db, 1, ips=("192.0.2.1", "192.0.2.2"))
    dismiss(db, first)
    now = scan(db, 2, ips=("192.0.2.1", "192.0.2.2"))
    stamp_first_seen(db, "acme.com2")
    assert [verdict(db, f)[:2] for f in now] == [("observation", None)] * 2


def test_another_targets_dismissal_is_not_taken_over(db):
    dismiss(db, scan(db, 1, "acme.org")[0])
    fid, = scan(db, 2)
    stamp_first_seen(db, "acme.com2")
    assert verdict(db, fid)[:2] == ("observation", None)


@pytest.mark.parametrize("mine", [("false_positive", "version", "wrong build", "2026-02-02T09:00:00+00:00"),
                                  ("observation", None, "looked again", "2026-02-02T09:00:00+00:00")])
def test_a_call_made_on_this_scan_outlasts_a_stage_run_again(db, mine):
    """Re-running a stage stamps the scan again: the earlier scan's reason must not replace the one given here."""
    dismiss(db, scan(db, 1)[0])
    fid, = scan(db, 2)
    stamp_first_seen(db, "acme.com2")
    dismiss(db, fid, mine)
    stamp_first_seen(db, "acme.com2")
    assert verdict(db, fid) == mine


def test_the_migration_adds_an_empty_column_and_leaves_the_rows_alone(tmp_path, monkeypatch):
    path, old = tmp_path / "old.db", tmp_path / "migrations"
    shutil.copytree(dbmod.MIGRATIONS_DIR, old, ignore=lambda _d, names: [n for n in names if n[:3].isdigit() and int(n[:3]) >= 37])
    with monkeypatch.context() as m:
        m.setattr(dbmod, "MIGRATIONS_DIR", old)
        assert migrate(path) == 36
    d = DB(path)
    try:
        dump = lambda: [dict(r) for r in d.all("SELECT * FROM findings ORDER BY id")]  # noqa: E731
        for i, ip in enumerate(("192.0.2.1", "192.0.2.2")):
            fid = scan(d, i + 1, ips=(ip,))[0]
            d.run("UPDATE findings SET status = ?, note = 'known', status_at = '2026-01-02' WHERE id = ?", ("false_positive", "verified")[i], fid)
        before = dump()
        assert migrate(path) >= 37
        assert dump() == [{**r, "status_reason": None} for r in before] and len(before) == 2
        assert migrate(path) >= 37                             # a second start does nothing
    finally:
        d.close()
