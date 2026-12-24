"""#475: a stage added after a scan's stages were chosen runs in its scheduled clones, if it is default-on and sends nothing to the hosts."""
import json

from test_pipeline import tools  # noqa: F401  (tools is a fixture)
from test_schedule_auth import _db, _one, _run, finished_scan

LATER = ["attacker_ips", "registration", "new_certs", "new_hosts"]        # default-on, added after launch
LATER_OFF = ["buckets", "admin_pages", "api_docs", "js_keys"]             # added later, off by default
LATER_ACTIVE = ["code_secrets", "service_auth"]


def old_scan(authed, tools, *, absent, off=(), record=None):  # noqa: F811
    """A finished scan launched by a version without the `absent` stages; `off` were unticked by the user."""
    from asm.stages import STAGE_KEYS, STAGES
    client, h, sid = finished_scan(authed, tools)
    existed = [k for k in STAGE_KEYS if k not in absent]
    chosen = [s.key for s in STAGES if s.key in existed and s.default and s.key not in off and s.key != "consolidate"]
    opts = json.loads(_one("SELECT options FROM scans WHERE id = ?", sid)["options"])
    opts.update(stages=chosen, run={**opts.get("run", {}), "stages": chosen})
    opts.pop("stages_offered", None)
    if record is not None:
        opts["stages_offered"] = record
    _run("UPDATE scans SET options = ? WHERE id = ?", json.dumps(opts), sid)
    _run(f"DELETE FROM stages WHERE scan_id = ? AND stage_key IN ({','.join('?' * len(STAGE_KEYS))})", sid, *STAGE_KEYS)
    for k in existed:
        _run("INSERT INTO stages (scan_id, stage_key, status) VALUES (?, ?, 'done')", sid, k)
    return client, h, sid


def clone(sid):
    from asm import scheduler
    from asm.app import state
    db = _db()
    try:
        new = scheduler.clone_scan(state, db, sid, origin="schedule")
        rows = {r["stage_key"]: r["status"] for r in db.all("SELECT stage_key, status FROM stages WHERE scan_id = ?", new)}
        opts = json.loads(db.one("SELECT options FROM scans WHERE id = ?", new)["options"])
        log = " ".join(r["message"] for r in db.all("SELECT message FROM events WHERE scan_id = ?", new))
    finally:
        db.close()
    return new, rows, opts, log


def test_later_default_stages_are_turned_on_and_said_so(authed, tools):  # noqa: F811
    from asm.stages import STAGE_KEYS
    client, h, sid = old_scan(authed, tools, absent=LATER + LATER_OFF + LATER_ACTIVE, off=["gau"])
    new, rows, opts, log = clone(sid)
    assert [rows[k] for k in LATER] == ["pending"] * 4
    assert {rows[k] for k in ["gau", *LATER_OFF, *LATER_ACTIVE]} == {"skipped"}
    for layer in (opts, opts["run"]):
        assert set(LATER) <= set(layer["stages"]) and not {"gau", *LATER_OFF, *LATER_ACTIVE} & set(layer["stages"])
    assert opts["stages_offered"] == STAGE_KEYS and opts["stages_added"] == LATER
    assert "New hosts under your domains" in log and "Domain registrations (RDAP)" in log
    assert client.get(f"/api/scans/{new}/overview", headers=h).json()["added_stages"][0] == "Published attacker addresses (ARTEX)"


def test_the_record_wins_over_the_stage_rows(authed, tools):  # noqa: F811
    """Stages saved before an upgrade and started after it: the start stored a "turned off" row for a stage nobody was offered."""
    from asm.stages import STAGE_KEYS
    client, h, sid = old_scan(authed, tools, absent=["new_certs"], record=[k for k in STAGE_KEYS if k != "new_hosts"])
    opts = json.loads(_one("SELECT options FROM scans WHERE id = ?", sid)["options"])
    for layer in (opts, opts["run"]):
        layer["stages"] = [k for k in layer["stages"] if k not in ("new_hosts", "registration")]
    _run("UPDATE scans SET options = ? WHERE id = ?", json.dumps(opts), sid)
    _, rows, _, _ = clone(sid)
    assert rows["new_hosts"] == "pending"
    assert rows["registration"] == "skipped" and rows["new_certs"] == "skipped"      # offered, and left off


def test_no_record_and_no_stage_rows_adds_nothing(authed, tools):  # noqa: F811
    from asm.stages import STAGE_KEYS
    client, h, sid = old_scan(authed, tools, absent=STAGE_KEYS)
    opts = json.loads(_one("SELECT options FROM scans WHERE id = ?", sid)["options"])
    for layer in (opts, opts["run"]):
        layer["stages"] = ["gau"]
    _run("UPDATE scans SET options = ? WHERE id = ?", json.dumps(opts), sid)
    _, rows, opts, _ = clone(sid)
    assert sorted(k for k, v in rows.items() if v == "pending") == ["consolidate", "gau"] and "stages_added" not in opts


def test_saving_the_options_records_what_was_offered(authed, tools):  # noqa: F811
    from asm.stages import STAGE_KEYS
    client, h, sid = old_scan(authed, tools, absent=LATER)
    shown = client.get(f"/api/scans/{sid}/options", headers=h).json()["options"]
    assert client.put(f"/api/scans/{sid}/options", json=shown, headers=h).status_code == 200
    assert json.loads(_one("SELECT options FROM scans WHERE id = ?", sid)["options"])["stages_offered"] == STAGE_KEYS
    _, rows, _, _ = clone(sid)
    assert {rows[k] for k in LATER} == {"skipped"}                  # shown unticked and saved: that is a choice


def test_a_later_stage_that_reaches_the_hosts_waits_for_a_tick(authed, tools):  # noqa: F811
    """webfiles sends requests to the hosts, so no schedule starts it by itself (the user's decision on #475)."""
    _, _, sid = old_scan(authed, tools, absent=["webfiles", "email", "new_certs"])     # email fetches the MTA-STS file from the target
    _, rows, opts, _ = clone(sid)
    assert rows["webfiles"] == rows["email"] == "skipped" and rows["new_certs"] == "pending"
    assert opts["stages_added"] == ["new_certs"]
