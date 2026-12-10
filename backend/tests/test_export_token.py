"""Issue #29: a read-only export token. It may only GET /api/scans and /api/scans/{id}/export.json, with no session;
every other route stays closed to it, and it never satisfies CSRF or creates a session."""
import re

import pytest
from starlette.routing import Route

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)

ALLOWED = {("GET", "/api/scans"), ("GET", "/api/scans/{id:str}/export.json")}
PUBLIC = {"/api/health", "/api/auth/login", "/api/auth/status"}


def make_token(client, h, name="ci-pull"):
    r = client.post("/api/export-tokens", json={"name": name}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def bearer(token):
    return {"authorization": f"Bearer {token}"}


def logged_out(client):
    saved = dict(client.cookies)
    client.cookies.clear()
    return saved


# ---- what the token can do ----------------------------------------------------------------------------------------

def test_token_pulls_list_and_export_without_a_session(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    tok = make_token(client, h)
    assert tok["token"].startswith("asmx_") and tok["name"] == "ci-pull"
    logged_out(client)
    r = client.get("/api/scans", headers=bearer(tok["token"]))
    assert r.status_code == 200 and any(s["id"] == sid for s in r.json()["scans"]), r.text
    r = client.get(f"/api/scans/{sid}/export.json", headers=bearer(tok["token"]))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scan"]["id"] == sid and {"assets", "findings", "counts", "generated_at"} <= set(body)
    assert not any(c.startswith("asm_session") for c in r.set_cookies)      # never creates a session


def test_token_list_never_shows_the_token_and_records_use(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    tok = make_token(client, h)
    listed = client.get("/api/export-tokens", headers=h).json()["tokens"]
    assert listed == [{"id": tok["id"], "name": "ci-pull", "created_at": listed[0]["created_at"],
                       "last_used_at": None, "revoked_at": None}]
    saved = logged_out(client)
    client.get(f"/api/scans/{sid}/export.json", headers=bearer(tok["token"]))
    client.cookies.update(saved)
    assert client.get("/api/export-tokens", headers=h).json()["tokens"][0]["last_used_at"]


def test_only_the_hash_is_stored(authed):
    from asm.app import state
    client, h, _ = authed
    tok = make_token(client, h)
    db = state.db()
    try:
        row = dict(db.one("SELECT * FROM api_tokens WHERE id = ?", tok["id"]))
    finally:
        db.close()
    assert tok["token"] not in str(row.values()) and re.fullmatch(r"[0-9a-f]{64}", row["token_hash"])


# ---- what it can't do ---------------------------------------------------------------------------------------------

def _all_api_routes(app):
    for r in app.routes:
        if isinstance(r, Route) and r.path.startswith("/api/") and r.path not in PUBLIC:
            for m in sorted(r.methods or {"GET"}):
                if m != "HEAD":
                    yield m, r.path


def test_token_refused_on_every_other_route(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    tok = make_token(client, h)
    logged_out(client)
    checked = 0
    for method, path in _all_api_routes(client.app):
        concrete = re.sub(r"\{(\w+)(?::\w+)?\}", lambda m: sid if m.group(1) == "id" else "x1", path)
        r = client.request(method, concrete, json={} if method != "GET" else None, headers=bearer(tok["token"]))
        if (method, path) in ALLOWED:
            assert r.status_code == 200, (method, path, r.status_code)
        else:
            assert r.status_code == 401, (method, path, r.status_code)
            checked += 1
    assert checked > 50     # the sweep really walked the route table


@pytest.mark.parametrize("path", ["/api/scans/{sid}", "/api/scans/{sid}/findings", "/api/scans/{sid}/export.json/x",
                                  "/api/scans/../settings/export.json", "/api/scansx", "/api/settings"])
def test_near_miss_paths_refused(authed, tools, path):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    tok = make_token(client, h)
    logged_out(client)
    assert client.get(path.format(sid=sid), headers=bearer(tok["token"])).status_code == 401


@pytest.mark.parametrize("auth", ["Bearer ", "Bearer asmx_wrong", "Basic {t}", "{t}", "Bearer  {t}x", "Token {t}"])
def test_bad_or_malformed_credentials_refused(authed, tools, auth):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    tok = make_token(client, h)
    logged_out(client)
    r = client.get(f"/api/scans/{sid}/export.json", headers={"authorization": auth.format(t=tok["token"])})
    assert r.status_code == 401


def test_session_access_token_is_not_an_export_token(app_env):
    """The login access token must not open the export paths as a bearer."""
    client, login_token, _ = app_env
    assert client.get("/api/scans", headers=bearer(login_token)).status_code == 401


def test_revoked_token_refused_and_revoke_needs_a_session(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    tok = make_token(client, h)
    saved = logged_out(client)
    assert client.request("DELETE", f"/api/export-tokens/{tok['id']}", headers=bearer(tok["token"])).status_code == 401
    client.cookies.update(saved)
    assert client.request("DELETE", f"/api/export-tokens/{tok['id']}", headers=h).status_code == 200
    assert client.request("DELETE", f"/api/export-tokens/{tok['id']}", headers=h).status_code == 404
    logged_out(client)
    assert client.get(f"/api/scans/{sid}/export.json", headers=bearer(tok["token"])).status_code == 401


def test_token_management_needs_csrf(authed):
    client, h, _ = authed
    assert client.post("/api/export-tokens", json={"name": "x"}).status_code == 403
    tok = make_token(client, h)
    assert client.request("DELETE", f"/api/export-tokens/{tok['id']}").status_code == 403


@pytest.mark.parametrize("name", ["", "   ", "bad\nname", "x" * 81])
def test_token_name_validated(authed, name):
    client, h, _ = authed
    assert client.post("/api/export-tokens", json={"name": name}, headers=h).status_code == 422


def test_session_still_works_alongside(authed, tools):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    make_token(client, h)
    assert client.get(f"/api/scans/{sid}/export.json", headers=h).status_code == 200
    assert client.put("/api/settings", json={"user_agent": "Mozilla/5.0 test"}, headers=h).status_code == 200
