"""#93: integration settings are typed (secret vs plain field), the provider is a fixed choice, and each ticket
provider and webhook has a connection test. Every network call goes to a local fake on 127.0.0.1."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fake_servicenow import PASSWORD, USER, FakeServiceNow


@pytest.fixture
def sn():
    fake = FakeServiceNow().start()
    yield fake
    fake.stop()


def _put(client, h, name, value):
    return client.put(f"/api/secrets/{name}", json={"value": value}, headers=h)


def _status(client):
    r = client.get("/api/secrets").json()
    return {s["name"]: s for s in r["secrets"]}, r["ticketing"]


def test_plain_fields_read_back_but_secrets_never_do(authed):
    client, h, _ = authed
    assert _put(client, h, "servicenow_user", "asm-integration").status_code == 200
    assert _put(client, h, "servicenow_password", "s3cret-pass").status_code == 200
    by, _ = _status(client)
    assert (by["servicenow_user"]["kind"], by["servicenow_user"]["value"]) == ("text", "asm-integration")
    assert by["servicenow_instance"]["kind"] == "url" and "value" not in by["servicenow_instance"]   # not set yet
    assert by["servicenow_password"]["kind"] == "secret" and "value" not in by["servicenow_password"]
    assert by["notify_webhook"]["kind"] == "secret"            # webhook URLs carry tokens: masked
    assert "s3cret-pass" not in client.get("/api/secrets").text


def test_each_key_says_whether_it_has_a_test(authed):
    """#140: the Test button shows only for keys with a read-only check."""
    client, h, _ = authed
    by, _ = _status(client)
    assert by["shodan"]["testable"] and by["notify_webhook"]["testable"]
    assert not by["cloud_aws"]["testable"] and not by["censys"]["testable"]


def test_ticket_provider_is_a_fixed_choice(authed):
    client, h, _ = authed
    r = _put(client, h, "ticket_provider", "trello")
    assert r.status_code == 422 and "github, jira, servicenow" in r.text
    assert _put(client, h, "ticket_provider", "servicenow").status_code == 200
    by, _ = _status(client)
    assert by["ticket_provider"]["choices"] == ["github", "jira", "servicenow"] and by["ticket_provider"]["value"] == "servicenow"


def test_servicenow_connection_test_against_the_fake(authed, sn):
    client, h, _ = authed
    test = lambda: client.post("/api/tickets/test/servicenow", headers=h).json()
    assert test() == {"ok": False, "message": "Fill in the required fields and save first."}
    _put(client, h, "servicenow_instance", sn.url)
    _put(client, h, "servicenow_user", USER)
    _put(client, h, "servicenow_password", PASSWORD)
    _, ticketing = _status(client)
    assert ticketing == {"github": False, "jira": False, "servicenow": True}
    assert test() == {"ok": True, "message": "Connected: signed in and incidents are readable"}
    assert [r["method"] for r in sn.requests] == ["GET"]          # read-only: nothing created
    assert sn.incidents == {}

    _put(client, h, "servicenow_password", "wrong")
    out = test()
    assert out["ok"] is False and "rejected the user or password" in out["message"]
    assert client.post("/api/tickets/test/trello", headers=h).status_code == 404


def test_webhook_test_posts_one_labelled_message(authed):
    client, h, _ = authed
    got = []

    class Sink(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _put(client, h, "notify_events_webhook", f"http://127.0.0.1:{srv.server_address[1]}/hook")
        r = client.post("/api/secrets/notify_events_webhook/test", headers=h).json()
    finally:
        srv.shutdown()
    assert r == {"name": "notify_events_webhook", "testable": True, "ok": True, "message": "HTTP 204"}
    assert got == [{"type": "test", "text": "Outsider ASM: test message from Settings. No action needed."}]


@pytest.mark.parametrize("name,value", [
    ("servicenow_instance", "acme.service-now.com"), ("jira_base_url", "file:///etc/passwd"), ("jira_base_url", "http://[oops"),
    ("notify_webhook", "hooks.slack.com/services/T0/B0/SECRETTOKEN"), ("github_repo", "../user"), ("github_repo", "acme"),
    ("jira_project", "SEC/../../myself"),
])
def test_malformed_addresses_and_names_are_refused_without_echoing_them(authed, name, value):
    client, h, _ = authed
    r = _put(client, h, name, value)
    assert r.status_code == 422 and value not in r.text


def test_a_webhook_saved_before_validation_fails_its_test_cleanly(authed, monkeypatch):
    """Values stored by older versions skipped the new checks: the test reports, never a 500 with the token in it."""
    client, h, _ = authed
    import asm.secrets_store as ss
    monkeypatch.setattr(ss, "URL_NAMES", set())       # as an older version would have stored it
    assert _put(client, h, "notify_webhook", "hooks.slack.com/services/T0/B0/SECRETTOKEN").status_code == 200
    monkeypatch.undo()
    r = client.post("/api/secrets/notify_webhook/test", headers=h)
    assert r.status_code == 200 and r.json()["ok"] is False and "SECRETTOKEN" not in r.text


def test_credentials_never_follow_a_redirect_to_another_host():
    from asm.tickets import common
    seen = {}

    class Hop(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen[self.server.server_address[1]] = self.headers.get("Authorization")
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{other.server_address[1]}/elsewhere")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

    first, other = ThreadingHTTPServer(("127.0.0.1", 0), Hop), ThreadingHTTPServer(("127.0.0.1", 0), Hop)
    for s in (first, other):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        with pytest.raises(common.ConnectorError) as e:
            common.request(f"http://127.0.0.1:{first.server_address[1]}/start", method="GET", headers={"Authorization": "Basic c2VjcmV0"})
    finally:
        first.shutdown()
        other.shutdown()
    assert e.value.message.startswith("302")
    assert other.server_address[1] not in seen        # the other host was never contacted
