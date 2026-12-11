"""Issue #38: ticket providers behind one interface (asm.tickets). HTTP is stubbed at tickets.common.request."""
import pytest

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from asm import tickets
from asm.tickets import common, github, jira

GH = {"github_token": "ghp_x", "github_repo": "acme/infra"}
JIRA = {"jira_base_url": "https://acme.atlassian.net/", "jira_email": "ops@acme.com", "jira_token": "t", "jira_project": "SEC"}
FINDINGS = [{"severity": "critical", "title": "Open admin panel"}]


@pytest.fixture
def http(monkeypatch):
    """Record every provider call; reply with whatever the test queues (a dict, or an exception to raise)."""
    calls, replies = [], []

    def fake(url, *, method, headers, body=None):
        calls.append({"url": url, "method": method, "headers": headers, "body": body})
        r = replies.pop(0) if replies else {}
        if isinstance(r, Exception):
            raise r
        return r

    monkeypatch.setattr(common, "request", fake)
    return calls, replies


# ---- selection -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("creds,want", [
    ({}, None),
    (GH, "github"),
    (JIRA, "jira"),
    ({**GH, **JIRA}, "github"),                              # auto-detect order: GitHub first
    ({**GH, **JIRA, "ticket_provider": " Jira "}, "jira"),   # the preference wins, case and spaces ignored
    ({"ticket_provider": "jira"}, "jira"),                   # even unconfigured: create then says what's missing
    ({**GH, "ticket_provider": "trello"}, "github"),         # an unknown preference falls back to auto-detect
    ({**GH, "github_repo": None}, None),
])
def test_get_provider_from_creds(creds, want):
    p = tickets.get_provider(creds)
    assert (p.key if p else None) == want


@pytest.mark.parametrize("url,want", [
    ("https://github.com/acme/infra/issues/7", "github"),
    ("https://acme.atlassian.net/browse/SEC-1", "jira"),
    ("https://github.com/acme/infra/pull/7", None),
    ("", None),
])
def test_get_provider_from_url(url, want):
    p = tickets.get_provider(url=url)
    assert (p.key if p else None) == want


def test_every_provider_satisfies_the_interface():
    for p in tickets.PROVIDERS:
        for attr in ("key", "cred_keys", "configured", "owns", "create_issue", "issue_status"):
            assert hasattr(p, attr), (p.key, attr)
        assert set(p.cred_keys) <= set(tickets.CRED_KEYS)


# ---- GitHub ----------------------------------------------------------------------------------------------------------

def test_github_create(http):
    calls, replies = http
    replies.append({"html_url": "https://github.com/acme/infra/issues/7", "number": 7})
    out = github.create_issue(GH, title="T", host="www.acme.com", summary="1 critical", findings=FINDINGS, scan_id="s1")
    assert out == {"url": "https://github.com/acme/infra/issues/7", "ref": "7", "provider": "github"}
    c = calls[0]
    assert (c["method"], c["url"]) == ("POST", "https://api.github.com/repos/acme/infra/issues")
    assert c["headers"]["Authorization"] == "Bearer ghp_x"
    assert c["body"]["title"] == "T" and "- critical: Open admin panel" in c["body"]["body"]


@pytest.mark.parametrize("upstream,msg", [
    ("401: Bad credentials", "GitHub rejected the token"),
    ("404: Not Found", "GitHub repo not found or no access: acme/infra"),
    ("500: boom", "GitHub error 500: boom"),
])
def test_github_create_errors_are_friendly(http, upstream, msg):
    http[1].append(tickets.ConnectorError(502, upstream))
    with pytest.raises(tickets.ConnectorError) as e:
        github.create_issue(GH, title="T", host="h", summary="s", findings=[], scan_id="s1")
    assert e.value.status == 502 and e.value.message.startswith(msg)


def test_github_create_needs_creds(http):
    with pytest.raises(tickets.ConnectorError) as e:
        github.create_issue({}, title="T", host="h", summary="s", findings=[], scan_id="s1")
    assert e.value.status == 409 and not http[0]


@pytest.mark.parametrize("reply,want", [({"state": "closed"}, "closed"), ({"state": "open"}, "open"),
                                        (tickets.ConnectorError(502, "x"), "unknown")])
def test_github_status(http, reply, want):
    http[1].append(reply)
    assert github.issue_status(GH, "https://github.com/acme/infra/issues/7") == want
    assert http[0][0]["url"] == "https://api.github.com/repos/acme/infra/issues/7"


def test_github_status_without_token_does_not_call(http):
    assert github.issue_status({}, "https://github.com/acme/infra/issues/7") == "unknown" and not http[0]


# ---- Jira ------------------------------------------------------------------------------------------------------------

def test_jira_create(http):
    calls, replies = http
    replies.append({"key": "SEC-1"})
    out = jira.create_issue(JIRA, title="x" * 300, host="www.acme.com", summary="1 critical", findings=FINDINGS, scan_id="s1")
    assert out == {"url": "https://acme.atlassian.net/browse/SEC-1", "ref": "SEC-1", "provider": "jira"}
    c = calls[0]
    assert c["url"] == "https://acme.atlassian.net/rest/api/3/issue" and c["headers"]["Authorization"].startswith("Basic ")
    f = c["body"]["fields"]
    assert f["project"] == {"key": "SEC"} and f["issuetype"] == {"name": "Task"} and len(f["summary"]) == 254
    assert f["description"]["type"] == "doc"


def test_jira_create_without_key_is_an_error(http):
    http[1].append({})
    with pytest.raises(tickets.ConnectorError) as e:
        jira.create_issue(JIRA, title="T", host="h", summary="s", findings=[], scan_id="s1")
    assert e.value.status == 502


@pytest.mark.parametrize("cat,want", [("done", "closed"), ("indeterminate", "open"), ("new", "open")])
def test_jira_status(http, cat, want):
    http[1].append({"fields": {"status": {"statusCategory": {"key": cat}}}})
    assert jira.issue_status(JIRA, "https://acme.atlassian.net/browse/SEC-1") == want
    assert http[0][0]["url"] == "https://acme.atlassian.net/rest/api/2/issue/SEC-1?fields=status"


# ---- the endpoints, through the interface -----------------------------------------------------------------------------

def _set(client, h, creds):
    for k, v in creds.items():
        assert client.put(f"/api/secrets/{k}", json={"value": v}, headers=h).status_code in (200, 204), k


def test_ticket_endpoints_github(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    calls, replies = http
    assert client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h).status_code == 409
    _set(client, h, GH)
    replies.append({"html_url": "https://github.com/acme/infra/issues/7", "number": 7})
    r = client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h)
    assert r.status_code == 201 and r.json() == {"ticket": "https://github.com/acme/infra/issues/7", "ref": "7", "provider": "github"}
    replies.append({"state": "closed"})
    s = client.get(f"/api/scans/{sid}/triage/ticket-status?host=acme.com", headers=h).json()
    assert (s["state"], s["ticket"]) == ("closed", "https://github.com/acme/infra/issues/7")
    assert client.get(f"/api/scans/{sid}/triage/ticket-status?host=www.acme.com", headers=h).json()["state"] == "none"


def test_ticket_endpoints_jira_by_preference(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    calls, replies = http
    _set(client, h, {**GH, **JIRA, "ticket_provider": "jira"})
    replies.append({"key": "SEC-9"})
    r = client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h)
    assert r.status_code == 201 and r.json()["provider"] == "jira"
    assert calls[0]["url"].endswith("/rest/api/3/issue")


def test_second_create_is_refused_and_provider_calls_run_off_the_event_loop(authed, tools, http, monkeypatch):  # noqa: F811
    """#116: a retry or double click must not open a duplicate external ticket.
    #115: the blocking provider HTTP runs in a worker thread, not on the event loop."""
    import asyncio
    client, h, sid = ready_scan(authed, tools)
    calls, replies = http
    on_loop = []
    real = common.request

    def spy(*a, **kw):
        try:
            asyncio.get_running_loop()
            on_loop.append(True)
        except RuntimeError:
            on_loop.append(False)
        return real(*a, **kw)

    monkeypatch.setattr(common, "request", spy)
    _set(client, h, GH)
    replies.append({"html_url": "https://github.com/acme/infra/issues/7", "number": 7})
    assert client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h).status_code == 201
    again = client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h)
    assert again.status_code == 409 and again.json()["ticket"] == "https://github.com/acme/infra/issues/7"
    assert len(calls) == 1                                  # the provider was asked once
    replies.append({"state": "open"})
    assert client.get(f"/api/scans/{sid}/triage/ticket-status?host=acme.com", headers=h).json()["state"] == "open"
    assert on_loop == [False, False]                        # create and status both ran in a worker thread


def test_ticket_endpoint_surfaces_provider_errors(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    _set(client, h, GH)
    http[1].append(tickets.ConnectorError(502, "404: Not Found"))
    r = client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h)
    assert r.status_code == 502 and "repo not found" in r.text


# ---- connection test (#93) -------------------------------------------------------------------------------------------

def test_github_and_jira_checks_are_one_read_only_get(http):
    calls, replies = http
    replies += [{"full_name": "acme/infra"}, {"key": "SEC"}]
    assert github.check(GH) == "Connected: acme/infra is reachable"
    assert jira.check(JIRA) == "Connected: project SEC is reachable"
    assert [(c["method"], c["url"].split("//", 1)[1]) for c in calls] == [
        ("GET", "api.github.com/repos/acme/infra"), ("GET", "acme.atlassian.net/rest/api/2/project/SEC")]


@pytest.mark.parametrize("mod,creds,upstream,msg", [
    (github, GH, "401: Bad credentials", "GitHub rejected the token"),
    (jira, JIRA, "401: ", "Jira rejected the email or API token"),
    (jira, JIRA, "404: ", "Jira project not found or no access: SEC"),
])
def test_checks_explain_failures(http, mod, creds, upstream, msg):
    http[1].append(tickets.ConnectorError(502, upstream))
    with pytest.raises(tickets.ConnectorError) as e:
        mod.check(creds)
    assert e.value.message.startswith(msg)
