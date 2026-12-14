"""Issue #38: ticket providers behind one interface (asm.tickets). HTTP is stubbed at tickets.common.request."""
import pytest

from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from asm import findings, tickets
from asm.tickets import common, github, jira

GH = {"github_token": "ghp_x", "github_repo": "acme/infra"}
JIRA = {"jira_base_url": "https://acme.atlassian.net/", "jira_email": "ops@acme.com", "jira_token": "t", "jira_project": "SEC"}
BODY = "## Description\n\n- critical: Open admin panel"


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
        for attr in ("key", "cred_keys", "STATUSES", "configured", "owns", "check", "create_issue", "add_comment", "set_status", "issue_status"):
            assert hasattr(p, attr), (p.key, attr)
        assert set(p.cred_keys) <= set(tickets.CRED_KEYS)


# ---- GitHub ----------------------------------------------------------------------------------------------------------

def test_github_create(http):
    calls, replies = http
    replies.append({"html_url": "https://github.com/acme/infra/issues/7", "number": 7})
    out = github.create_issue(GH, title="T", body=BODY)
    assert out == {"url": "https://github.com/acme/infra/issues/7", "ref": "7", "provider": "github"}
    c = calls[0]
    assert (c["method"], c["url"]) == ("POST", "https://api.github.com/repos/acme/infra/issues")
    assert c["headers"]["Authorization"] == "Bearer ghp_x"
    assert c["body"]["title"] == "T" and "- critical: Open admin panel" in c["body"]["body"]   # Markdown as is


@pytest.mark.parametrize("upstream,msg", [
    ("401: Bad credentials", "GitHub rejected the token"),
    ("404: Not Found", "GitHub repo not found or no access: acme/infra"),
    ("500: boom", "GitHub error 500: boom"),
])
def test_github_create_errors_are_friendly(http, upstream, msg):
    http[1].append(tickets.ConnectorError(502, upstream))
    with pytest.raises(tickets.ConnectorError) as e:
        github.create_issue(GH, title="T", body="")
    assert e.value.status == 502 and e.value.message.startswith(msg)


def test_github_create_needs_creds(http):
    with pytest.raises(tickets.ConnectorError) as e:
        github.create_issue({}, title="T", body="")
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
    out = jira.create_issue(JIRA, title="x" * 300, body=BODY)
    assert out == {"url": "https://acme.atlassian.net/browse/SEC-1", "ref": "SEC-1", "provider": "jira"}
    c = calls[0]
    assert c["url"] == "https://acme.atlassian.net/rest/api/3/issue" and c["headers"]["Authorization"].startswith("Basic ")
    f = c["body"]["fields"]
    assert f["project"] == {"key": "SEC"} and f["issuetype"] == {"name": "Task"} and len(f["summary"]) == 254
    assert f["description"]["type"] == "doc"
    assert f["description"]["content"][0] == {"type": "heading", "attrs": {"level": 2}, "content": [{"type": "text", "text": "Description"}]}


def test_jira_create_without_key_is_an_error(http):
    http[1].append({})
    with pytest.raises(tickets.ConnectorError) as e:
        jira.create_issue(JIRA, title="T", body="")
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
    assert (s["state"], s["ticket"], s["statuses"]) == ("closed", "https://github.com/acme/infra/issues/7", ["open", "closed"])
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


# ---- write-back: comments and status (#169) -------------------------------------------------------------------------

GH_URL = "https://github.com/acme/infra/issues/7"
JIRA_URL = "https://acme.atlassian.net/browse/SEC-1"


def test_github_comment_and_close_reopen(http):
    calls, replies = http
    github.add_comment(GH, GH_URL, "Patched in **v2**")
    replies += [{}, {"state": "closed"}]
    assert github.set_status(GH, GH_URL, "closed", note="Fixed") == "closed"
    replies.append({"state": "open"})
    assert github.set_status(GH, GH_URL, "open") == "open"
    assert [(c["method"], c["url"].rsplit("/repos/", 1)[1], c["body"]) for c in calls] == [
        ("POST", "acme/infra/issues/7/comments", {"body": "Patched in **v2**"}),
        ("POST", "acme/infra/issues/7/comments", {"body": "Fixed"}),                  # the note goes on first
        ("PATCH", "acme/infra/issues/7", {"state": "closed", "state_reason": "completed"}),
        ("PATCH", "acme/infra/issues/7", {"state": "open", "state_reason": "reopened"}),
    ]


@pytest.mark.parametrize("url,status,code", [(GH_URL, "in_progress", 422), ("https://github.com/acme/infra/pull/7", "closed", 422)])
def test_github_refuses_what_it_cannot_do(http, url, status, code):
    with pytest.raises(tickets.ConnectorError) as e:
        github.set_status(GH, url, status)
    assert e.value.status == code and not http[0]


def test_jira_comment_is_adf(http):
    calls, _ = http
    jira.add_comment(JIRA, JIRA_URL, "See [runbook](https://wiki.acme.com/rb)")
    c = calls[0]
    assert (c["method"], c["url"]) == ("POST", "https://acme.atlassian.net/rest/api/3/issue/SEC-1/comment")
    assert c["body"]["body"]["content"][0]["content"] == [
        {"type": "text", "text": "See "},
        {"type": "text", "text": "runbook", "marks": [{"type": "link", "attrs": {"href": "https://wiki.acme.com/rb"}}]}]


TRANSITIONS = {"transitions": [
    {"id": "11", "to": {"statusCategory": {"key": "new"}}},
    {"id": "21", "to": {"statusCategory": {"key": "indeterminate"}}},
    {"id": "31", "to": {"statusCategory": {"key": "done"}}},
]}


@pytest.mark.parametrize("status,want_id,want", [("closed", "31", "closed"), ("in_progress", "21", "open"), ("open", "11", "open")])
def test_jira_moves_through_the_transition_to_the_wanted_category(http, status, want_id, want):
    calls, replies = http
    replies += [{"fields": {"status": {"statusCategory": {"key": "other"}}}}, TRANSITIONS, {}]
    assert jira.set_status(JIRA, JIRA_URL, status) == want
    assert (calls[-1]["method"], calls[-1]["url"], calls[-1]["body"]) == (
        "POST", "https://acme.atlassian.net/rest/api/3/issue/SEC-1/transitions", {"transition": {"id": want_id}})


def test_jira_already_there_needs_no_transition(http):
    calls, replies = http
    replies.append({"fields": {"status": {"statusCategory": {"key": "done"}}}})
    assert jira.set_status(JIRA, JIRA_URL, "closed") == "closed" and len(calls) == 1


def test_jira_without_a_matching_transition_says_so(http):
    calls, replies = http
    replies += [{"fields": {"status": {"statusCategory": {"key": "new"}}}}, {"transitions": [TRANSITIONS["transitions"][1]]}]
    with pytest.raises(tickets.ConnectorError) as e:
        jira.set_status(JIRA, JIRA_URL, "closed")
    assert e.value.status == 409 and "no transition" in e.value.message and calls[-1]["method"] == "GET"


# ---- the draft, create-from-preview, comment and status endpoints ------------------------------------------------------

def _finding(sid, title="Open admin panel", host="acme.com", severity="critical"):
    from asm.app import state
    db = state.db()
    try:
        return findings.record(db, sid, "vulns", severity, title, host, "test-tool")
    finally:
        db.close()


def test_draft_endpoint(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    _finding(sid, "Exposed admin for @ops ![x](https://evil.example/p.png)")
    assert client.get(f"/api/scans/{sid}/triage/ticket-draft?host=evil.example", headers=h).status_code == 422
    d = client.get(f"/api/scans/{sid}/triage/ticket-draft?host=acme.com", headers=h).json()
    assert d["title"] == "[Outsider ASM] acme.com — 1 critical" and d["provider"] is None and d["statuses"] == []
    assert [s.split("\n", 1)[0] for s in d["sections"].values()] == ["## Description", "## Triage", "## Remediation"]
    # a target-controlled title can't mention anyone or embed an image
    assert "@⁠ops" in d["sections"]["description"] and "\\!\\[x\\]" in d["sections"]["description"]
    _set(client, h, GH)
    d = client.get(f"/api/scans/{sid}/triage/ticket-draft?host=acme.com", headers=h).json()
    assert d["provider"] == "github" and d["statuses"] == ["open", "closed"]


def test_create_sends_the_reviewed_draft_with_notes_and_links(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    calls, replies = http
    _finding(sid)
    _set(client, h, GH)
    replies.append({"html_url": GH_URL, "number": 7})
    r = client.post(f"/api/scans/{sid}/triage/ticket", headers=h, json={
        "host": "acme.com", "title": "Fix the admin panel",
        "sections": {"description": "## Description\n\nEdited by hand.", "triage": "", "remediation": "## Remediation\n\n1. Patch"},
        "note": "cc @alice", "links": [{"label": "Runbook", "url": "https://wiki.acme.com/rb"}]})
    assert r.status_code == 201
    sent = calls[0]["body"]
    assert sent["title"] == "Fix the admin panel"
    assert sent["body"] == ("## Description\n\nEdited by hand.\n\n## Remediation\n\n1. Patch\n\n"
                            "## Notes\n\ncc @alice\n\nLinks:\n\n- [Runbook](https://wiki.acme.com/rb)\n\nOpened from Outsider ASM.")


def test_create_without_sections_sends_the_generated_draft(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    calls, replies = http
    _finding(sid)
    _set(client, h, GH)
    replies.append({"html_url": GH_URL, "number": 7})
    assert client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h).status_code == 201
    body = calls[0]["body"]["body"]
    for part in ("## Description", "**1. Open admin panel**", "## Triage", "## Remediation", "### Verify"):
        assert part in body, part


@pytest.mark.parametrize("extra", [
    {"title": ""}, {"title": "x" * 251}, {"sections": {"summary": "x"}}, {"sections": {"description": 5}},
    {"note": "x" * 5001}, {"links": [{"url": "javascript:alert(1)"}]}, {"links": "https://x"},
    {"links": [{"url": "https://x.example/"}] * 21},
])
def test_create_validates_what_it_sends(authed, tools, http, extra):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    _set(client, h, GH)
    assert client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com", **extra}, headers=h).status_code == 422
    assert not http[0]


def test_comment_and_status_endpoints(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    calls, replies = http
    fid = _finding(sid)
    base = f"/api/scans/{sid}/triage"
    assert client.post(f"{base}/ticket-comment", json={"host": "acme.com", "note": "x"}, headers=h).status_code == 409   # no ticket
    _set(client, h, GH)
    replies.append({"html_url": GH_URL, "number": 7})
    client.post(f"{base}/ticket", json={"host": "acme.com"}, headers=h)
    del calls[:]
    assert client.post(f"{base}/ticket-comment", json={"host": "acme.com"}, headers=h).status_code == 422             # nothing to say
    r = client.post(f"{base}/ticket-comment", json={"host": "acme.com", "note": "Patch scheduled",
                                                     "links": [{"url": "https://chg.acme.com/42"}]}, headers=h)
    assert r.status_code == 201 and calls[0]["body"] == {"body": "Patch scheduled\n\nLinks:\n\n- [https\\://chg.acme.com/42](https://chg.acme.com/42)"}
    assert client.post(f"{base}/ticket-state", json={"host": "acme.com", "status": "in_progress"}, headers=h).status_code == 422
    status = lambda: {f["id"]: f["status"] for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]}[fid]  # noqa: E731
    replies.append({"state": "closed"})
    r = client.post(f"{base}/ticket-state", json={"host": "acme.com", "status": "closed"}, headers=h)
    assert r.status_code == 200 and r.json()["state"] == "closed" and r.json()["resolved"] == 1 and status() == "resolved"
    replies.append({"state": "open"})
    r = client.post(f"{base}/ticket-state", json={"host": "acme.com", "status": "open"}, headers=h)
    assert r.json()["reopened"] == 1 and status() == "observation"


def test_a_typed_in_ticket_cant_be_written_to(authed, tools, http):  # noqa: F811
    client, h, sid = ready_scan(authed, tools)
    _set(client, h, GH)
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": ["acme.com"], "ticket": "OPS-12"}, headers=h).status_code == 200
    r = client.post(f"/api/scans/{sid}/triage/ticket-state", json={"host": "acme.com", "status": "closed"}, headers=h)
    assert r.status_code == 409 and "typed in" in r.text and not http[0]


def test_ai_suggests_escaped_advisory_steps(authed, tools, monkeypatch):  # noqa: F811
    from asm import ai
    client, h, sid = ready_scan(authed, tools)
    _finding(sid)
    url = f"/api/scans/{sid}/triage/ticket-ai"
    assert client.post(url, json={"host": "acme.com"}, headers=h).status_code == 400          # no model set up
    seen = {}

    def fake_chat(provider, secrets, model, system, user, **kw):
        seen["user"] = user
        return seen.get("reply", "Here you go:\n1. Patch the panel\n2) Ask @ops to check https://evil.example/x\nThanks")

    monkeypatch.setattr(ai, "resolve_assigned", lambda db: ({"id": "p1", "kind": "ollama"}, "llama3"))
    monkeypatch.setattr(ai, "chat", fake_chat)
    assert client.post(url, json={"host": "evil.example"}, headers=h).status_code == 422
    r = client.post(url, json={"host": "acme.com"}, headers=h)
    assert r.status_code == 200 and r.json()["model"] == "llama3"
    assert r.json()["content"] == (f"{ai.TICKET_AI_HEADING}\n\n1. Patch the panel\n"
                                   "2. Ask @⁠ops to check https\\://evil.example/x")      # the model can't link or mention
    assert "Issue 1: Open admin panel (severity critical" in seen["user"]
    seen["reply"] = "I can't help with that."
    r = client.post(url, json={"host": "acme.com"}, headers=h)
    assert r.status_code == 502 and "numbered steps" in r.text


def test_brief_endpoint(authed, tools, http):  # noqa: F811
    """The remediation brief (#194): the ticket facts plus the host's priority score (the golden test checks it matches Assets)."""
    client, h, sid = ready_scan(authed, tools)
    _finding(sid, "Open admin panel", severity="critical")
    assert client.get(f"/api/scans/{sid}/triage/brief?host=evil.example", headers=h).status_code == 422
    assert client.get(f"/api/scans/{sid}/triage/brief", headers=h).status_code == 422
    b = client.get(f"/api/scans/{sid}/triage/brief?host=acme.com", headers=h).json()
    assert b["host"] == "acme.com" and b["counts"] == {"critical": 1} and set(b["issues"][0]["guidance"]) == {"what", "why", "fix"}
    assert 0 < b["risk"]["score"] <= 100 and b["risk"]["band"] in ("critical", "high", "medium", "low")


def test_work_stage_priority_and_actions_follow_the_triage_state(authed, tools, http):  # noqa: F811
    """#205: the triage list and the brief carry the same stage, priority and SLA clock, and they move as the analyst works."""
    client, h, sid = ready_scan(authed, tools)
    _finding(sid, "Open admin panel", severity="critical")
    base = f"/api/scans/{sid}/triage"
    row = lambda: next(x for x in client.get(base, headers=h).json()["hosts"] if x["host"] == "acme.com")  # noqa: E731
    w = row()["work"]
    assert w["stage"] == "identify" and w["priority"] in ("P1", "P2", "P3")          # unidentified is never buried
    assert client.put(base, json={"hosts": ["acme.com"], "decision": "ours_unrecorded"}, headers=h).status_code == 200
    assert row()["work"]["stage"] == "owner"
    assert client.put(base, json={"hosts": ["acme.com"], "owner": "a@example.com"}, headers=h).status_code == 200
    assert row()["work"]["stage"] == "escalate"
    assert client.put(base, json={"hosts": ["acme.com"], "ticket": "OPS-9"}, headers=h).status_code == 200
    assert row()["work"]["stage"] == "waiting"
    full = client.get(f"{base}/brief?host=acme.com", headers=h).json()
    assert full["ticket"] == {"url": "OPS-9", "state": None}      # the card's Create / Manage ticket button reads this
    b = full["work"]
    assert b["stage"] == "waiting" and b["priority"] == row()["work"]["priority"]
    assert b["actions"][-1]["text"].startswith("Reply") and len(b["actions"]) >= 2
    assert client.put(base, json={"hosts": ["acme.com"], "decision": "not_ours"}, headers=h).status_code == 200
    assert row()["work"]["stage"] == "closed" and row()["work"]["priority"] is None
