"""Issue #32: the ServiceNow incident adapter, against a local fake Table API (tests/fake_servicenow.py).

Never a real instance: every call here goes to 127.0.0.1.
"""
import pytest

from fake_servicenow import PASSWORD, USER, FakeServiceNow
from test_pipeline import ready_scan, tools  # noqa: F401  (fixture)
from test_tickets import _set
from asm import findings, tickets
from asm.tickets import servicenow
from asm.tickets.compose import to_text


@pytest.fixture
def sn():
    fake = FakeServiceNow().start()
    yield fake
    fake.stop()


def creds(fake, **kw):
    return {"servicenow_instance": fake.url, "servicenow_user": USER, "servicenow_password": PASSWORD, **kw}


def create(c):
    return servicenow.create_issue(c, title="[Outsider ASM] acme.com", body="## Description\n\n- critical: Open admin panel")


def test_selected_by_preference_auto_detect_and_url(sn):
    assert tickets.get_provider(creds(sn)).key == "servicenow"
    assert tickets.get_provider({"github_token": "x", "github_repo": "a/b", **creds(sn)}).key == "github"   # auto-detect order
    assert tickets.get_provider({"github_token": "x", "github_repo": "a/b", **creds(sn), "ticket_provider": "servicenow"}).key == "servicenow"
    assert tickets.get_provider(url=f"{sn.url}/incident.do?sysparm_query=number=INC0010001").key == "servicenow"
    assert set(servicenow.cred_keys) <= set(tickets.CRED_KEYS)


def test_create_opens_an_incident(sn):
    out = create(creds(sn, servicenow_assignment_group="Security Ops"))
    assert out == {"url": f"{sn.url}/incident.do?sysparm_query=number=INC0010001", "ref": "INC0010001", "provider": "servicenow"}
    body = sn.requests[-1]["body"]
    assert body["short_description"] == "[Outsider ASM] acme.com" and body["assignment_group"] == "Security Ops"
    assert body["description"] == "DESCRIPTION\n\n- critical: Open admin panel"     # plain text, same structure


def test_create_without_a_group_leaves_it_to_the_instance(sn):
    create(creds(sn))
    assert "assignment_group" not in sn.requests[-1]["body"]


@pytest.mark.parametrize("state,want", [("1", "open"), ("2", "open"), ("3", "open"), ("6", "closed"), ("7", "closed"),
                                        ("8", "unknown")])
def test_status_maps_incident_states(sn, state, want):
    url = create(creds(sn))["url"]
    sn.set_state("INC0010001", state)
    assert servicenow.issue_status(creds(sn), url) == want


def test_bad_credentials_are_explained(sn):
    with pytest.raises(tickets.ConnectorError) as e:
        create(creds(sn, servicenow_password="wrong"))
    assert e.value.status == 502 and "rejected the user or password" in e.value.message
    assert servicenow.issue_status(creds(sn, servicenow_password="wrong"), f"{sn.url}/incident.do?sysparm_query=number=INC0010001") == "unknown"


def test_unreachable_instance_is_an_error_not_a_crash():
    c = {"servicenow_instance": "http://127.0.0.1:9", "servicenow_user": USER, "servicenow_password": PASSWORD}
    with pytest.raises(tickets.ConnectorError) as e:
        create(c)
    assert e.value.status == 502
    assert servicenow.issue_status(c, "http://127.0.0.1:9/incident.do?sysparm_query=number=INC0010001") == "unknown"


@pytest.mark.parametrize("url", ["http://acme.service-now.com", "ftp://acme.service-now.com", "https://acme.service-now.com/now/nav",
                                 "acme.service-now.com", "https://"])
def test_instance_url_must_be_an_https_site(url):
    c = {"servicenow_instance": url, "servicenow_user": USER, "servicenow_password": PASSWORD}
    with pytest.raises(tickets.ConnectorError) as e:
        create(c)
    assert e.value.status == 422


def test_status_never_sends_credentials_to_another_instance(sn):
    assert servicenow.issue_status(creds(sn), "https://evil.example/incident.do?sysparm_query=number=INC0010001") == "unknown"
    assert sn.requests == []


def test_unknown_number_is_unknown(sn):
    assert servicenow.issue_status(creds(sn), f"{sn.url}/incident.do?sysparm_query=number=INC9999999") == "unknown"


def test_missing_creds(sn):
    with pytest.raises(tickets.ConnectorError) as e:
        create({"servicenow_instance": sn.url})
    assert e.value.status == 409 and sn.requests == []


def test_create_close_and_reopen_through_the_app(authed, tools, sn):  # noqa: F811
    """The whole loop: Create ticket on a host, close the incident, poll, findings resolved; reopen, back."""
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    _set(client, h, creds(sn))
    db = state.db()
    try:
        fid = findings.record(db, sid, "vulns", "critical", "Open admin panel", "acme.com", "test-tool")
    finally:
        db.close()
    r = client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h)
    assert r.status_code == 201 and r.json()["provider"] == "servicenow" and r.json()["ref"] == "INC0010001"
    poll = lambda: client.get(f"/api/scans/{sid}/triage/ticket-status?host=acme.com", headers=h).json()  # noqa: E731
    status = lambda: {f["id"]: f["status"] for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]}[fid]  # noqa: E731
    assert poll()["state"] == "open" and status() == "observation"
    sn.set_state("INC0010001", "6")
    assert poll()["resolved"] == 1 and status() == "resolved"
    sn.set_state("INC0010001", "2")
    assert poll()["reopened"] == 1 and status() == "observation"


# ---- write-back (#169): work notes and state ---------------------------------------------------------------------------

def test_comment_is_a_work_note_and_status_moves_the_incident(sn):
    c = creds(sn)
    url = create(c)["url"]
    servicenow.add_comment(c, url, "See [the change](https://chg.acme.com/42)")
    rec = sn.incidents["INC0010001"]
    assert rec["journal"] == ["See the change (https://chg.acme.com/42)"]               # plain text, link spelled out
    assert servicenow.set_status(c, url, "closed", note="Patched to 13.1-51") == "closed"
    assert (rec["state"], rec["close_code"], rec["close_notes"]) == ("6", servicenow.CLOSE_CODE, "Patched to 13.1-51")
    assert servicenow.set_status(c, url, "open", note="Still exposed") == "open"
    assert rec["state"] == "2" and rec["journal"][-1] == "Still exposed"
    assert servicenow.set_status(c, url, "in_progress") == "open"
    assert servicenow.set_status(c, url, "closed") == "closed" and rec["close_notes"] == "Resolved from Outsider ASM."


def test_a_long_body_is_cut_in_the_description_and_kept_whole_in_a_work_note(sn):
    body = "## Description\n\n" + "\n".join(f"- finding {i}: " + "x" * 80 for i in range(100))
    servicenow.create_issue(creds(sn), title="T", body=body)
    rec = sn.incidents["INC0010001"]
    assert len(rec["description"]) <= 4000 and rec["description"].endswith(servicenow.MORE)
    assert rec["journal"] == [to_text(body)] and len(rec["journal"][0]) > 4000


def test_write_back_never_sends_credentials_to_another_instance(sn):
    with pytest.raises(tickets.ConnectorError) as e:
        servicenow.add_comment(creds(sn), "https://evil.example/incident.do?sysparm_query=number=INC0010001", "x")
    assert e.value.status == 422 and sn.requests == []


def test_write_back_to_an_unknown_incident_is_a_404(sn):
    with pytest.raises(tickets.ConnectorError) as e:
        servicenow.set_status(creds(sn), f"{sn.url}/incident.do?sysparm_query=number=INC9999999", "closed")
    assert e.value.status == 404


def test_close_from_the_console_resolves_the_findings(authed, tools, sn):  # noqa: F811
    from asm.app import state
    client, h, sid = ready_scan(authed, tools)
    _set(client, h, creds(sn))
    db = state.db()
    try:
        fid = findings.record(db, sid, "vulns", "critical", "Open admin panel", "acme.com", "test-tool")
    finally:
        db.close()
    assert client.post(f"/api/scans/{sid}/triage/ticket", json={"host": "acme.com"}, headers=h).status_code == 201
    r = client.post(f"/api/scans/{sid}/triage/ticket-state", json={"host": "acme.com", "status": "closed", "note": "Fixed"}, headers=h)
    assert r.status_code == 200 and r.json()["resolved"] == 1
    assert sn.incidents["INC0010001"]["state"] == "6"
    st = {f["id"]: f["status"] for f in client.get(f"/api/scans/{sid}/findings", headers=h).json()["findings"]}[fid]
    assert st == "resolved"
    assert client.get(f"/api/scans/{sid}/triage/ticket-status?host=acme.com", headers=h).json()["state"] == "closed"
