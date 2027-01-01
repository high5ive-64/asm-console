"""The finding's Triage page: web references, declared dependencies (typed, CSV, ServiceNow), the owner's chosen actions
and the brief's suggestions and context. Never a real ServiceNow: the local fake only."""
import json

import pytest

from fake_servicenow import PASSWORD, USER, FakeServiceNow
from test_pipeline import tools  # noqa: F401  (fixture)
from test_results import finished_scan
from test_tickets import _set
from asm import cmdb, host_links
from asm.scan_run.intake import _finding
from asm.tickets import ConnectorError, servicenow
from asm.webrefs import MAX_PER_HOST, extract_refs

SN = lambda fake: {"servicenow_instance": fake.url, "servicenow_user": USER, "servicenow_password": PASSWORD}  # noqa: E731


@pytest.fixture
def sn():
    fake = FakeServiceNow().start()
    yield fake
    fake.stop()


def _brief(client, h, sid, host):
    return client.get(f"/api/scans/{sid}/triage/brief?host={host}", headers=h)


def _db():
    from asm.app import state
    return state.db()


# ---- web references ---------------------------------------------------------------------------------------------

PAGE = """<html><head>
<script src="https://cdn.vendor.net/lib.js"></script><script src="/local.js"></script>
<link rel="stylesheet" href="//fonts.vendor.net/a.css">
<script>fetch("https://api.acme.com/v1/items"); var ns = "http://www.w3.org/2000/svg";</script>
</head><body><form action="https://pay.partner.io/start"></form><iframe src="https://maps.vendor.net/x"></iframe>
<a href="https://10.0.0.5/admin">ip</a><a href="https://www.acme.com/">self</a></body></html>"""


def test_a_page_yields_each_kind_of_reference_but_never_itself_a_namespace_or_an_ip():
    refs = extract_refs("www.acme.com", "https://www.acme.com/", {"url": "https://sso.acme.com/login", "body": PAGE})
    assert refs == {("redirect", "sso.acme.com"), ("script", "cdn.vendor.net"), ("style", "fonts.vendor.net"),
                    ("form", "pay.partner.io"), ("frame", "maps.vendor.net"), ("mention", "api.acme.com")}


def test_no_redirect_when_the_final_address_is_the_same_host_and_a_huge_page_is_capped():
    assert extract_refs("a.acme.com", "https://a.acme.com/", {"url": "https://a.acme.com/home", "body": ""}) == set()
    body = "".join(f'<script src="https://h{i}.vendor.net/x.js"></script>' for i in range(MAX_PER_HOST + 30))
    assert len(extract_refs("a.acme.com", "https://a.acme.com/", {"url": "https://a.acme.com/", "body": body})) == MAX_PER_HOST


def test_a_full_page_drops_mentions_first_and_only_a_stylesheet_is_a_style():
    links = "".join(f"<a href='https://h{i}.news.example/'>x</a>" for i in range(MAX_PER_HOST + 5))
    page = lambda body: extract_refs("a.acme.com", "https://a.acme.com/", {"url": "https://a.acme.com/", "body": body})  # noqa: E731
    assert ("script", "js.vendor.example") in page(links + '<script src="https://js.vendor.example/x.js"></script>')
    assert page("""<link rel="canonical" href="https://other.example/"><link rel=dns-prefetch href="//dns.example">
                   <link href='https://css.example/a.css' rel='preload stylesheet'><link rel="modulepreload" href="https://mod.example/m.js">
                   <link rel="preload" as="script" href="https://pre.example/p.js">""") == {
        ("mention", "other.example"), ("style", "css.example"), ("script", "mod.example"), ("script", "pre.example")}


# ---- declared dependencies --------------------------------------------------------------------------------------

@pytest.mark.parametrize("args, message", [
    (("", "depends on", "x"), "host is required"),
    (("not a host!", "depends on", "x"), "not a host name"),
    (("a.acme.com", "likes", "x"), "relation must be"),
    (("a.acme.com", "depends on", " "), "target is required"),
    (("a.acme.com", "depends on", "a.acme.com"), "cannot depend on itself"),
    (("a.acme.com", "depends on", "x" * 201), "longer than 200"),
])
def test_a_bad_link_says_what_is_wrong(args, message):
    with pytest.raises(ValueError, match=message):
        host_links.clean(*args)


def test_clean_accepts_spellings_and_trims():
    assert host_links.clean(" WWW.Acme.com. ", "Used By", "  Billing   batch  job ", " nightly ") == (
        "www.acme.com", "used_by", "Billing batch job", "nightly")


def test_the_api_adds_lists_in_the_brief_and_removes_a_link(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    host = sorted(a["host"] for a in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"])[0]
    body = {"host": host, "relation": "depends_on", "target": "Payments DB", "note": "Confirmed by Priya"}
    assert client.post("/api/host-links", json=body, headers=h).json() == {"added": True}
    assert client.post("/api/host-links", json=body, headers=h).json() == {"added": False}     # the same link twice is one
    ctx = _brief(client, h, sid, host).json()["context"]
    mine = [x for x in ctx["upstream"] if x["kind"] == "declared"]
    assert [(x["label"], x["note"], x["source"], x["rel"], x["target"]) for x in mine] == [
        ("Depends on Payments DB", "Confirmed by Priya", "manual", "depends_on", "Payments DB")]
    assert client.request("DELETE", "/api/host-links", json=body, headers=h).json() == {"removed": 1}
    ctx = _brief(client, h, sid, host).json()["context"]
    assert not [x for x in ctx["upstream"] + ctx["downstream"] if x["kind"] == "declared"]
    assert client.post("/api/host-links", json={**body, "relation": "nope"}, headers=h).status_code == 422
    assert client.post("/api/host-links", data=b"{", headers=h).status_code == 400


def test_csv_import_skips_the_header_and_reports_bad_rows_without_failing(authed):
    client, h, _ = authed
    text = ("host,relation,target,note\n"
            "www.acme.com,depends on,Payments DB,from the wiki\n"
            "www.acme.com,used by,Customer Portal\n"
            "# a comment\n"
            "bad host,depends on,X\n"
            "api.acme.com,runs on,Y\n")
    r = client.post("/api/host-links/import", data=text.encode(), headers=h)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["added"] == 2 and out["skipped"] == 2 and len(out["errors"]) == 2
    db = _db()
    try:
        rows = [tuple(x) for x in db.all("SELECT host, relation, target, source FROM host_links ORDER BY relation")]
    finally:
        db.close()
    assert rows == [("www.acme.com", "depends_on", "Payments DB", "csv"), ("www.acme.com", "used_by", "Customer Portal", "csv")]


# ---- ServiceNow relationships -----------------------------------------------------------------------------------

REC = [{"name": "bench-web", "fqdn": "www.acme.com"}, {"name": "api.acme.com"}, {"name": "shared-lb", "ip": "203.0.113.10"}]
REL = [{"parent": "bench-web", "child": "Payments DB", "type": "Depends on::Used by"},
       {"parent": "Customer Portal", "child": "api.acme.com", "type": "Runs on::Runs"},
       {"parent": "shared-lb", "child": "Other", "type": "Depends on::Used by"}]


def test_relationships_become_links_only_for_cis_matched_by_name_and_keep_servicenow_wording():
    rows = cmdb.link_rows(REC, REL, ["www.acme.com", "api.acme.com"])
    assert sorted(rows) == [
        ("api.acme.com", "used_by", "Customer Portal", "Runs"),
        ("www.acme.com", "depends_on", "Payments DB", "Depends on"),
    ]


def test_the_relationship_read_is_get_only_and_a_refusal_has_a_readable_reason(sn):
    sn.relations = REL
    out = servicenow.cmdb_relations(SN(sn), ["bench-web", "api.acme.com"])
    assert {(r["parent"], r["child"]) for r in out} == {("bench-web", "Payments DB"), ("Customer Portal", "api.acme.com")}
    assert {q["method"] for q in sn.requests} == {"GET"}
    sn.rel_refused = True
    with pytest.raises(ConnectorError, match="read access to cmdb_rel_ci"):
        servicenow.cmdb_relations(SN(sn), ["bench-web"])


def test_sync_stores_servicenow_links_replaces_only_its_own_and_survives_a_refusal(authed, tools, sn):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    _set(client, h, SN(sn))
    host = sorted(a["host"] for a in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"])[0]
    client.post("/api/host-links", json={"host": host, "relation": "used_by", "target": "Typed by hand"}, headers=h)
    sn.cmdb = [{"name": "ci-" + host, "fqdn": host, "owned_by": "Dana Lee"}]
    sn.relations = [{"parent": "ci-" + host, "child": "Payments DB", "type": "Depends on::Used by"}]
    out = client.post("/api/cmdb/sync", headers=h).json()
    assert out["links"] == 1 and "links_error" not in out
    db = _db()
    try:
        got = {(r["relation"], r["target"], r["source"]) for r in db.all("SELECT relation, target, source FROM host_links WHERE host = ?", host)}
    finally:
        db.close()
    assert got == {("depends_on", "Payments DB", "servicenow"), ("used_by", "Typed by hand", "manual")}

    sn.rel_refused = True                 # no read access to the relationships table: owners still sync, links stay as they were
    out = client.post("/api/cmdb/sync", headers=h)
    assert out.status_code == 200 and "cmdb_rel_ci" in out.json()["links_error"] and "links" not in out.json()
    db = _db()
    try:
        assert db.one("SELECT COUNT(*) AS n FROM host_links WHERE source = 'servicenow'")["n"] == 1
    finally:
        db.close()


# ---- the owner's chosen actions ---------------------------------------------------------------------------------

def _first_with_issues(client, h, sid):
    for a in sorted(x["host"] for x in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"]):
        b = _brief(client, h, sid, a).json()
        if len([x for x in b["work"]["actions"] if x["closes"]]) >= 1:
            return a, b
    raise AssertionError("no host with an action in the seeded scan")


@pytest.mark.parametrize("bad", [{"off": "x"}, {"extra": [""]}, {"extra": ["x" * 501]}, {"off": ["a"] * 31}, {"nope": []}, [1]])
def test_bad_action_choices_are_refused(authed, tools, bad):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    host, _ = _first_with_issues(client, h, sid)
    assert client.put(f"/api/scans/{sid}/triage", json={"hosts": [host], "actions": bad}, headers=h).status_code == 422


def test_ticked_off_and_custom_actions_show_in_the_brief_and_shape_the_ticket(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    host, brief = _first_with_issues(client, h, sid)
    fixes = [a for a in brief["work"]["actions"] if a["closes"]]
    assert all(a["on"] and not a["custom"] for a in brief["work"]["actions"])
    drop = fixes[0]["text"]
    r = client.put(f"/api/scans/{sid}/triage", json={"hosts": [host], "actions": {"off": [drop], "extra": ["Check the load balancer rules"]}}, headers=h)
    assert r.status_code == 200, r.text
    acts = _brief(client, h, sid, host).json()["work"]["actions"]
    by = {a["text"]: a for a in acts}
    assert by[drop]["on"] is False
    assert by["Check the load balancer rules"] == {"text": "Check the load balancer rules", "closes": [], "on": True, "custom": True}
    assert acts[-1]["closes"] == [] and not acts[-1]["custom"] and acts[-1]["on"]                      # the reply-by line stays last
    rem = client.get(f"/api/scans/{sid}/triage/ticket-draft?host={host}", headers=h).json()["sections"]["remediation"]
    assert "Additional actions from the team" in rem and "Check the load balancer rules" in rem
    assert drop not in rem
    # a note-only save leaves the choices alone; an empty choice clears them
    client.put(f"/api/scans/{sid}/triage", json={"hosts": [host], "note": "hello"}, headers=h)
    assert {a["text"] for a in _brief(client, h, sid, host).json()["work"]["actions"] if a["custom"]}
    client.put(f"/api/scans/{sid}/triage", json={"hosts": [host], "actions": {"off": [], "extra": []}}, headers=h)
    again = _brief(client, h, sid, host).json()["work"]["actions"]
    assert all(a["on"] and not a["custom"] for a in again)


COPY = "If anything above exposed a password or key, replace it too: taking the host down does not undo a copy."


@pytest.mark.parametrize("title,tool,kept", [
    ("Exposed environment file (.env) (/.env)", "webfiles", "Then replace every credential it held"),
    ("Exposed Git repository config (/.git/config)", "webfiles", "Then replace every credential it held"),
    ("Credential in a public file: npm registry login (/.npmrc)", "webfiles", "Then replace every credential it held"),
    ("Secret in the site's public code: Stripe live key #ab12cd34", "js-keys", "Rotate the key first"),
    ("Verified Stripe secret in GitHub repository acme/app", "trufflehog", "Rotate the exposed secret immediately"),
    ("Cognito identity pool ID in the site's public code", "js-keys", "Turn off guest"),                  # no secret, but both outlive the host
    ("Public S3 bucket is listable: acme-backups", "buckets", "Confirm the bucket is yours"),
    ("Apache status page open to anyone (/server-status)", "webfiles", None),      # the same tool, no secret
    ("A page about a secret garden", "zap", None),                                  # a word in the title is not evidence
])
def test_a_host_that_should_not_exist_still_needs_its_exposed_secrets_replaced(authed, tools, title, tool, kept):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    host, _ = _first_with_issues(client, h, sid)
    db = _db()
    try:
        _finding(db, sid, "exposure", "high", title, host, tool, "x")
    finally:
        db.close()

    def advice():
        b = _brief(client, h, sid, host).json()
        d = client.get(f"/api/scans/{sid}/triage/ticket-draft?host={host}", headers=h).json()
        return b, d["sections"]["remediation"]

    client.put(f"/api/scans/{sid}/triage", json={"hosts": [host], "decision": "should_not_exist"}, headers=h)
    b, rem = advice()
    texts = [a["text"] for a in b["work"]["actions"]]
    assert texts[0].startswith("Decommission this host") and texts[-1].startswith("Reply by") and texts[-2] == COPY
    assert len(texts) == (4 if kept else 3) and (kept is None or kept in texts[1])
    assert all(t in rem for t in texts[:-1]) and "need no fix" not in rem                    # the ticket asks for the same, word for word
    assert rem.count("\n### ") == len(texts) - 1                                             # the steps, and Verify
    fixes = {f["fix"]: f for f in client.get(f"/api/scans/{sid}/triage", headers=h).json()["fixes"] if host in [x["host"] for x in f["hosts"]]}
    assert set(fixes) == set(texts[:-2])                                                     # the reminder is no fix to count


# ---- suggestions and context in the brief -----------------------------------------------------------------------

def test_the_brief_carries_suggestions_with_reasons_and_a_score_for_each_criticality(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    host, b = _first_with_issues(client, h, sid)
    s = b["suggestions"]
    assert set(s) == {"decision", "criticality", "owners", "cmdb", "risk_if"}
    assert set(s["risk_if"]) == {"crown_jewel", "standard", "low"}
    assert s["risk_if"]["crown_jewel"] >= s["risk_if"]["standard"] >= s["risk_if"]["low"]
    assert s["risk_if"]["standard"] == b["risk"]["score"]                                  # an unset criticality counts as standard
    if s["decision"]:
        assert s["decision"]["reasons"] and s["decision"]["confidence"] in ("high", "medium", "low")
    client.put(f"/api/scans/{sid}/triage", json={"hosts": [host], "decision": "not_ours", "criticality": "low"}, headers=h)
    s2 = _brief(client, h, sid, host).json()["suggestions"]
    assert s2["decision"] is None and s2["criticality"] is None                            # a person's own answer ends the suggestion


def test_the_context_labels_every_line_by_how_well_it_is_known_and_reads_web_references(authed, tools):  # noqa: F811
    client, h, sid = finished_scan(authed, tools)
    hosts = sorted(a["host"] for a in client.get(f"/api/scans/{sid}/assets", headers=h).json()["assets"])
    mine, other = hosts[0], hosts[1]
    db = _db()
    try:
        for host, kind, target in ((mine, "script", "cdn.vendor.net"), (mine, "redirect", other), (other, "script", mine)):
            db.run("INSERT INTO web_refs (scan_id, host, kind, target) VALUES (?, ?, ?, ?)", sid, host, kind, target)
    finally:
        db.close()
    ctx = _brief(client, h, sid, mine).json()["context"]
    assert ctx["summary"] and isinstance(ctx["facts"], list) and "web_checked" in ctx
    kinds = {x["kind"] for x in ctx["upstream"] + ctx["downstream"]}
    assert kinds <= {"fact", "shared", "web", "declared"}
    up = {x["label"]: x for x in ctx["upstream"] if x["kind"] == "web"}
    assert up["Loads scripts from cdn.vendor.net"]["third_party"] is True and "host" not in up["Loads scripts from cdn.vendor.net"]
    assert up[f"Redirects to {other}"]["host"] == other                                    # a host in this scan links through
    assert any(x["kind"] == "web" and x["label"].startswith(f"Referenced by {other}") for x in ctx["downstream"])
    assert json.dumps(ctx)                                                                  # plain data, nothing odd
