"""The scan-results view: one place derives counts, issues, link meanings and changes, and every reader agrees."""
from asm import findings, reports
from asm.app import state
from asm.scan_view import ScanView, build_issues, issue_key, tags_for

from test_pipeline import tools  # noqa: F401  (fixture)
from test_results import finished_scan  # noqa: F401


def _f(id, area, sev, title, host, tool, status="observation", **kw):
    return {"id": id, "area": area, "severity": sev, "title": title, "host": host, "hosts": [host] if host else [],
            "source_tool": tool, "status": status, "kev": kw.get("kev", False), "epss": kw.get("epss"),
            "cves": kw.get("cves", []), "evidence_ref": kw.get("ev")}


def test_issues_group_by_area_and_group_at_worst_severity():
    fs = [
        _f(1, "web", "medium", "CSP Header Not Set (3 instances)", "a.acme.com", "zap"),
        _f(2, "web", "high", "CSP Header Not Set", "b.acme.com", "zap"),
        _f(3, "web", "low", "CSP Header Not Set", "a.acme.com", "zap"),
        _f(4, "tls", "medium", "CSP Header Not Set", "c.acme.com", "zap"),           # same words, other area: its own issue
        _f(5, "web", "critical", "CSP Header Not Set", "d.acme.com", "zap", status="false_positive"),
    ]
    issues = {i["key"]: i for i in build_issues(fs)}
    web = issues["web|CSP Header Not Set"]
    assert web["severity"] == "high"                                      # worst open member, not the false positive
    assert web["count"] == 2 and web["findings"] == 3 and web["fid"] == 1
    assert web["by_severity"] == {"medium": 1, "high": 1, "low": 1}
    assert issues["tls|CSP Header Not Set"]["count"] == 1 and len(issues) == 2


def test_cipher_suite_findings_share_one_tls_issue():
    host = "tls.acme.com"
    ciphers = [
        _f(1, "tls", "low", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", host, "testssl"),
        _f(2, "tls", "low", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", host, "testssl"),
        _f(3, "tls", "low", "SSL_RSA_WITH_RC4_128_SHA", host, "testssl"),
    ]
    certificate = _f(4, "tls", "high", "Certificate expired", host, "testssl")
    issues = build_issues([*ciphers, certificate])
    cipher_key = "tls|Weak or legacy TLS cipher configuration"

    assert {issue_key(f) for f in ciphers} == {cipher_key}
    cipher_issue = next(issue for issue in issues if issue["key"] == cipher_key)
    assert cipher_issue["title"] == "Weak or legacy TLS cipher configuration"
    assert cipher_issue["findings"] == len(ciphers)
    assert issue_key(certificate) != cipher_key
    assert len(issues) == 2


def test_tags_define_takeover_once():
    assert "takeover" in tags_for(_f(1, "exposure", "medium", "Dangling CNAME", "x.acme.com", "baddns-live"))
    assert "takeover" not in tags_for(_f(2, "exposure", "low", "Dangling CNAME (unlikely)", "x.acme.com", "dnsreaper"))
    assert "kev" in tags_for(_f(3, "vulns", "high", "Known-exploited vulnerability reported: CVE-1", "x", "intel-cve", kev=True))


def test_overview_counts_match_the_list_their_link_opens(authed, tools):
    """Regression: the "N dangling DNS" reason counted three tools; the UI filter it linked to matched two."""
    client, h, sid = finished_scan(authed, tools)
    db = state.db()
    try:
        findings.record(db, sid, "exposure", "high", "Dangling CNAME to gone.example, possible takeover",
                        "old.acme.com", "baddns-live")
        findings.record(db, sid, "exposure", "low", "Dangling CNAME (unlikely)", "low.acme.com", "dnsreaper")
    finally:
        db.close()
    o = client.get(f"/api/scans/{sid}/overview").json()
    body = client.get(f"/api/scans/{sid}/findings").json()
    reason = next(r for r in o["reasons"] if "dangling DNS" in r["text"])
    assert reason["link"] == {"tab": "findings", "filter": {"tag": "takeover"}}
    listed = [f for f in body["findings"] if "takeover" in f["tags"] and f["status"] != "false_positive"]
    assert reason["count"] == len({h for f in listed for h in f["hosts"]}) == o["values"]["takeover_risks"]
    assert "old.acme.com" in {h for f in listed for h in f["hosts"]}                 # baddns-live counted and listed
    assert "low.acme.com" not in {h for f in listed for h in f["hosts"]}             # low dnsReaper neither
    # every overview link into findings uses a tag, an issue or plain fields the UI only matches
    for link in [r["link"] for r in o["reasons"]] + [c["link"] for c in o["cards"]] + [t["link"] for t in o["top_risks"]]:
        if link["tab"] == "findings":
            assert set(link["filter"]) <= {"tag", "issue", "severity", "area", "tool", "q"}, link
            assert link["filter"].get("tool") not in ("takeover", "internetdb"), link
    # top risks point at issues the findings list knows
    keys = {i["key"] for i in body["issues"]}
    assert all(t["link"]["filter"]["issue"] in keys for t in o["top_risks"])
    assert all(f["issue"] in keys for f in body["findings"] if f["status"] != "false_positive")


def test_false_positive_takeover_no_longer_marks_the_asset(authed, tools):
    client, h, sid = finished_scan(authed, tools)
    body = client.get(f"/api/scans/{sid}/findings").json()
    tk = [f for f in body["findings"] if "takeover" in f["tags"]]
    assert tk
    for f in tk:
        assert client.request("PATCH", f"/api/scans/{sid}/findings", json={"ids": [f["id"]], "status": "false_positive", "reason": "version", "note": "checked"}, headers=h).status_code == 200
    db = state.db()
    try:
        assert ScanView.load(db, sid).hosts_tagged("takeover") == set()
    finally:
        db.close()


def test_digest_and_report_compare_with_previous_scan(authed, tools):
    """Regression: the Copy-for-AI digest read overview["previous"], which only the /overview route set."""
    client, h, sid1 = finished_scan(authed, tools)
    client, h, sid2 = finished_scan(authed, tools)
    db = state.db()
    try:
        d = reports.collect(db, sid2)
    finally:
        db.close()
    assert d["overview"]["previous"]["id"] == sid1
    assert d["changes"]["against"]["id"] == sid1
    md = reports.ai_digest(d, "md")
    assert "compared with" in md
    # the report's findings section and the digest group by the same issues
    import json as _json
    digest = _json.loads(reports.ai_digest(d, "json", preamble=False))
    titles = {m["finding"] for m in digest["material_findings"]}
    assert titles == {i["title"] for i in d["issues"] if i["severity"] in ("critical", "high", "medium")}


def test_report_routes_default_to_a_real_kind(authed, tools):
    """Regression: preview and build defaulted to kind="board", which isn't a report kind (422)."""
    client, h, sid = finished_scan(authed, tools)
    r = client.get(f"/api/scans/{sid}/report/preview")
    assert r.status_code == 200 and r.json()["kind"] == "master"


def test_finding_paths_use_the_same_issue_as_the_detail(authed, tools):
    """The kill chains shown on a finding come from its issue (area + group), like the detail and the list."""
    client, h, sid = finished_scan(authed, tools)
    body = client.get(f"/api/scans/{sid}/findings").json()
    paths = {p["id"] for p in client.get(f"/api/scans/{sid}/attack-paths").json()["paths"]}
    for f in body["findings"][:10]:
        r = client.get(f"/api/scans/{sid}/findings/{f['id']}/paths")
        assert r.status_code == 200
        assert {p["id"] for p in r.json()["paths"]} <= paths
        assert all("mitre_links" in p and len(p["mitre_links"]) == len(p["mitre"]) for p in r.json()["paths"])   # the finding page shows each chain's techniques
    assert client.get(f"/api/scans/{sid}/findings/99999999/paths").status_code == 404


def test_graph_links_a_finding_to_every_host_it_affects(authed, tools):
    """Regression: the entity graph read findings.host (the first host only), so a CVE matched on three
    hosts was linked to one, and attack paths through the other two were never considered."""
    from asm.graph import build_graph
    client, h, sid = finished_scan(authed, tools)
    db = state.db()
    try:
        hosts = [r["host"] for r in db.all("SELECT host FROM assets WHERE scan_id = ? ORDER BY host", sid)][:3]
        assert len(hosts) >= 2
        fid = findings.record(db, sid, "vulns", "high", "Known-exploited vulnerability reported: CVE-2024-0001",
                              hosts, "intel-cve", kev=True)
        g = build_graph(db, sid)
    finally:
        db.close()
    linked = {e.src for e in g.edges if e.dst == f"finding:{fid}" and e.rel == "has_finding"}
    assert linked == {f"host:{x}" for x in hosts}
