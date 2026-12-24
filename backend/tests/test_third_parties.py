"""The third-party list (#392): built from stored page references and DNS records, never from a request."""
import re

from hypothesis import given, strategies as st

from asm.app import state
from asm.third_parties import USES, third_parties
from test_pipeline import ready_scan, tools  # noqa: F401

ROOTS = ["acme.com", "acme.co.uk"]


def kinds(parties):
    return {p["domain"]: [u["kind"] for u in p["uses"]] for p in parties}


def test_one_row_per_supplier_with_the_most_serious_use_first():
    got = third_parties(ROOTS, [("www.acme.com", "script", "js.tags.example"), ("shop.acme.com", "script", "cdn.tags.example"), ("shop.acme.com", "style", "fonts.example"),
                                ("shop.acme.com", "form", "pay.example"), ("www.acme.com", "style", "js.tags.example")], [])
    assert [p["domain"] for p in got] == ["tags.example", "pay.example", "fonts.example"]
    assert got[0] == {"domain": "tags.example", "uses": [{"kind": "script", "hosts": 2}, {"kind": "style", "hosts": 1}],
                      "hosts": ["shop.acme.com", "www.acme.com"], "hosts_total": 2}


def test_dns_shows_who_hosts_you_answers_for_you_and_handles_your_mail():
    got = third_parties(ROOTS, [], [("acme.com", "NS", "ns1.dns.example."), ("acme.com", "MX", "10 mx.mail.example."), ("acme.co.uk", "MX", "mx2.mail.example"),
                                    ("blog.acme.com", "CNAME", "acme.host.example"), ("acme.com", "A", "192.0.2.1"),
                                    ("acme.com", "TXT", '"v=spf1 include:_spf.send.example ip4:192.0.2.0/24"'),
                                    ("acme.com", "TXT", "note include:not-spf.example")])
    assert kinds(got) == {"dns.example": ["dns"], "mail.example": ["mail_in"], "send.example": ["mail_out"], "host.example": ["hosting"]}


def test_your_own_domains_and_mere_mentions_are_left_out():
    assert third_parties(ROOTS, [("www.acme.com", "script", "static.acme.co.uk"), ("www.acme.com", "mention", "news.example"), ("www.acme.com", "script", "192.0.2.9")],
                         [("acme.com", "NS", "ns1.acme.com"), ("192.0.2.1", "PTR", "host.isp.example"), ("other.example", "CNAME", "x.host.example")]) == []


def test_a_look_alike_of_your_domain_is_a_third_party():
    assert kinds(third_parties(ROOTS, [("www.acme.com", "script", "cdn.notacme.com")], [])) == {"notacme.com": ["script"]}


def senders(*spf):
    return {d for v in spf for d, k in kinds(third_parties(ROOTS, [], [("acme.com", "TXT", v)])).items() if k == ["mail_out"]}


def test_only_the_parts_of_an_spf_record_that_count_are_read():
    assert senders("v=spf1 redirect=_spf.other.example") == {"other.example"}
    assert senders("v=spf1 -all redirect=_spf.old.example include:_spf.late.example") == set()         # nothing after "all" is used (RFC 7208)
    assert senders("v=spf1 ?include:_spf.maybe.example -include:_spf.no.example ~all") == set()
    assert senders("v=spf1 include:%{i}._ip.%{h}._ehlo.%{d}._spf.checker.example ~all") == {"checker.example"}


def test_unrelated_suppliers_are_not_merged_and_yours_are_not_listed():
    page = [("www.acme.com", "script", t) for t in ("cdn.foo.co.th", "someone.github.io", "bucket-x.s3.amazonaws.com", "cdn.b\u00fccher.example")]
    assert set(kinds(third_parties(ROOTS, page, []))) == {"foo.co.th", "someone.github.io", "bucket-x.s3.amazonaws.com", "xn--bcher-kva.example"}
    assert third_parties(["app.acme.com"], [("app.acme.com", "script", "static.acme.com")], []) == []


def test_whoever_answers_your_dns_comes_first_and_excluded_hosts_are_left_out():
    refs = [("www.acme.com", "script", "js.tags.example"), ("old.acme.com", "script", "js.gone.example")]
    got = third_parties(ROOTS, refs, [("acme.com", "NS", "ns1.dns.example")], ["old.acme.com"])
    assert [p["domain"] for p in got] == ["dns.example", "tags.example"]


NAMES = st.text(max_size=30) | st.sampled_from(["js.tags.example", "b\u00fccher.example", "x.co.th", "-a.example", "a..example", "<b>.example"])


@given(st.lists(st.tuples(st.text(max_size=12) | st.just("www.acme.com"), st.sampled_from(["script", "form", "mention"]), NAMES)),
       st.lists(st.tuples(st.just("acme.com"), st.sampled_from(["NS", "MX", "CNAME", "TXT", "A"]), NAMES | NAMES.map(lambda t: "v=spf1 include:" + t))))
def test_odd_values_never_raise_or_reach_the_list(refs, dns):
    got = third_parties(ROOTS, [*refs, ("www.acme.com", "script", "cdn.sure.example")], dns)
    assert "sure.example" in kinds(got)
    for p in got:
        assert re.fullmatch(r"[a-z0-9_.-]+", p["domain"]) and p["uses"] and all(u["kind"] in USES for u in p["uses"])


def test_the_route_reads_the_scan_and_knows_your_other_domains(authed, tools):  # noqa: F811
    client, _, sid = ready_scan(authed, tools)
    db = state.db()
    db.run("INSERT INTO scope_items (scan_id, value, kind, grp, decision, third_party) VALUES (?, 'acme-shop.example', 'related', 'x', 'included', 0)", sid)
    for host, kind, target in (("www.acme.com", "script", "js.tags.example"), ("www.acme.com", "script", "acme-shop.example")):
        db.run("INSERT INTO web_refs (scan_id, host, kind, target) VALUES (?, ?, ?, ?)", sid, host, kind, target)
    db.close()
    r = client.get(f"/api/scans/{sid}/third-parties")
    assert r.status_code == 200 and [p["domain"] for p in r.json()["parties"]] == ["tags.example"]
    assert client.get("/api/scans/nope/third-parties").status_code == 404
