"""Enriched ticket bodies (#169): the Markdown subset rendered per provider (compose.py) and the draft (draft.py).

`ASM_UPDATE_GOLDEN=1 python -m pytest tests/test_ticket_compose.py` re-records tests/golden/ticket_draft.md.
"""
import os
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from asm.scan_view import TRIAGE_DECISIONS
from asm.scan_view.work import owner_actions
from asm.tickets import compose, draft
from asm.tickets.compose import WJ, esc, fit, spans, to_adf, to_text

SAMPLE = """## Description

**www.acme.com** runs `nginx 1.2` with [CVE-2024-1](https://nvd.nist.gov/vuln/detail/CVE-2024-1).
Second line of the paragraph.

### Steps

1. Patch
2. Re-scan, see https://acme.com/runbook.

- one
- two
  wrapped"""


def test_markdown_goes_to_github_as_is_and_text_keeps_the_structure():
    assert to_text(SAMPLE) == (
        "DESCRIPTION\n\n"
        "www.acme.com runs nginx 1.2 with CVE-2024-1 (https://nvd.nist.gov/vuln/detail/CVE-2024-1).\n"
        "Second line of the paragraph.\n\n"
        "Steps\n\n"
        "1. Patch\n2. Re-scan, see https://acme.com/runbook.\n\n"
        "- one\n- two wrapped")


def test_adf_has_the_same_structure():
    doc = to_adf(SAMPLE)
    assert [b["type"] for b in doc["content"]] == ["heading", "paragraph", "heading", "orderedList", "bulletList"]
    assert doc["content"][0]["attrs"] == {"level": 2}
    para = doc["content"][1]["content"]
    assert para[0] == {"type": "text", "text": "www.acme.com", "marks": [{"type": "strong"}]}
    assert {"type": "text", "text": "nginx 1.2", "marks": [{"type": "code"}]} in para
    assert {"type": "text", "text": "CVE-2024-1", "marks": [{"type": "link", "attrs": {"href": "https://nvd.nist.gov/vuln/detail/CVE-2024-1"}}]} in para
    assert {"type": "hardBreak"} in para
    step2 = doc["content"][3]["content"][1]["content"][0]["content"]
    assert step2[-2:] == [{"type": "text", "text": "https://acme.com/runbook", "marks": [{"type": "link", "attrs": {"href": "https://acme.com/runbook"}}]},
                          {"type": "text", "text": "."}]                       # trailing punctuation isn't part of the link


def test_a_scan_value_cant_inject_markup_links_images_or_mentions():
    hostile = "admin @ops #12 ![x](https://evil.example/p.png) [click](javascript:alert(1)) **b** `c` <img> www.evil.example"
    md = f"Title: {esc(hostile)}"
    assert all(kind == "text" for kind, _, _ in spans(md))                    # no link, bold or code survives
    assert to_text(md) == f"Title: admin @{WJ}ops #{WJ}12 ![x](https://evil.example/p.png) [click](javascript:alert(1)) **b** `c` <img> www.evil.example"
    assert "@ops" not in md and "#12" not in md                               # GitHub won't mention or cross-link


def test_only_http_links_become_links():
    assert [k for k, _, _ in spans("[x](javascript:alert(1)) [y](ftp://a) [z](https://ok.example)")] == ["text", "link"]


def test_code_spans_neutralise_backticks():
    assert compose.code("a`b") == "`a'b`" and compose.code("") == ""


def test_fit_cuts_at_a_line_and_says_where_the_rest_is():
    text = "\n".join(f"line {i}" for i in range(100))
    out = fit(text, 120, "(more)")
    head = out.split("\n\n")[0]
    assert len(out) <= 120 and out.endswith("\n\n(more)") and text.startswith(head) and head.split("\n")[-1].startswith("line ")
    assert fit("short", 120, "(more)") == "short"


@settings(max_examples=300, deadline=None)
@given(st.text())
def test_renderers_never_fail_and_adf_never_has_empty_text(md):
    to_text(md)
    stack = [to_adf(md)]
    while stack:
        node = stack.pop()
        if node.get("type") == "text":
            assert node["text"]
        stack += node.get("content", [])


# ---- the draft ---------------------------------------------------------------------------------------------------------

def _issue(**kw):
    base = {"fid": 1, "title": "Open admin panel", "area": "web", "tool": "nuclei", "severity": "high", "risk": 70,
            "risk_band": "high", "risk_reasons": ["high severity"], "cves": [], "kev": False, "epss": None, "cvss": None,
            "exploit": None, "confidence": None, "first_seen": "2026-11-01T00:00:00Z", "regression": False,
            "evidence": [], "attack": [], "guidance": {"what": "", "why": "", "fix": ""}, "references": [], "other_hosts": []}
    return {**base, **kw}


T1190 = {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "TA0001", "tactic_name": "Initial Access",
         "url": "https://attack.mitre.org/techniques/T1190/"}
HEADERS_FIX = {"what": "", "why": "Headers stop clickjacking.", "fix": "Add the missing headers."}

CTX = {
    "host": "portal.acme.com",
    "scan": {"id": "scan1", "root_domain": "acme.com", "finished_at": "2026-12-04T10:00:00Z"},
    "asset": {"is_live": True, "http_status": 200, "web_url": "https://portal.acme.com", "ips": ["203.0.113.20"],
              "ports": [80, {"port": 443}], "tech": ["Citrix NetScaler 13.1"], "cdn": False, "third_party": True, "in_cmdb": False},
    "triage": {"decision": "investigating", "owner": "Dana", "team": "Edge", "criticality": "crown_jewel", "note": "Customer portal"},
    "counts": {"critical": 1, "medium": 2},
    "issues": [
        _issue(fid=10, title="Known-exploited CVE-2023-4966", severity="critical", risk=91, risk_band="critical",
               risk_reasons=["critical severity", "crown-jewel asset"], cves=["CVE-2023-4966"], kev=True, epss=0.94, cvss=9.4,
               confidence="confirmed", regression=True, evidence=["203.0.113.20:443"], attack=[T1190],
               guidance={"what": "", "why": "KEV entries are exploited now.", "fix": "Patch to the fixed version."},
               references=[{"label": "CVE-2023-4966", "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-4966", "kind": "cve"}]),
        _issue(fid=11, title="Missing CSP header", severity="medium", risk=40, risk_band="medium", risk_reasons=["medium severity"], guidance=HEADERS_FIX,
               other_hosts=["api.acme.com"], references=[{"label": "CWE-693", "url": "https://cwe.mitre.org/data/definitions/693.html", "kind": "cwe"}]),
        _issue(fid=12, title="Missing X-Frame-Options", severity="medium", risk=38, risk_band="medium", risk_reasons=["medium severity"], guidance=HEADERS_FIX,
               references=[{"label": "CWE-1021", "url": "https://cwe.mitre.org/data/definitions/1021.html", "kind": "cwe"}]),
    ],
    "more_issues": 2,
    "kill_chain": [{"id": "TA0001", "name": "Initial Access", "url": "https://attack.mitre.org/tactics/TA0001/", "count": 3,
                    "techniques": [{"id": "T1190", "name": "Exploit Public-Facing Application", "count": 3, "url": T1190["url"]}]}],
    "paths": [{"title": "KEV breach entry (portal.acme.com)", "category": "breach", "severity": "high", "likelihood": "observed",
               "precondition": "An exposed service has a known-exploited CVE.", "impact": "Initial access.",
               "steps": [{"technique": "Exploit the service", "description": "CVE-2023-4966 is on KEV.",
                          "mitre": [{"id": "T1190", "url": T1190["url"]}]}],
               "recommendation": "Patch and segment the host.", "references": [], "likelihood_reason": ""}],
    "co_hosted": [{"host": "vpn.acme.com", "counts": {"high": 1}}, {"host": "old.acme.com", "counts": {}}],
}

GOLDEN = Path(__file__).parent / "golden" / "ticket_draft.md"


def test_draft_matches_golden():
    d = draft.build(CTX)
    got = f"# {d['title']}\n\n" + draft.document(d["sections"], "cc @dana", [{"label": "Runbook", "url": "https://wiki.acme.com/rb"}]) + "\n"
    if os.environ.get("ASM_UPDATE_GOLDEN") == "1":
        GOLDEN.write_text(got)
    assert got == GOLDEN.read_text()


def test_draft_groups_issues_that_share_a_fix_and_keeps_every_reference():
    rem = draft.build(CTX)["sections"]["remediation"]
    assert "### 2. Missing CSP header; Missing X-Frame-Options (medium, risk 40)" in rem
    assert rem.count("Add the missing headers.") == 1 and "CWE-693" in rem and "CWE-1021" in rem


def test_draft_for_a_host_with_nothing_open():
    d = draft.build({**CTX, "asset": None, "counts": {}, "issues": [], "more_issues": 0, "kill_chain": [], "paths": [], "co_hosted": [],
                     "triage": dict.fromkeys(("decision", "owner", "team", "criticality", "note"))})
    assert d["title"] == "[Outsider ASM] portal.acme.com — no open findings"
    assert "No open findings on this host." in d["sections"]["description"]
    assert "- Decision: not decided yet" in d["sections"]["triage"]


@pytest.mark.parametrize("decision", TRIAGE_DECISIONS)      # every current answer, so a new one can't be missed
def test_draft_names_the_decision_that_was_made(decision):
    text = draft.build({**CTX, "triage": {**CTX["triage"], "decision": decision}})["sections"]["triage"]
    line = next(x for x in text.splitlines() if x.startswith("- Decision: "))
    assert line == f"- Decision: {TRIAGE_DECISIONS[decision] if decision != 'investigating' else 'under investigation'}"


def test_draft_still_names_the_decisions_of_old_scans():
    for decision, label in (("known", "known (expected)"), ("third_party", "third party"), ("decommission", "to decommission"), ("ignore", "ignored")):
        assert f"- Decision: {label}\n" in draft.triage({**CTX, "triage": {**CTX["triage"], "decision": decision}})


@pytest.mark.parametrize("decision", TRIAGE_DECISIONS)
def test_draft_asks_for_what_the_brief_asks_for(decision):
    """#564: a host that shouldn't exist is taken down, not patched. The brief's list is owner_actions."""
    rem = draft.remediation({**CTX, "triage": {**CTX["triage"], "decision": decision}})
    asked = [a["text"] for a in owner_actions(CTX["issues"], decision=decision, due=None) if a["closes"]]
    assert asked and all(text in rem for text in asked)
    assert ("taking the host down does not undo a copy" in rem) is (decision == "should_not_exist")
    for fix in ("Patch to the fixed version.", "Add the missing headers.", "Break the attack paths"):
        assert (fix in rem) is (decision != "should_not_exist")
    assert "### Verify" in rem


def test_a_decommission_with_nothing_open_speaks_of_no_findings():
    rem = draft.remediation({**CTX, "issues": [], "more_issues": 0, "triage": {**CTX["triage"], "decision": "should_not_exist"}})
    assert "Decommission this host" in rem and "above" not in rem and "copy" not in rem
    assert [a["text"] for a in owner_actions([], decision="should_not_exist", due=None)] == ["Decommission this host and remove its DNS record", "Reply to confirm it is done or give a date"]


def test_a_decommission_ticked_off_in_the_brief_is_not_asked_for():
    step = owner_actions(CTX["issues"], decision="should_not_exist", due=None)[0]["text"]
    rem = draft.remediation({**CTX, "triage": {**CTX["triage"], "decision": "should_not_exist", "actions": {"off": [step], "extra": ["Ask the vendor"]}}})
    assert step not in rem and "Ask the vendor" in rem and "Patch to the fixed version." not in rem


def test_document_skips_empty_sections_and_non_http_links():
    body = draft.document({"description": "## Description\n\nx", "triage": " ", "remediation": ""}, "",
                          [{"url": "javascript:alert(1)"}, {"url": "https://ok.example/", "label": "ok"}])
    assert body == "## Description\n\nx\n\n## Notes\n\nLinks:\n\n- [ok](https://ok.example/)\n\nOpened from Outsider ASM."
