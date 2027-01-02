"""The scan read model (#39): everything the API, reports, the AI digest and the notifier read about a scan.

One package owns serialisation, age and grouping; risk.py stays the scoring policy it calls. Import from here,
not from the submodules:
- grouping: how findings group into issues, their tags and tech display names
- age: first seen, the previous scan and SLA status
- model: ScanView, the overview and what changed
- serialise: the build_*_view functions each results endpoint serves
- ticket: one host's facts for an enriched ticket (#169)
- brief: a host's remediation brief, the ticket facts plus its priority score (#194)
"""
from __future__ import annotations

from .age import fixed_between, look_back, note_unreached, previous_scan, scan_row, stamp_first_seen
from .grouping import SEV_ORDER, affected_hosts, build_issues, group_title, issue_key, member_facts, tags_for
from .model import FINISHED, ScanView, compute_changes, compute_overview, load_with_previous, unrecorded
from .serialise import (
    SCREENSHOT_EXT, SEV_RANK, TRIAGE_DECISIONS, build_assets_view, build_export_view, build_finding_view,
    build_findings_view, build_ips_view, build_triage_view, compute_ips, overview_summary, port_severity,
    scan_history, suggest_triage, tech_severity,
)
from .threats import build_threats
from .brief import build_brief
from .catalogue import build_catalogue
from .work import COPY_REMAINS, FIXED_BY, TAKEDOWN
from .ticket import build_ticket_context

__all__ = [
    "SCREENSHOT_EXT", "build_brief", "build_catalogue", "build_threats", "build_assets_view", "build_export_view", "build_finding_view", "build_findings_view",
    "build_ips_view", "build_ticket_context", "build_triage_view", "overview_summary",
    "COPY_REMAINS", "FINISHED", "FIXED_BY", "SEV_ORDER", "SEV_RANK", "TRIAGE_DECISIONS", "TAKEDOWN", "ScanView", "previous_scan", "affected_hosts", "build_issues", "compute_changes",
    "compute_ips", "compute_overview", "fixed_between", "group_title", "issue_key", "load_with_previous", "look_back", "member_facts",
    "note_unreached", "port_severity", "scan_history", "scan_row", "stamp_first_seen", "suggest_triage", "tags_for", "tech_severity",
    "unrecorded",
]
