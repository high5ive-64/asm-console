"""The stage registry: every stage fact lives in one StageDef, and every consumer reads it."""
import re
from pathlib import Path

from asm import extras, pipeline, report_refs, reports
from asm.api_run import OptionsIn
from asm.stages import (ACTIVE_WHEN, SOURCE_DEFS, STAGE_DEPS, STAGE_KEYS, STAGES, SWITCH_KEYS, stage_of_tool, tool_folder,
                        tool_label)

ASM = Path(pipeline.__file__).parent
SRC_FILES = (ASM / "pipeline.py", ASM / "extras.py", *sorted((ASM / "scan_run").rglob("*.py")))


def test_every_stage_has_a_function_and_real_dependencies():
    for s in STAGES:
        assert getattr(pipeline, f"st_{s.key}", None) or getattr(extras, f"st_{s.key}", None), s.key
        assert set(s.deps) <= set(STAGE_KEYS) - {s.key}, s.key
    assert STAGE_DEPS["consolidate"] == set(STAGE_KEYS) - {"consolidate"}
    assert set(pipeline.STAGE_FUNCS) == set(STAGE_KEYS)


def test_switches_are_real_run_options():
    fields = set(OptionsIn.model_fields)
    assert SWITCH_KEYS <= fields, SWITCH_KEYS - fields
    for key, sw in ACTIVE_WHEN.items():
        s = next(x for x in STAGES if x.key == key)
        assert sw in s.switches and s.traffic != "active"


def test_every_tool_the_code_records_under_is_registered():
    """A finding's source_tool must have a stage (label, raw folder), so the UI never shows a bare tool id."""
    src = "".join(f.read_text() for f in SRC_FILES)
    written = set(re.findall(r'_clear\(db, c\.scan_id, "([a-z][a-z0-9:_-]*)"\)', src))
    assert written, "pattern drifted"
    for t in written:
        assert stage_of_tool(t), t


def test_raw_folder_agrees_with_where_evidence_is_written():
    """Regression: reports.TOOL_FOLDER said dnsreaper -> dns/ and intel-cve -> services/ while the files are in
    takeover/ and intel/; the finding-detail hint had the right answer. Both now read the registry."""
    assert tool_folder("dnsreaper") == "takeover" and tool_folder("intel-cve") == "intel"
    assert reports._run_ref("dnsreaper") == "takeover/" and reports._run_ref("intel-cve") == "intel/"
    assert report_refs.raw_dir_hint("dnsreaper") == "takeover"
    # every efile="<dir>/..." a stage writes is the folder registered for that stage
    for fn in SRC_FILES:
        for m in re.finditer(r'"([a-z][a-z0-9:_-]*)",[^\n]{0,200}?efile=f?"([a-z_]+)/', fn.read_text()):
            tool, folder = m.groups()
            if stage_of_tool(tool):
                assert tool_folder(tool) == folder, (tool, folder)


def test_labels_and_coverage():
    assert tool_label("intel-cve") == "KEV / EPSS" and tool_label("bbot:hunt") == "BBOT (hunt)" and tool_label("zzz") == "zzz"
    # Regression: the UI's fallback marked the naabu probe as run whenever ZAP had findings. Coverage is now
    # server-only and keyed to the stage that actually ran.
    probe = next(d for d in SOURCE_DEFS if d[2] == "Probe")
    assert probe[0] == "port_check" and probe[3] is True
    assert [d[0] for d in SOURCE_DEFS] == ["dns", "tls", "tech", "ports", "gau", "email", "port_check"]


def test_stages_route(authed):
    client = authed[0]
    r = client.get("/api/stages")
    assert r.status_code == 200
    body = r.json()
    assert [s["key"] for s in body["stages"]] == STAGE_KEYS
    zap = next(s for s in body["stages"] if s["key"] == "zap")
    assert zap["active_switch"] == "zap_active" and "zap_active" in zap["switches"]
    assert body["tools"]["dnsreaper"] == {"label": "dnsReaper", "stage": "takeover", "folder": "takeover"}
    assert body["tools"]["baddns-live"]["folder"] == "bbot"
