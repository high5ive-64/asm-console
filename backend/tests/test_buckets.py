"""#268: the public cloud storage stage. Mocked responses only: no request ever leaves the test."""
import asyncio
import json
from types import SimpleNamespace

import pytest

from asm import runner as rmod
from asm.db import DB, migrate
from asm.scan_run.context import StageSkip
from asm.scan_run.stages import buckets as bk
from asm.stages import STAGES

S3_LIST = ("<?xml version='1.0'?><ListBucketResult><Name>acme-backup</Name><IsTruncated>true</IsTruncated>"
           "<Contents><Key>db/2026.sql.gz</Key></Contents><Contents><Key>notes.txt</Key></Contents></ListBucketResult>")
AZ_LIST = "<EnumerationResults><Blobs><Blob><Name>report.pdf</Name></Blob></Blobs></EnumerationResults>"
DENIED = "<Error><Code>AccessDenied</Code></Error>"


@pytest.fixture
def run(tmp_path, monkeypatch):
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(bk, "_pause", 0)
    db_path = tmp_path / "asm.db"
    migrate(db_path)
    db = DB(db_path)
    db.run("INSERT INTO scans (id, root_domain, status, created_at, run_dir) VALUES ('s1', 'acme.com', 'running', '2026-01-01', ?)", str(tmp_path))
    db.close()

    def go(responses, roots=("acme.com",), exclusions=(), resolves=lambda host: "203.0.113.5"):
        def fetch(method, url, ip, ua):
            calls.append((method, url))
            for prefix, (status, body) in responses.items():
                if url.startswith(prefix):
                    return status, body
            return 404, ""
        monkeypatch.setattr(bk, "_fetch", fetch)
        monkeypatch.setattr(bk, "_pin", resolves)

        def file(rel):
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            return p
        c = SimpleNamespace(scan_id="s1", first=lambda stage, items, limit, what: items[:limit],
                            runner=rmod.Runner(db_path, "s1", tmp_path, []), db=lambda: DB(db_path), file=file,
                            roots=list(roots), exclusions=list(exclusions), settings=SimpleNamespace(user_agent="asm-test"))
        summary = asyncio.run(bk.st_buckets(c))
        db = c.db()
        rows = [dict(r) for r in db.all("SELECT severity, title, host, evidence_ref, confidence FROM findings WHERE source_tool = 'buckets'")]
        db.close()
        return summary, rows, calls, tmp_path
    return go


def test_candidates_are_capped_valid_and_documented():
    names = bk.candidates("acme.com")
    assert names[:3] == ["acme", "acme-com", "acme-assets"] and len(names) == 2 + len(bk.SUFFIXES)
    assert all(3 <= len(n) <= 63 and n == n.lower() for n in names)
    assert bk.candidates("ab.com") == []          # too short to be a brand
    assert set(bk.candidates("my_co.io")) >= {"myco", "my-co-io"}


def test_listable_buckets_are_confirmed_findings_and_only_the_listing_is_read(run):
    summary, rows, calls, tmp = run({"https://acme-backup.s3.amazonaws.com/?list-type=2": (200, S3_LIST),
                                    "https://acme-backup.s3.amazonaws.com/": (200, ""),
                                    "https://acme.blob.core.windows.net/files": (200, AZ_LIST)})
    assert summary["listable"] == 2
    titles = {r["title"] for r in rows}
    assert titles == {"Public S3 bucket is listable: acme-backup", "Public Azure Blob bucket is listable: acme"}
    s3 = next(r for r in rows if "S3" in r["title"])
    assert s3["severity"] == "high" and s3["confidence"] == "confirmed" and s3["host"] == "acme.com"
    assert "2 objects on its first page (more exist)" in s3["evidence_ref"]      # S3's <Name> is not an object
    az = next(r for r in rows if "Azure" in r["title"])
    assert "1 object on its first page" in az["evidence_ref"] and "more exist" not in az["evidence_ref"]
    assert "db/2026" not in json.dumps(rows) and "report.pdf" not in json.dumps(rows) and "not kept" in s3["evidence_ref"]
    # only HEAD and list requests: never a request for an object
    assert all(m == "HEAD" or "max-keys" in u or "comp=list" in u for m, u in calls)
    assert "db/2026" not in (tmp / "buckets/probe-log.jsonl").read_text()
    log = [json.loads(line) for line in (tmp / "buckets/probe-log.jsonl").read_text().splitlines()]
    assert log and all({"ts", "target", "kind", "status", "result"} <= set(e) for e in log)


def test_private_missing_and_non_listing_buckets_record_nothing(run):
    summary, rows, calls, _ = run({"https://acme.s3.amazonaws.com/": (403, ""),                       # exists, private
                                   "https://acme.s3.amazonaws.com/?list-type=2": (403, DENIED),
                                   "https://acme-dev.storage.googleapis.com/": (200, ""),
                                   "https://acme-dev.storage.googleapis.com/?max-keys": (200, "<html>a catch-all page</html>")})
    assert rows == [] and summary["listable"] == 0
    assert ("GET", "https://acme.s3.amazonaws.com/?list-type=2&max-keys=5") in calls
    # a 404 on HEAD ends the name: no list request for it
    assert not any("acme-assets.s3" in u and m == "GET" for m, u in calls)


def test_requests_without_a_real_answer_are_counted(run):
    """No answer, or a busy one, says nothing about the bucket, so the summary must not read as a clean check (#594)."""
    summary, rows, *_ = run({"https://acme.s3.amazonaws.com/": (None, ""), "https://acme-dev.s3.amazonaws.com/": (503, "")})
    assert rows == [] and summary["unanswered"] == 3      # acme's HEAD, acme-dev's HEAD and its list request


def test_azure_is_only_tried_when_the_account_resolves_and_everything_is_pinned(run):
    pinned = []
    def resolves(host):
        pinned.append(host)
        return None if host.endswith("blob.core.windows.net") else "203.0.113.5"
    _, rows, calls, _ = run({}, resolves=resolves)
    assert rows == [] and not any("blob.core" in u for _, u in calls)
    assert "acme.s3.amazonaws.com" in pinned and "acme.blob.core.windows.net" in pinned


def test_unresolvable_or_private_provider_is_never_contacted(run):
    _, rows, calls, _ = run({}, resolves=lambda h: None)
    assert rows == [] and calls == []


def test_scope_excluded_roots_and_no_brand_skip(run):
    with pytest.raises(StageSkip):
        run({}, roots=("acme.com",), exclusions=("acme.com",))
    with pytest.raises(StageSkip):
        run({}, roots=("ab.io",))


def test_registered_light_tier_and_opt_in():
    s = next(s for s in STAGES if s.key == "buckets")
    assert s.traffic == "light" and s.default is False and s.coverage and "buckets" in s.tools
