import json
import runpy
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_demo_export_works_with_fresh_data_folder(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    secrets_dir = tmp_path / "secrets"
    static_dir = tmp_path / "static"
    output = tmp_path / "snapshot.json"
    secrets_dir.mkdir()
    static_dir.mkdir()
    monkeypatch.setenv("ASM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ASM_SECRETS_DIR", str(secrets_dir))
    monkeypatch.setenv("ASM_STATIC_DIR", str(static_dir))

    seed_main = runpy.run_path(str(ROOT / "tools" / "seed_demo_db.py"))["main"]
    monkeypatch.setattr(sys, "argv", ["seed_demo_db.py", "--out", str(data_dir)])
    assert seed_main() == 0

    export_main = runpy.run_path(str(ROOT / "tools" / "export_demo_snapshot.py"))["main"]
    monkeypatch.setattr(sys, "argv", ["export_demo_snapshot.py", "--out", str(output)])
    assert export_main() == 0
    assert output.is_file()
    assert json.loads(output.read_text(encoding="utf-8"))["endpoints"]["/third-parties"]["parties"]

    from asm.db import DB
    db = DB(data_dir / "asm.db")
    db.run("UPDATE scans SET root_domain = 'client.example'")                   # now it's a real scan, not a demo company
    db.close()
    monkeypatch.setattr(sys, "argv", ["export_demo_snapshot.py", "--allow-real", "--out", str(output)])
    assert export_main() == 0
    assert json.loads(output.read_text(encoding="utf-8"))["endpoints"]["/third-parties"] == {"parties": []}      # redaction can't map supplier names


def test_demo_companies_are_invented_and_export_all(tmp_path, monkeypatch):
    """The public demo only ever carries invented companies (#185): reserved .example domains, documentation IPs."""
    import re

    data_dir, secrets_dir, static_dir, out = tmp_path / "data", tmp_path / "secrets", tmp_path / "static", tmp_path / "companies"
    secrets_dir.mkdir()
    static_dir.mkdir()
    monkeypatch.setenv("ASM_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ASM_SECRETS_DIR", str(secrets_dir))
    monkeypatch.setenv("ASM_STATIC_DIR", str(static_dir))

    companies = runpy.run_path(str(ROOT / "tools" / "demo_companies.py"))["EXTRA"]
    assert len(companies) >= 3
    doc_ip = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$")   # RFC 5737 documentation ranges
    for c in companies:
        assert c.domain.endswith(".example"), c.domain
        assert all(h["host"].endswith(c.domain) for h in c.hosts), c.slug
        assert all(doc_ip.match(ip) for h in c.hosts for ip in h["ips"]), c.slug
        assert len(c.scans) >= 4, "a demo history needs a few scans"

    monkeypatch.setattr(sys, "argv", ["seed_demo_db.py", "--out", str(data_dir)])
    assert runpy.run_path(str(ROOT / "tools" / "seed_demo_db.py"))["main"]() == 0
    monkeypatch.setattr(sys, "argv", ["export_demo_snapshot.py", "--all", str(out)])
    assert runpy.run_path(str(ROOT / "tools" / "export_demo_snapshot.py"))["main"]() == 0

    index = json.loads((out / "index.json").read_text(encoding="utf-8"))
    assert [c["slug"] for c in index["companies"]] == ["acme", *(c.slug for c in companies)]
    for entry in index["companies"]:
        assert len(entry["series"]) >= 4
        assert entry["series"][-1]["id"] == entry["scanId"]
    for c in companies:
        snap = json.loads((out / f"{c.slug}.json").read_text(encoding="utf-8"))
        assert snap["root"] == c.domain and "endpoints" in snap
    # each company tells a different story: the final ratings are not all the same
    assert len({e["series"][-1]["rag"] for e in index["companies"]}) >= 3


def test_re_export_is_identical(tmp_path, monkeypatch):
    """The seed must not leave the time of the run in anything the export serves (#342)."""
    import time_machine

    snaps = []
    for n, seeded_at in enumerate(("2027-01-01T00:00:00Z", "2027-03-01T00:00:00Z")):
        data_dir, secrets_dir, static_dir = tmp_path / f"data{n}", tmp_path / f"secrets{n}", tmp_path / f"static{n}"
        secrets_dir.mkdir()
        static_dir.mkdir()
        monkeypatch.setenv("ASM_DATA_DIR", str(data_dir))
        monkeypatch.setenv("ASM_SECRETS_DIR", str(secrets_dir))
        monkeypatch.setenv("ASM_STATIC_DIR", str(static_dir))
        with time_machine.travel(seeded_at, tick=False):
            monkeypatch.setattr(sys, "argv", ["seed_demo_db.py", "--out", str(data_dir), "--only", "acme"])
            assert runpy.run_path(str(ROOT / "tools" / "seed_demo_db.py"))["main"]() == 0
        output = tmp_path / f"snap{n}.json"
        monkeypatch.setattr(sys, "argv", ["export_demo_snapshot.py", "--out", str(output)])
        assert runpy.run_path(str(ROOT / "tools" / "export_demo_snapshot.py"))["main"]() == 0
        snaps.append(json.loads(output.read_text(encoding="utf-8"))["endpoints"])
    for endpoint in snaps[0]:
        assert snaps[0][endpoint] == snaps[1][endpoint], f"{endpoint} depends on when the data was seeded"
