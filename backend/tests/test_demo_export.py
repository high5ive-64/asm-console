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
    assert "endpoints" in json.loads(output.read_text(encoding="utf-8"))
