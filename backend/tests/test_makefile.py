"""The folders docker-compose.yml bind-mounts exist, as the invoking user, before a container needs them (#164)."""
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


MAKE = shutil.which("make")


@pytest.mark.skipif(not MAKE, reason="needs make")
@pytest.mark.parametrize("makefile", ["Makefile", "Makefile.dist"])
def test_make_smoke_creates_the_bind_mounted_folders(tmp_path, makefile):
    # COMPOSE=true stands in for docker compose: only the recipe's own shell lines run
    subprocess.run([MAKE, "-f", str(ROOT / makefile), "smoke", "COMPOSE=true"], cwd=tmp_path, check=True, capture_output=True)
    assert (tmp_path / "data").is_dir()
    assert stat.S_IMODE((tmp_path / "secrets").stat().st_mode) == 0o700
