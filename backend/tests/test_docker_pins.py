"""Every tool the image downloads is an exact version, and the two places that say which agree (#369)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "docker/Dockerfile").read_text()
COMPOSE = (ROOT / "docker-compose.yml").read_text()
ENV = dict(line.split("=", 1) for line in (ROOT / "docker/versions.env").read_text().splitlines() if "=" in line and not line.startswith("#"))


def test_versions_env_and_the_dockerfile_agree():
    defaults = dict(re.findall(r"^ARG (\w+_(?:VERSION|REF|SHA256\w*))=(\S+)$", DOCKERFILE, re.M))
    sidecar = {"SPIDERFOOT_REF": re.search(r"\$\{SPIDERFOOT_REF:-(\w[\w.]*)\}", COMPOSE)[1]}
    assert ENV == defaults | sidecar
    assert set(re.findall(r"^        - (\w+)$", COMPOSE, re.M)) == set(defaults)      # or compose silently ignores versions.env


def test_nothing_is_pinned_to_a_branch_or_tag_that_can_move():
    for name, value in ENV.items():
        want = r"[0-9a-f]{40}" if name.endswith("_REF") else r"[0-9a-f]{64}" if "SHA256" in name else r"v?\d[\w.]*(-beta)?"
        assert re.fullmatch(want, value), f"{name}={value}"
    assert not re.search(r"^[^#\n]*git clone", DOCKERFILE, re.M)          # gitpin fetches one exact commit
    assert all("@sha256:" in line for line in re.findall(r"^(?:FROM|ARG PYTHON_IMAGE).*$", DOCKERFILE, re.M) if "${" not in line)


def test_every_release_download_is_checked_before_it_is_unpacked():
    downloads = re.findall(r"^RUN (?:.*\\\n)*.*releases/download.*(?:\n.*)*?(?=\n\n)", DOCKERFILE, re.M)
    assert len(downloads) == DOCKERFILE.count("/releases/download/") == 3
    for step in downloads:
        assert "| tar" not in step and step.index("sha256sum -c") < step.index("tar -x")
