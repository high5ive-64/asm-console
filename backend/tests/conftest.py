import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from asgi_client import Client  # noqa: E402

# Hypothesis profiles for tests/test_properties.py: random and moderate locally, derandomised and deeper on CI
import os  # noqa: E402

from hypothesis import settings  # noqa: E402

settings.register_profile("dev", max_examples=150)
settings.register_profile("ci", max_examples=400, derandomize=True, print_blob=True)
settings.load_profile("ci" if os.environ.get("CI") else "dev")


@pytest.fixture(autouse=True)
def fake_registry(monkeypatch):
    """The registration stage is on by default, so any scan a test runs would ask IANA and a real registry. So is new_certs, which asks crt.sh."""
    from datetime import UTC, datetime, timedelta

    from asm.scan_run.stages import new_certs, registration

    def fetch(url, ua):
        if url == registration.IANA:
            return 200, '{"services": [[["com"], ["https://registry.example/"]]]}'
        expires = (datetime.now(UTC) + timedelta(days=300)).isoformat()
        return 200, json.dumps({"ldhName": url.rsplit("/", 1)[1], "status": ["client transfer prohibited"], "events": [{"eventAction": "expiration", "eventDate": expires}]})
    monkeypatch.setattr(registration, "_fetch", fetch)
    monkeypatch.setattr(registration, "_pause", 0)
    monkeypatch.setattr(new_certs, "_fetch", lambda url, ua: (200, "[]"))
    monkeypatch.setattr(new_certs, "_pause", 0)


@pytest.fixture(autouse=True)
def no_secret_tag_key():
    """App startup sets it for the whole process; a later test must not inherit it."""
    from asm import leaked_secrets
    leaked_secrets.set_tag_key(None)


@pytest.fixture
def app_env(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))   # a saved key rewrites ~/.config/bbot/bbot.yml: never the developer's own
    monkeypatch.setenv("ASM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ASM_SECRETS_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("ASM_STATIC_DIR", str(tmp_path / "static"))
    from asm import config
    from asm.app import create_app
    app = create_app(config.load(), check_tools=False)
    client = Client(app)
    out = capsys.readouterr().out
    token = next(line.strip() for line in out.splitlines() if len(line.strip()) >= 30 and " " not in line.strip() and set(line.strip()) != {"="})
    yield client, token, tmp_path
    client.close()


@pytest.fixture
def authed(app_env):
    client, token, tmp = app_env
    r = client.post("/api/auth/login", json={"token": token})
    assert r.status_code == 200, r.text
    csrf = r.json()["csrf"]
    return client, {"x-csrf-token": csrf}, tmp
