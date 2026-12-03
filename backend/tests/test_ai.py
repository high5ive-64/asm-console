"""M7: local AI providers and read-only generation. Hermetic — a stub local model server stands in
for Ollama / LM Studio, so nothing external is contacted and no real model is needed."""
import http.server
import json
import threading

import pytest

from asm import ai, reports
from asm.app import state
from asm.secrets_store import SecretStore

from test_pipeline import tools  # noqa: F401
from test_results import finished_scan  # noqa: F401


class _Stub(http.server.BaseHTTPRequestHandler):
    captured: list = []
    reply = "A concise, human-reviewed summary of the external attack surface."

    def log_message(self, *a):  # silence
        pass

    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        type(self).captured.append(body)
        out = json.dumps({"choices": [{"message": {"role": "assistant", "content": type(self).reply}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture
def stub_model():
    _Stub.captured = []
    _Stub.reply = "A concise, human-reviewed summary of the external attack surface."
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        yield base, _Stub
    finally:
        srv.shutdown()


# ---- guardrail: local providers only --------------------------------------
def test_base_url_guard_rejects_public_accepts_local():
    for ok in ["http://localhost:11434", "http://127.0.0.1:1234", "http://host.docker.internal:11434",
               "http://192.168.1.50:11434", "http://model.internal:8000"]:
        ai.validate_local_base_url(ok)  # must not raise
    for bad in ["http://example.com:11434", "https://api.openai.com", "http://8.8.8.8:11434", "ftp://localhost:1"]:
        with pytest.raises(ai.AIError):
            ai.validate_local_base_url(bad)


def test_route_rejects_public_url_and_hosted_kind(authed):
    client, h, _ = authed
    r = client.post("/api/ai/providers", json={"kind": "ollama", "label": "bad", "base_url": "http://example.com:11434"}, headers=h)
    assert r.status_code == 400 and "local" in r.json()["error"].lower()
    r = client.post("/api/ai/providers", json={"kind": "openai", "label": "bad", "base_url": "http://localhost:1"}, headers=h)
    assert r.status_code == 400  # hosted kinds are not supported in this build


# ---- provider CRUD never echoes the key -----------------------------------
def test_provider_crud_hides_secret(authed, stub_model):
    base, _ = stub_model
    client, h, _ = authed
    r = client.post("/api/ai/providers",
                    json={"kind": "openai_compat", "label": "local", "base_url": base, "key": "sek-should-not-echo"}, headers=h)
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    lst = client.get("/api/ai/providers").json()
    prov = next(p for p in lst["providers"] if p["id"] == pid)
    assert prov["secret_name"] == f"ai:{pid}"
    assert "sek-should-not-echo" not in json.dumps(lst)  # key value never leaves the server
    assert client.delete(f"/api/ai/providers/{pid}", headers=h).status_code == 200


def test_feature_assignment(authed, stub_model):
    base, _ = stub_model
    client, h, _ = authed
    pid = client.post("/api/ai/providers", json={"kind": "ollama", "label": "ollama", "base_url": base}, headers=h).json()["id"]
    assert client.put("/api/ai/features", json={"feature": "board_narrative", "provider_id": pid, "model": "llama3"}, headers=h).status_code == 200
    feats = client.get("/api/ai/features").json()["features"]
    assert feats["board_narrative"]["provider_id"] == pid and feats["board_narrative"]["model"] == "llama3"


# ---- generation, approval, report injection -------------------------------
def test_generate_approve_and_report(authed, tools, stub_model):
    base, stub = stub_model
    client, h, sid = finished_scan(authed, tools)
    pid = client.post("/api/ai/providers", json={"kind": "openai_compat", "label": "local", "base_url": base}, headers=h).json()["id"]
    for f in ["board_narrative", "appendix", "triage_hints"]:
        assert client.put("/api/ai/features", json={"feature": f, "provider_id": pid, "model": "m"}, headers=h).status_code == 200
    for f in ["board_narrative", "appendix", "triage_hints"]:
        r = client.post(f"/api/scans/{sid}/ai/{f}", json={}, headers=h)
        assert r.status_code == 200, r.text
        assert r.json()["content"]
    # the model only ever received chat completions — it was never handed tools or actions
    assert stub.captured and all("messages" in b for b in stub.captured)
    # approve -> narrative enters the report; un-approve -> it leaves
    assert client.put(f"/api/scans/{sid}/ai/board_narrative/approve", json={"approved": True}, headers=h).status_code == 200
    db = state.db()
    try:
        d = reports.collect(db, sid)
        assert "board_narrative" in d["ai"]
        assert "AI-assisted summary" in reports.master_typ(d, reports.Redactor(False))
    finally:
        db.close()
    client.put(f"/api/scans/{sid}/ai/board_narrative/approve", json={"approved": False}, headers=h)
    db = state.db()
    try:
        assert "board_narrative" not in reports.collect(db, sid)["ai"]
    finally:
        db.close()


def test_redacted_generate_sends_pseudonyms_and_stores_real_names(authed, tools, stub_model):
    base, stub = stub_model
    client, h, sid = finished_scan(authed, tools)
    pid = client.post("/api/ai/providers", json={"kind": "openai_compat", "label": "local", "base_url": base}, headers=h).json()["id"]
    client.put("/api/ai/features", json={"feature": "board_narrative", "provider_id": pid, "model": "m"}, headers=h)
    stub.reply = "Fix asset-01 first."              # the model answers in pseudonyms
    r = client.post(f"/api/scans/{sid}/ai/board_narrative", json={"redact": True}, headers=h)
    assert r.status_code == 200, r.text
    sent = json.dumps(stub.captured[-1])
    assert "acme.com" not in sent and "asset-01" in sent
    assert r.json()["content"] == "Fix acme.com first."     # stored with the real name restored


def test_generate_needs_assignment(authed, tools, stub_model):
    client, h, sid = finished_scan(authed, tools)
    r = client.post(f"/api/scans/{sid}/ai/board_narrative", json={}, headers=h)
    assert r.status_code == 400 and "assign" in r.json()["error"].lower()


def test_prompt_is_masked_against_secrets(authed, stub_model):
    """A stored secret value never reaches the model, even if it appears in the prompt text."""
    base, stub = stub_model
    client, h, _ = authed
    client.put("/api/secrets/shodan", json={"value": "TOPSECRET123456"}, headers=h)
    db = state.db()
    try:
        prov = {"kind": "openai_compat", "base_url": base, "secret_name": None}
        ai.chat(prov, SecretStore(db, state.master_key), "m", "sys", "leak TOPSECRET123456 here", max_tokens=5, timeout=10)
    finally:
        db.close()
    user = next(m["content"] for m in stub.captured[-1]["messages"] if m["role"] == "user")
    assert "TOPSECRET123456" not in user
