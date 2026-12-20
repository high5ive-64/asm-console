"""A local fake of the ServiceNow Table API, just enough for the incident adapter (#32). 127.0.0.1 only.

Implements POST /api/now/table/incident, GET /api/now/table/incident?sysparm_query=number=...,
PATCH /api/now/table/incident/<sys_id> (work notes kept as a journal, #169), and a read-only
GET /api/now/table/cmdb_ci answering fqdnIN / nameIN / ip_addressIN queries (#36),
checks Basic auth, and records every request so tests can assert on what was sent.
Run standalone for a browser test: python tests/fake_servicenow.py PORT (prints "ready" when listening).
"""
from __future__ import annotations

import base64
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

USER, PASSWORD = "asm-integration", "s3cret"


class FakeServiceNow:
    def __init__(self, port: int = 0):
        self.incidents: dict[str, dict] = {}     # number -> record
        self.cmdb: list[dict] = []                # cmdb_ci records, display values (set by tests or POST /_fake/cmdb)
        self.relations: list[dict] = []           # cmdb_rel_ci rows as display values: {parent, child, type}
        self.rel_refused = False                  # answer the relationships table with 403, as an account without read access would
        self.requests: list[dict] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _send(self, code: int, payload: dict):
                raw = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _authed(self) -> bool:
                want = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
                if self.headers.get("Authorization") == want:
                    return True
                self._send(401, {"error": {"message": "User Not Authenticated", "detail": "Required to provide Auth information"}})
                return False

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                fake.requests.append({"method": "POST", "path": self.path, "body": body})
                if urlsplit(self.path).path == "/_fake/state":          # test control: move an incident's state
                    fake.set_state(body["number"], body["state"])
                    return self._send(200, {"ok": True})
                if urlsplit(self.path).path == "/_fake/cmdb":           # test control: the CMDB's configuration items
                    fake.cmdb = list(body["records"])
                    return self._send(200, {"ok": True})
                if not self._authed():
                    return
                if urlsplit(self.path).path != "/api/now/table/incident":
                    return self._send(404, {"error": {"message": "Invalid table"}})
                number = f"INC{10001 + len(fake.incidents):07d}"
                note = body.pop("work_notes", None)
                rec = {"number": number, "sys_id": f"{len(fake.incidents) + 1:032x}", "state": "1", **body,
                       "journal": [note] if note else []}
                fake.incidents[number] = rec
                self._send(201, {"result": rec})

            def do_GET(self):
                fake.requests.append({"method": "GET", "path": self.path, "body": None})
                if not self._authed():
                    return
                parts = urlsplit(self.path)
                if parts.path == "/api/now/table/cmdb_ci":
                    return self._send(200, {"result": fake.cmdb_query(parse_qs(parts.query))})
                if parts.path == "/api/now/table/cmdb_rel_ci":
                    if fake.rel_refused:
                        return self._send(403, {"error": {"message": "User Not Authorized"}})
                    return self._send(200, {"result": fake.rel_query(parse_qs(parts.query))})
                if parts.path != "/api/now/table/incident":
                    return self._send(404, {"error": {"message": "Invalid table"}})
                q = parse_qs(parts.query).get("sysparm_query", [""])[0]
                number = q.split("number=", 1)[1] if q.startswith("number=") else None
                rec = fake.incidents.get(number or "")
                fields = (parse_qs(parts.query).get("sysparm_fields", [""])[0] or "").split(",")
                self._send(200, {"result": [{k: rec[k] for k in fields if k in rec}] if rec else []})

            def do_PATCH(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                fake.requests.append({"method": "PATCH", "path": self.path, "body": body})
                if not self._authed():
                    return
                path = urlsplit(self.path).path
                rec = next((r for r in fake.incidents.values() if path == f"/api/now/table/incident/{r['sys_id']}"), None)
                if rec is None:
                    return self._send(404, {"error": {"message": "No Record found"}})
                note = body.pop("work_notes", None)
                if note:
                    rec.setdefault("journal", []).append(note)          # a journal field adds an entry, never replaces
                rec.update(body)
                self._send(200, {"result": rec})

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self) -> FakeServiceNow:
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def cmdb_query(self, qs: dict) -> list[dict]:
        """fqdnINa,b^ORnameINa,b or ip_addressINx,y: the records any clause matches, limited to sysparm_fields."""
        clauses = [c.split("IN", 1) for c in qs.get("sysparm_query", [""])[0].split("^OR") if "IN" in c]
        want = [(field, {v.lower() for v in vals.split(",")}) for field, vals in clauses]
        fields = (qs.get("sysparm_fields", [""])[0] or "").split(",")
        hits = [r for r in self.cmdb if any((r.get(f) or "").lower() in vals for f, vals in want)]
        return [{k: r[k] for k in fields if k in r} for r in hits]

    def rel_query(self, qs: dict) -> list[dict]:
        """parent.nameINa,b^ORchild.nameINa,b: the relationships whose parent or child name is listed."""
        clauses = [c.split("IN", 1) for c in qs.get("sysparm_query", [""])[0].split("^OR") if "IN" in c]
        want = {f.split(".", 1)[0]: {v.lower() for v in vals.split(",")} for f, vals in clauses}
        return [r for r in self.relations if any((r.get(side) or "").lower() in names for side, names in want.items())]

    def set_state(self, number: str, state: str) -> None:
        self.incidents[number]["state"] = state


if __name__ == "__main__":
    fake = FakeServiceNow(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print("ready", fake.port, flush=True)
    fake.server.serve_forever()
