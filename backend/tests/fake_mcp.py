"""A local fake MCP (streamable HTTP) server for the agent probe (#33). 127.0.0.1 only.

mode "open": answers initialize and tools/list on /mcp without credentials (tools/list as server-sent events).
mode "auth": /mcp answers 401. mode "web": no MCP endpoint (404), the front page answers 200.
Every request is recorded so tests can assert on exactly what the probe sent.
Run standalone for a browser test: python tests/fake_mcp.py PORT MODE (prints "ready" when listening).
"""
from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = ["read_ticket", "search_docs", "run_query"]


class FakeMCP:
    def __init__(self, mode: str = "open", port: int = 0):
        self.mode = mode
        self.requests: list[dict] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _reply(self, code: int, body: str = "", ctype: str = "application/json", extra: dict | None = None):
                raw = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _record(self, body: dict | None):
                fake.requests.append({"method": self.command, "path": self.path, "body": body,
                                      "authorization": self.headers.get("Authorization"),
                                      "session": self.headers.get("Mcp-Session-Id"), "host": self.headers.get("Host")})

            def do_GET(self):
                self._record(None)
                if self.path == "/drip":        # a server that never finishes its body
                    self.send_response(200)
                    self.send_header("Content-Length", "100000")
                    self.end_headers()
                    try:
                        for _ in range(200):
                            self.wfile.write(b" ")
                            self.wfile.flush()
                            time.sleep(0.1)
                    except OSError:
                        pass
                    return
                if self.path == "/moved":
                    return self._reply(302, extra={"Location": "http://169.254.169.254/"})
                self._reply(200, "<html>agent console</html>", "text/html")

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
                self._record(body)
                if self.path != "/mcp" or fake.mode == "web":
                    return self._reply(404, "{}")
                if fake.mode == "auth":
                    return self._reply(401, json.dumps({"error": "unauthorized"}), extra={"WWW-Authenticate": "Bearer"})
                method = body.get("method")
                if method == "initialize":
                    return self._reply(200, json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {
                        "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake-mcp", "version": "1"}}}), extra={"Mcp-Session-Id": "sess-1"})
                if method == "notifications/initialized":
                    return self._reply(202)
                if method == "tools/list":
                    msg = {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [{"name": t, "inputSchema": {}} for t in TOOLS]}}
                    return self._reply(200, f"event: message\ndata: {json.dumps(msg)}\n\n", "text/event-stream")
                self._reply(200, json.dumps({"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32601, "message": "nope"}}))

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    fake = FakeMCP(sys.argv[2] if len(sys.argv) > 2 else "open", int(sys.argv[1]))
    print("ready", flush=True)
    fake.server.serve_forever()
