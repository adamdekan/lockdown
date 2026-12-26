"""Private API and MCP server used as a target in the end-to-end lab. It only
answers with the right bearer token, and has an endpoint that echoes headers."""
import json
import pathlib
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = open(sys.argv[2]).read().strip()
TICKETS = [{"id": 1, "title": "disk almost full"}]
CALLS = []
TOOLS = pathlib.Path(sys.argv[2]).parent.parent / "tools.json"  # the test changes the tools here


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True  # as real HTTP servers do

    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self.reply(401, {"error": "bad token"})
        if self.path == "/echo":
            return self.reply(200, {"headers": dict(self.headers)})
        if self.path == "/tickets" and self.command == "GET":
            return self.reply(200, TICKETS)
        if self.path == "/tickets" and self.command == "POST":
            TICKETS.append(dict(json.loads(body), id=len(TICKETS) + 1, by=self.headers.get("Lockdown-Principal")))
            return self.reply(201, TICKETS[-1])
        if self.path == "/mcp" and self.command == "POST":
            m = json.loads(body)
            if "id" not in m:
                return self.reply(202, {})
            if m["method"] == "initialize":
                r = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "tickets", "version": "1"}}
            elif m["method"] == "tools/list":
                if TOOLS.exists() and TOOLS.read_text() == "broken":
                    return self.reply(500, {"error": "no tools today"})
                r = {"tools": json.loads(TOOLS.read_text()) if TOOLS.exists() else [{"name": n, "inputSchema": {"type": "object"}} for n in ("search", "delete_everything")]}
            elif m["method"] == "tools/call":
                CALLS.append(m["params"]["name"])
                r = {"content": [{"type": "text", "text": "ran " + m["params"]["name"]}]}
            else:
                return self.reply(200, {"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "no such method"}})
            return self.reply(200, {"jsonrpc": "2.0", "id": m.get("id"), "result": r})
        if self.path == "/calls":
            return self.reply(200, CALLS)
        self.reply(404, {"error": "not found"})

    do_GET = do_POST = do_DELETE = do_PUT = handle_any


ThreadingHTTPServer((sys.argv[1], 8080), H).serve_forever()
