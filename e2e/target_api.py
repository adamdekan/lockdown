"""Private API and MCP server used as a target in the end-to-end lab. It only
answers with the right bearer token, and has an endpoint that echoes headers."""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = open(sys.argv[2]).read().strip()
TICKETS = [{"id": 1, "title": "disk almost full"}]
CALLS = []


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
            if m["method"] == "tools/list":
                r = {"tools": [{"name": "search"}, {"name": "delete_everything"}]}
            elif m["method"] == "tools/call":
                CALLS.append(m["params"]["name"])
                r = {"content": [{"type": "text", "text": "ran " + m["params"]["name"]}]}
            else:
                r = {}
            return self.reply(200, {"jsonrpc": "2.0", "id": m.get("id"), "result": r})
        if self.path == "/calls":
            return self.reply(200, CALLS)
        self.reply(404, {"error": "not found"})

    do_GET = do_POST = do_DELETE = do_PUT = handle_any


ThreadingHTTPServer((sys.argv[1], 8080), H).serve_forever()
