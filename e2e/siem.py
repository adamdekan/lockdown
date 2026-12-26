"""A receiver that speaks Splunk's HTTP Event Collector. It writes each accepted
event on a line of its own."""
import http.server
import json
import sys
import time

KEY, OUT, SLOW = sys.argv[1], sys.argv[2], float(sys.argv[3])


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"])).decode()
        if self.headers["authorization"] != "Splunk " + KEY or self.path != "/services/collector/event":
            self.send_error(403)
            return
        time.sleep(SLOW)
        d, evs = json.JSONDecoder(), []
        while body.strip():
            e, n = d.raw_decode(body.lstrip())
            evs.append(e)
            body = body.lstrip()[n:]
        with open(OUT, "a") as f:
            for e in evs:
                assert e["sourcetype"] == "lockdown:audit" and e["host"] and e["time"]
                f.write(json.dumps(e["event"]) + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"text":"Success","code":0}')

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 8088), H).serve_forever()
