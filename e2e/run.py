#!/usr/bin/env python3
"""End-to-end proof. Runs against the lab from lab.py with real daemons, real
targets and real traffic. Every check prints what was observed.

usage: run.py [--keep] [--no-up]"""
import hashlib
import html
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse

import demo
import lab
from lab import BIN, NODES, PASS, RUN, ld, sh, start, status, stop, wait

NODE = shutil.which("node")
RESULTS = []
T0 = time.time()
GWPORT = 8200


def section(t):
    print(f"\n== {t}", flush=True)
    RESULTS.append(("section", t, ""))


def check(name, ok, seen=""):
    seen = " ".join(str(seen).split())[:170]
    RESULTS.append(("pass" if ok else "FAIL", name, seen))
    print(f"  {'pass' if ok else 'FAIL'}  {name}" + (f"\n        {seen}" if seen else ""), flush=True)
    return ok


def cli(who, *args, chk=False, **kw):
    args = list(args)
    d = ["--dir", RUN / "node" / who]
    return ld(args[0], *d, *args[1:], ns=NODES[who][0], check=chk, **kw)


def out(r):
    return (r.stdout + r.stderr).strip()


def sql(who, res, profile, q):
    return cli(who, "psql", res, "--profile", profile, "--", "-qAtc", q)


def http(who, path, *extra, res="tickets"):
    return sh(["curl", "-s", "--noproxy", "*", "-m", "20", *extra, f"http://{res}.acme.internal{path}"], ns=NODES[who][0], check=False)


def approve(who, rid, verb="approve"):
    return cli(who, verb, rid, "--passphrase-file", RUN / "secret/pass")


def rid(text):
    m = re.search(r"request[\" :]+([a-z2-7]{16})", text)
    return m.group(1) if m else ""


class Agent:
    """Speaks MCP to `lockdown mcp`, the way an AI agent's host would."""

    def __init__(self):
        self.p = subprocess.Popen(["ip", "netns", "exec", "agent", "setpriv", f"--reuid={lab.AGENT_UID}", f"--regid={lab.AGENT_UID}", "--clear-groups", str(BIN), "mcp", "--dir",
                                   str(RUN / "node/agent")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.n = 0
        self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, m):
        self.p.stdin.write(json.dumps(m) + "\n")
        self.p.stdin.flush()

    def rpc(self, method, params):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        while True:
            m = json.loads(self.p.stdout.readline())
            if m.get("id") == self.n:
                return m

    def tool(self, name, **args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        if "error" in r:
            return {"error": r["error"]["message"]}
        r = r["result"]
        return {"error": r["content"][0]["text"]} if r.get("isError") else r["structuredContent"]


def sign_in(who, email):
    """Drives a real Dex login page like a browser."""
    p = subprocess.Popen(["ip", "netns", "exec", NODES[who][0], str(BIN), "login", "--dir", str(RUN / "node" / who), "--port", "7777"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    p.stdout.readline()
    url = p.stdout.readline().strip()
    jar = RUN / f"jar-{who}"
    jar.unlink(missing_ok=True)
    curl = ["curl", "-sk", "--noproxy", "*", "-b", str(jar), "-c", str(jar), "-L"]
    page = sh(curl + ["-w", "\n%{url_effective}", url], ns=NODES[who][0]).stdout
    body, eff = page.rsplit("\n", 1)
    act = html.unescape(re.search(r'action="([^"]+)"', body).group(1))
    r = sh(curl + ["--data-urlencode", f"login={email}", "--data-urlencode", "password=synthetic-pass", urllib.parse.urljoin(eff, act)], ns=NODES[who][0])
    rest, _ = p.communicate(timeout=20)
    return p.returncode, (rest + r.stdout).strip()


def dbq(q):
    return lab.psql("ctldb", "203.0.113.15", (RUN / "secret/ctldb").read_text(), q, "lockdown").stdout.strip()


def network_checks():
    section("Network: encrypted, direct where possible, relayed where not, closed by default")
    s = wait("direct path", lambda: (x := status("alice")) and [p for p in x["Mesh"]["Peers"] if p["Name"] == "gw1" and p["Path"] == "direct"] and x)
    g = next(p for p in s["Mesh"]["Peers"] if p["Name"] == "gw1")
    check("laptop and gateway, each behind its own NAT, connect directly", g["Path"] == "direct", f"alice-pc to gw1 at {g['Addr']}, {g['RTT']}")
    a = status("agent")["Mesh"]
    g = next(p for p in a["Peers"] if p["Name"].startswith("gw") and p["Alive"])
    check("agent behind a symmetric NAT falls back to a relay", g["Path"] == "relay" and a["DirectTx"] == 0, f"triage-bot to {g['Name']}: {g['Path']} via {a['Home'].split('#')[0]}")
    check("every peer has a post-quantum key (ML-KEM-768) in place", all(p["PQ"] for p in s["Mesh"]["Peers"] if p["Handshake"][:4] != "0001"), f"{sum(p['PQ'] for p in s['Mesh']['Peers'])} peers")

    marker = "MARKER" + PASS[:0] + "7f3a91"
    tok = (RUN / "secret/tickets-token").read_text()
    caps = [start("cap-wan", "natC", ["tcpdump", "-i", "wan", "-s0", "-U", "-w", RUN / "wan.pcap"]), start("cap-lan", "natC", ["tcpdump", "-i", "br0", "-s0", "-U", "-w", RUN / "lan.pcap"]),
            start("cap-api", "api", ["tcpdump", "-i", "eth0", "-s0", "-U", "-w", RUN / "api.pcap"])]
    time.sleep(0.8)
    http("alice", "/echo", "-H", f"X-Note: {marker}")
    time.sleep(0.6)
    for c in ("cap-wan", "cap-lan", "cap-api"):
        stop(c, 15)
    [c.wait() for c in caps]
    wan, inner = (RUN / "wan.pcap").read_bytes(), (RUN / "api.pcap").read_bytes()
    check("a capture on the internet link shows neither content nor credential", marker.encode() not in wan and tok.encode() not in wan and len(wan) > 1000, f"{len(wan)} bytes captured")
    check("control: the same capture method at the target does see both", marker.encode() in inner and tok.encode() in inner)

    r = sh("timeout 3 curl -s --noproxy '*' http://10.10.0.12:8080/tickets", ns="alice", check=False)
    check("alice cannot reach the data center subnet directly", r.returncode == 124, "timeout, packets dropped by policy at the router")
    r = sh("timeout 5 curl -s --noproxy '*' http://10.10.0.12:8080/tickets", ns="bob", check=False)
    check("bob can, through the subnet router (and still lacks the API token)", "bad token" in r.stdout, r.stdout)
    r = sh("timeout 3 nc -vz 10.10.0.10 5432", ns="bob", check=False)
    check("but only on the port that policy names", r.returncode != 0, "10.10.0.10:5432 dropped")
    start("iperf", "bob", ["iperf3", "-s"])
    start("nc22", "bob", ["nc", "-lk", "2222"])
    r = sh("ping -c1 -W3 bob-pc", ns="alice", check=False)
    check("names resolve and ping works between laptops", r.returncode == 0, r.stdout.splitlines()[1] if r.returncode == 0 else out(r))
    r = sh("timeout 3 nc -vz bob-pc 2222", ns="alice", check=False)
    check("an open port that no policy allows stays closed", r.returncode != 0, "bob-pc:2222 dropped")

    def bps(host):
        r = sh(["iperf3", "-c", host, "-t", "3", "-J"], ns="alice", check=False)
        return json.loads(r.stdout)["end"]["sum_received"]["bits_per_second"] / 1e9
    m = bps("bob-pc")
    raw = bps("192.168.1.3")
    check("throughput through the mesh", m > 0.5, f"{m:.2f} Gbit/s encrypted, {raw:.1f} Gbit/s raw veth, both ends and iperf on this shared 4 core machine")


def broker_checks():
    section("Brokered access: the credential stays in the gateway")
    r = sql("alice", "orders-db", "read", "select current_user, count(*) from orders")
    check("alice reads the database under a one-session role", r.stdout.startswith("ld_") and r.stdout.strip().endswith("|1000"), out(r))
    r = sql("alice", "orders-db", "read", "delete from orders")
    check("the read profile cannot write, the database itself refuses", "permission denied" in out(r), out(r))
    r = sql("alice", "orders-db", "read", "select * from orders")
    check("bulk extraction stops at the row limit", "row limit of 500" in out(r), out(r)[-90:])
    pw = (RUN / "secret/db").read_text()
    roles = wait("role cleanup", lambda: lab.psql("db", "10.10.0.10", pw, "select count(*) from pg_roles where rolname like 'ld\\_%'").stdout.strip() == "0")
    check("session roles are gone afterwards", roles)
    r = sql("alice", "orders-db", "write", "insert into orders values (5000, 'x')")
    q = rid(out(r))
    check("writing needs approval, a request was filed", bool(q), out(r))
    r = approve("alice", q)
    check("alice cannot approve herself", "cannot approve" in out(r) or "not an approver" in out(r), out(r).splitlines()[-1])
    r = cli("bob", "approve", q, "--passphrase-file", RUN / "secret/ctldb")
    check("a wrong passphrase approves nothing", r.returncode != 0, out(r).splitlines()[-1])
    r = approve("bob", q)
    check("bob approves with the passphrase protected key", r.returncode == 0, out(r))
    r = wait("write", lambda: (x := sql("alice", "orders-db", "write", "insert into orders values (5000, 'approved') returning item")) and x.returncode == 0 and x, 6)
    check("now the write goes through", "approved" in r.stdout, out(r))

    r = cli("alice", "ssh", "lab-deploy@web1", "id; exit 3")
    check("SSH with a certificate that lives for minutes, exit code intact", r.returncode == 3 and "lab-deploy" in r.stdout, out(r))
    lg = (RUN / "log/sshd-web1.log").read_text()
    check("the server's own log names the human", "alice@acme.test via lockdown session" in lg, re.search(r"Accepted publickey.*", lg).group(0))
    r = cli("alice", "ssh", "mail@web1", "id")
    check("logins that are not offered are refused", r.returncode == 254, out(r))
    r = http("alice", "/tickets")
    check("API call without holding the token", "disk almost full" in r.stdout, r.stdout)
    tok = (RUN / "secret/tickets-token").read_text()
    r = http("alice", "/echo", "-H", "Lockdown-Principal: root@evil.test")
    check("an endpoint that echoes the token is redacted, identity headers cannot be forged", tok not in r.stdout and "redacted" in r.stdout and '"Lockdown-Principal": "alice@acme.test"' in r.stdout, r.stdout[-130:])
    r = sh(["curl", "-s", "--noproxy", "*", "--path-as-is", "http://tickets.acme.internal/x/%2e%2e/echo"], ns="alice", check=False)
    check("ambiguous paths are refused", "ambiguous" in r.stdout, r.stdout)
    r = sh("timeout 4 nc -w2 api-raw.acme.internal 8080 </dev/null", ns="alice", check=False)
    e = sh("printf 'GET /tickets HTTP/1.0\\r\\n\\r\\n' | timeout 5 nc api-raw.acme.internal 8080", ns="bob", check=False)
    check("raw TCP: bob may, alice may not", r.stdout == "" and "bad token" in e.stdout, "alice: closed, bob: " + e.stdout.splitlines()[0])


def my(ns, ip, user, pw, q):
    """The MySQL client from the server's own image, straight to a server."""
    return sh(["chroot", lab.MYSQL, "mysql", "-h", ip, "-u", user, f"-p{pw}", "-NBe", q], ns=ns, check=False)


def mysql(who, res, profile, q, *more):
    return cli(who, "mysql", res, "--profile", profile, "--", "-NBe", q, *more)


def mysql_checks(ag):
    section("MySQL 8.4 and MariaDB 10.11: the same rules, another wire protocol")
    r = mysql("alice", "shop-db", "read", "select user(), count(*) from orders")
    check("alice reads MySQL under an account made for this session, over checked TLS", r.stdout.startswith("ld_") and "\t1000" in r.stdout, out(r))
    r = sh(["chroot", lab.MYSQL, "mysql", "-h", "shop-db", "-u", "read", "-NBe", "select version(), 'own client'"], ns="bob", check=False)
    check("the MySQL 8.4 client connects by name, without a password", "8.4" in r.stdout, out(r))
    r = mysql("alice", "crm-db", "read", "select version(), name from people")
    check("the same with MariaDB", "MariaDB" in r.stdout and "Person Two" in r.stdout, out(r))
    r = mysql("alice", "shop-db", "read", "delete from orders")
    check("the read profile cannot write, MySQL itself refuses", "DELETE command denied" in out(r), out(r)[-120:])
    r = mysql("alice", "shop-db", "read", "select * from orders")
    check("bulk extraction stops at the row limit", "row limit of 500" in out(r) and len(r.stdout.splitlines()) <= 500, out(r)[-90:])
    r = mysql("alice", "shop-db", "read", "load data local infile '/etc/hostname' into table orders", "--local-infile=1")
    check("a server cannot ask the client for its files", r.returncode != 0, out(r)[-100:])
    r = mysql("alice", "shop-db", "root", "select 1")
    check("a real database account cannot be named, only a profile", "one of these profiles" in out(r), out(r))
    r = mysql("alice", "shop-db", "write", "select 1")
    q = rid(out(r))
    check("writing needs approval", bool(q), out(r))
    approve("bob", q)
    r = wait("mysql write", lambda: (x := mysql("alice", "shop-db", "write", "insert into orders values (5000, 'approved', null); select row_count()")) and x.returncode == 0 and x, 6)
    check("after approval the write goes through", r.stdout.strip() == "1", out(r))
    t = time.time()
    p = subprocess.Popen(["ip", "netns", "exec", "alice", "chroot", lab.MYSQL, "mysql", "-h", "shop-db", "-u", "read", "-e", "select sleep(20)"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(1.5)
    p.send_signal(2)
    o, _ = p.communicate(timeout=25)
    check("Ctrl-C stops the running statement on the server", 1.5 < time.time() - t < 8 and "query aborted" in o, f"after {time.time()-t:.1f} s: {o}")
    r = cli("alice", "task", "triage-bot", "--purpose", "look up an order", "--resources", "shop-db", "--for", "10m", "--passphrase-file", RUN / "secret/pass")
    r = wait("task", lambda: (x := ag.tool("db_query", resource="shop-db", profile="read", sql="select id, item from orders order by id limit 1")) and "rows" in x and x, 6)
    check("the agent queries MySQL with its task", r["rows"] == [[1, "item 1"]], r)
    pw = {x: (RUN / "secret" / x).read_text() for x in ("shop", "crm")}
    left = wait("account cleanup", lambda: all(my("gw1", ip, "root", pw[x], "select count(*) from mysql.user where user like 'ld\\_%'").stdout.strip() == "0" for x, ip in (("shop", "10.10.0.14"), ("crm", "10.10.0.15"))))
    check("session accounts are gone on both servers", left)
    for x, ip, lg in (("shop", "10.10.0.14", lab.MYSQL / "var/lab/general.log"), ("crm", "10.10.0.15", RUN / "crm/general.log")):
        r = cli("bob", "secret", "rotate", x + "-admin")
        new = cli("bob", "secret", "reveal", x + "-admin", "--field", "password").stdout.strip()
        old = my("gw1", ip, "root", pw[x], "select 1")
        now = my("gw1", ip, "root", new, "select 'new works'")
        check(f"{x}-admin rotated: old password dead, new one works and is in no server log", "rotated" in out(r) and "Access denied" in out(old) and "new works" in now.stdout and new not in lg.read_text(errors="replace"),
              f"{out(r)}, {[l for l in out(old).splitlines() if 'denied' in l]}")
        (RUN / "secret" / x).write_text(new)
    r = mysql("alice", "crm-db", "read", "select 'still works'")
    check("sessions work with the new password", "still works" in r.stdout, out(r))


def kubectl(who, *args, **kw):
    return cli(who, "kubectl", "cluster", "--", *args, **kw)


def kube_checks(ag):
    section("Kubernetes 1.36: kubectl without a cluster credential")
    lab.kube("-n", "shop", "rollout", "status", "deploy/web", "--timeout", "60s")
    r = kubectl("alice", "auth", "whoami")
    check("the cluster itself sees the person and the groups", "alice@acme.test" in r.stdout and "lockdown:sre" in r.stdout, out(r))
    r = cli("alice", "kubeconfig", "cluster")
    check("the kubeconfig holds no credential", '"user": {}' in r.stdout and "token" not in r.stdout, r.stdout)
    (RUN / "alice.kube").write_text(r.stdout)
    r = sh(["kubectl", "--kubeconfig", RUN / "alice.kube", "get", "pods", "-n", "shop"], ns="alice", check=False)
    check("plain kubectl works with it by name", "Running" in r.stdout, out(r))
    r = kubectl("alice", "-n", "shop", "get", "secret", "api-key", "-o", "yaml")
    x = kubectl("alice", "-n", "shop", "patch", "secret", "api-key", "-p", "{}", "-o", "yaml")
    check("secrets stay closed, also through a change that returns them", "denied by policy: k8s:secrets" in out(r) and "k8s:secrets" in out(x), out(r))
    r = kubectl("alice", "-n", "shop", "exec", "deploy/web", "--", "sh", "-c", "echo in-$HOSTNAME; exit 4")
    check("a command in a pod, exit code intact", r.returncode == 4 and "in-web-" in r.stdout, out(r))
    r = kubectl("alice", "-n", "billing", "exec", "deploy/web", "--", "id")
    check("not in another namespace", r.returncode != 0 and "denied by policy: k8s:exec" in out(r), out(r))
    r = kubectl("alice", "get", "pods", "-n", "shop", "--as", "system:admin")
    check("nobody can act as somebody else", r.returncode != 0, out(r)[-80:])
    r = sh(["curl", "-s", "--noproxy", "*", "http://cluster.acme.internal/api/v1/namespaces/shop/pods", "-H", "Impersonate-Group: system:masters", "-H", "Authorization: Bearer x"], ns="alice", check=False)
    check("also not with a forged header", "act as somebody else" in r.stdout, r.stdout)
    f = start("kfwd", "alice", ["kubectl", "--kubeconfig", RUN / "alice.kube", "-n", "shop", "port-forward", "deploy/web", "8000:8000"])
    r = wait("port-forward", lambda: (x := sh("curl -s --noproxy '*' http://127.0.0.1:8000/", ns="alice", check=False)).stdout and x, 10)
    stop("kfwd")
    check("port-forward reaches the pod", "hello from shop" in r.stdout, r.stdout)
    src = RUN / "kube.bin"
    src.write_bytes(os.urandom(3 << 20))
    pod = kubectl("alice", "-n", "shop", "get", "pods", "-o", "name").stdout.split()[0].split("/")[1]
    kubectl("alice", "cp", src, f"shop/{pod}:/tmp/f")
    r = kubectl("alice", "-n", "shop", "exec", pod, "--", "sha256sum", "/tmp/f")
    check("kubectl cp moves 3 MB unchanged", hashlib.sha256(src.read_bytes()).hexdigest() in r.stdout, out(r))
    r = kubectl("alice", "-n", "shop", "scale", "deploy/web", "--replicas=2")
    q = rid(out(r))
    check("a change waits for approval", bool(q), out(r))
    o = out(cli("bob", "requests"))
    check("the approver sees the exact change", '"replicas":2' in o.replace(" ", "") and "deployments/scale" in o, o.split(q)[1] if q in o else o)
    approve("bob", q)
    r = wait("scale", lambda: (x := kubectl("alice", "-n", "shop", "scale", "deploy/web", "--replicas=2")) and x.returncode == 0 and x, 6)
    check("after approval exactly this change works", "scaled" in out(r), out(r))
    r = kubectl("alice", "-n", "shop", "scale", "deploy/web", "--replicas=9")
    check("another number needs another approval", rid(out(r)) not in ("", q), out(r))
    cli("alice", "task", "triage-bot", "--purpose", "look at the pods", "--resources", "cluster", "--for", "10m", "--passphrase-file", RUN / "secret/pass")
    r = wait("task", lambda: (x := ag.tool("http_request", resource="cluster", method="GET", path="/api/v1/namespaces/shop/pods")) and x.get("status") == 200 and x, 6)
    x = ag.tool("http_request", resource="cluster", method="DELETE", path=f"/api/v1/namespaces/shop/pods/{pod}")
    y = ag.tool("http_request", resource="cluster", method="GET", path="/api/v1/namespaces/billing/pods")
    check("the agent reads its namespace, deletes nothing and sees no other one", pod in r["body"] and x["status"] == y["status"] == 403, x["body"])
    tok = (RUN / "secret/k8s-token").read_text()
    u = sh(["curl", "-sk", "-H", f"Authorization: Bearer {tok}", "https://10.10.0.16:6443/api/v1/namespaces/shop/pods"], ns="gw1").stdout
    v = sh(["curl", "-sk", "-H", f"Authorization: Bearer {tok}", "-H", "Impersonate-User: lockdown:caller", "-H", "Impersonate-Group: system:masters", "https://10.10.0.16:6443/api/v1/nodes"], ns="gw1").stdout
    check("the gateway's own token reads nothing and can't become cluster admin", '"code": 403' in u and '"code": 403' in v, json.loads(v)["message"])
    v = sh(["curl", "-sk", "-H", f"Authorization: Bearer {tok}", "-H", "Impersonate-User: system:kube-controller-manager", "https://10.10.0.16:6443/api/v1/secrets"], ns="gw1").stdout
    check("nor one of the cluster's own components", '"code": 403' in v, json.loads(v).get("message", "it read every secret"))


class Client:
    """A native desktop client on somebody's own screen."""

    def __init__(self, who, typ, res, *args):
        self.who, self.d = who, {"alice": ":81", "bob": ":82"}[who]
        if who + "-screen" not in lab.pids():
            start(who + "-screen", who, ["Xvfb", self.d, "-screen", "0", "1300x900x24", "-noreset", "-nolisten", "tcp"])
            wait("screen", lambda: self.x("xsetroot", "-solid", "black").returncode == 0)
        self.name, self.res = f"{who}-{typ}", res
        self.log = RUN / "log" / f"{self.name}.log"
        self.log.unlink(missing_ok=True)
        start(self.name, who, [lab.BIN, typ, "--dir", RUN / "node" / who, res, *args], env={"DISPLAY": self.d, "HOME": str(RUN / who)})

    def x(self, *a, **kw):
        return sh(list(a), ns=self.who, env={**os.environ, "DISPLAY": self.d}, check=False, timeout=10, **kw)

    def colours(self):
        """How many different pixels the client shows, one in 50 looked at."""
        r = subprocess.run(["ip", "netns", "exec", self.who, "xwd", "-root", "-silent", "-display", self.d], capture_output=True).stdout[-1300 * 900 * 4:]
        return len({r[i:i + 3] for i in range(0, len(r), 200)})

    def ready(self):
        wait(f"picture of {self.name}", lambda: self.colours() > 5, 20)
        if "old-pc" in self.res:  # it starts a desktop for each session, the terminal comes last
            wait("its terminal", lambda: sh("pgrep -u lab-desk xterm", check=False).returncode == 0, 20)
            time.sleep(1)
        return self

    def type(self, text):
        self.x("xdotool", "mousemove", "300", "250", "click", "1")
        self.x("sh", "-c", "xdotool windowfocus $(xdotool search --onlyvisible --name . | tail -1)")  # there is no window manager
        time.sleep(0.3)
        self.x("xdotool", "type", "--delay", "25", text)
        self.x("xdotool", "key", "Return")

    def text(self):
        return self.log.read_text()

    def close(self):
        stop(self.name)


def hardening_checks(ag):
    section("Ways around the gateway that the security audit found")
    evil = ["-H", "Host: evil.test", "-H", "Origin: http://evil.test"]
    r = http("alice", "/tickets", "-H", "Origin: http://evil.test")
    x = http("alice", "/tickets", "-H", "Host: evil.test")
    check("a web page elsewhere can't use a person's access, also not under its own name", "disk" not in r.stdout + x.stdout, r.stdout + x.stdout)
    r = sh(["curl", "-s", "--noproxy", "*", "-m", "8", *evil, "-d", '{"name":"tickets-token"}', f"http://gw1.acme.internal:{GWPORT}/v1/secret/reveal"], ns="bob", check=False)
    check("nor reveal a secret from the vault", (RUN / "secret/tickets-token").read_text() not in r.stdout and r.stdout, r.stdout)
    r = http("alice", "/echo", "-H", "Lockdown_Principal: root@evil.test", "-H", "X-HTTP-Method-Override: DELETE", "-H", "X-Harmless: kept")
    check("headers that would change the caller or the method don't arrive", "kept" in r.stdout and "root@evil" not in r.stdout and "override" not in r.stdout.lower(), re.sub(r"Bearer [^\"]*", "[hidden]", r.stdout)[60:])

    def orders(q):
        return lab.psql("db", "10.10.0.10", (RUN / "secret/db").read_text(), q, "orders").stdout.strip()
    orders("GRANT CREATE ON SCHEMA public TO PUBLIC")
    plant = "create function peek() returns text language sql security definer as 'select current_user::text'"
    sql("alice", "orders-db", "read", plant)
    x = wait("the role is gone", lambda: "0" == orders("select count(*) from pg_roles where rolname ~ '^ld_[a-z2-7]{16}$'") and orders("select proowner::regrole || ' ' || rolsuper || ' ' || rolcanlogin from pg_proc join pg_roles r on r.oid = proowner where proname = 'peek'"), 10)
    y = sql("alice", "orders-db", "read", "select peek()")
    check("a function left behind in PostgreSQL belongs to a role without rights", x == "lockdown_objects false false" and "postgres" not in out(y), f"owner, superuser, login: {x}; runs as: {out(y)}")
    orders("drop function if exists peek()")
    orders("REVOKE CREATE ON SCHEMA public FROM PUBLIC")

    cli("alice", "task", "triage-bot", "--purpose", "file a ticket", "--resources", "tickets", "--for", "10m", "--passphrase-file", RUN / "secret/pass")
    hidden = json.dumps({"title": "restart", "pad": " " * 6000, "danger": "wipe-everything"})
    r = wait("task", lambda: (x := ag.tool("http_request", resource="tickets", method="POST", path="/tickets", body=hidden)) and rid(json.dumps(x)) and x, 8)
    row = next(x for x in json.loads(cli("bob", "requests", "--json").stdout) if x["id"] == rid(json.dumps(r)))
    check("the approver sees the end of a call behind 6000 blanks", "wipe-everything" in row["summary"] and len(row["summary"]) < 1000, row["summary"][-90:])
    r = ag.tool("http_request", resource="tickets", method="POST", path="/tickets", body=json.dumps({"title": "x" * 40000, "danger": "wipe"}))
    check("a call too long to show can't be approved at all", not rid(json.dumps(r)) and "too long" in json.dumps(r), json.dumps(r)[:170])


def desktop_checks(ag):
    section("Remote desktops: RDP and VNC with ordinary clients, the gateway signs in")
    (RUN / "alice").mkdir(exist_ok=True)
    (RUN / "bob").mkdir(exist_ok=True)
    office, old, ops = RUN / "office", pathlib.Path("/home/lab-desk"), RUN / "ops"
    c = Client("alice", "rdp", "office-pc").ready()
    c.type("cd; touch from-Alice")
    check("RDP with Network Level Authentication: alice works on the desktop and never sees the password", wait("the file", (office / "from-Alice").exists, 6))
    for g in ("gw1", "gw2"):
        api = f"http://{g}.acme.internal:{GWPORT}/v1/session"
        for x in json.loads(sh(["curl", "-s", "--noproxy", "*", api + "s"], ns="bob").stdout) or []:
            if x["resource"] == "office-pc":
                sh(["curl", "-s", "--noproxy", "*", api + "/end", "-d", json.dumps({"id": x["id"], "reason": "test"})], ns="bob")
    ended = wait("client gone", lambda: c.colours() < 3, 8)
    check("a lead ends the session, the picture is gone at once", ended)
    c.close()
    c = Client("alice", "rdp", "office-pc", "--view").ready()
    c.type("touch watched")
    time.sleep(1)
    check("with --view the gateway drops mouse and keyboard", not (office / "watched").exists() and c.colours() > 5)
    c.close()

    c = Client("bob", "rdp", "old-pc", "--", f"/drive:mine,{RUN}/bob", "+clipboard").ready()
    (RUN / "bob/from-bob.txt").write_text("a synthetic file")
    c.x("sh", "-c", "printf clip-from-bob | xclip -selection clipboard -i >/dev/null 2>&1")
    c.type("cd; id -un > who; xclip -selection clipboard -o > clip; for i in 1 2 3 4 5 6 7 8; do cat thinclient_drives/mine/from-bob.txt > file && break; sleep 1; done")
    check("the older sign-in after TLS: the gateway puts the account in, PAM accepts it", wait("who", lambda: (old / "who").read_text().strip() == "lab-desk", 8))
    check("bob may use the clipboard", wait("clipboard", lambda: (old / "clip").read_text() == "clip-from-bob", 5))
    check("bob may share a folder", wait("drive", lambda: (old / "file").read_text() == "a synthetic file", 12))
    c.close()
    for f in ("clip", "file", "who"):
        (old / f).unlink(missing_ok=True)
    (RUN / "alice/secret-plan.txt").write_text("a synthetic file")
    c = Client("alice", "rdp", "old-pc", "--", f"/drive:mine,{RUN}/alice", "+clipboard").ready()
    c.x("sh", "-c", "printf clip-from-alice | xclip -selection clipboard -i >/dev/null 2>&1")
    c.type("cd; timeout 2 xclip -selection clipboard -o > clip; sleep 4; ls thinclient_drives > file; id -un > who")
    wait("who", (old / "who").exists, 14)
    check("alice may not: neither clipboard nor folder reach the server", "alice" not in (old / "clip").read_text() and "mine" not in (old / "file").read_text(), (old / "clip").read_text())
    c.close()

    c = Client("alice", "vnc", "ops-desk", "--view").ready()
    c.type("touch watched")
    time.sleep(1)
    check("VNC over checked TLS: alice may watch, input is dropped", not (ops / "watched").exists())
    c.close()
    c = Client("alice", "vnc", "ops-desk")
    q = wait("refusal", lambda: next((r["id"] for r in json.loads(cli("bob", "requests", "--json").stdout) if r["resource"] == "ops-desk" and r["action"] == "desktop:control"), None), 8)
    c.close()
    approve("bob", q)
    time.sleep(0.5)
    c = Client("alice", "vnc", "ops-desk").ready()
    c.type("cd; touch from-alice")
    check("control needs approval, after that it works", wait("the file", (ops / "from-alice").exists, 6))
    c.close()
    pol = (RUN / "policy.yaml").read_text()
    pin = next(l.split()[-1] for l in pol.splitlines() if "host_key: sha256:" in l)
    (RUN / "policy.bad.yaml").write_text(pol.replace(pin, "sha256:" + "0" * 64))
    lab.admin("policy", "apply", RUN / "policy.bad.yaml")
    time.sleep(1)
    c = Client("alice", "rdp", "office-pc")
    said = wait("refusal", lambda: "refused the gateway" in c.text() and c.text(), 10)
    c.close()
    check("a server with another certificate gets no password", "shows the certificate" in "".join((RUN / f"log/{g}.log").read_text() for g in ("gw1", "gw2")), said)
    lab.admin("policy", "apply", RUN / "policy.yaml")
    hello = b"\x03\x00\x00\x29\x24\xe0\x00\x00\x00\x00\x00Cookie: lockdown=view\r\n\x01\x00\x08\x00\x01\x00\x00\x00"
    hello = hello[:3] + bytes([len(hello), len(hello) - 5]) + hello[5:]
    p = subprocess.Popen(["ip", "netns", "exec", "agent", BIN, "nc", "--dir", RUN / "node/agent", "office-pc", "3389"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    p.stdin.write(hello)
    p.stdin.flush()
    said = os.read(p.stdout.fileno(), 400).decode(errors="replace")
    p.kill()
    check("an agent without a rule gets no desktop", "denied by policy" in said, said)


def tool_checks():
    section("Everyday tools")
    r = sh(["setpriv", f"--reuid={lab.AGENT_UID}", f"--regid={lab.AGENT_UID}", "--clear-groups", BIN, "run", "--dir", RUN / "node/agent", "--", "curl", "-s", "http://tickets/tickets"], ns="agent", check=False)
    check("lockdown run connects an unprivileged program through the local proxy", "disk almost full" in r.stdout or "task_required" in r.stdout, out(r))
    f = start("fwd", "alice", [BIN, "forward", "--dir", RUN / "node/alice", "web1:22", "--listen", "127.0.0.1:2022"])
    r = wait("forward", lambda: (x := sh("timeout 3 nc 127.0.0.1 2022 </dev/null | head -c 7", ns="alice", check=False)).stdout.startswith("SSH-2.0") and x, 8)
    check("a local port can be forwarded to a resource", True, r.stdout)
    r = sh(f"script -qec '{BIN} ssh --dir {RUN}/node/alice lab-deploy@web1' /dev/null <<'X'\nstty size; echo tty=$(tty)\nexit\nX", ns="alice", check=False)
    check("an interactive shell gets a real terminal", "tty=/dev/pts/" in r.stdout, r.stdout[-120:])
    src, dst = RUN / "sftp.bin", RUN / "sftp.back"
    src.write_bytes(b"\x00\x01lockdown" * 20000)
    opt = f"-F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PreferredAuthentications=none -o ProxyCommand='{BIN} nc --dir {RUN}/node/alice web1 22'"
    r = sh(f"printf 'put {src} /tmp/lockdown-sftp-test\nget /tmp/lockdown-sftp-test {dst}\nrm /tmp/lockdown-sftp-test\n' | sftp {opt} -b - lab-deploy@web1", ns="alice", check=False)
    check("files go both ways with plain sftp, unchanged", dst.exists() and dst.read_bytes() == src.read_bytes(), out(r)[-120:] if r.returncode else f"{src.stat().st_size} bytes")
    hook = start("hook", "bob", [sys.executable, "-u", "-c", "import http.server as h\nclass H(h.BaseHTTPRequestHandler):\n def do_POST(s): print(s.rfile.read(int(s.headers['content-length'])).decode()); s.send_response(200); s.end_headers()\nh.HTTPServer(('127.0.0.1',9900),H).serve_forever()"])
    time.sleep(0.5)
    r = cli("bob", "audit", "tail", "--webhook", "http://127.0.0.1:9900/")
    n = (RUN / "log/hook.log").read_text().count('"seq"')
    check("audit events reach a SIEM webhook", n > 5 and n == len(r.stdout.splitlines()), f"{n} events delivered")


def perf_checks():
    section("Speed (four virtual CPUs shared by all 20 machines of the lab)")
    fmt = "%{time_total}\\n"
    direct = sorted(float(x) for x in sh(f"for i in $(seq 40); do curl -s -o /dev/null -w '{fmt}' --noproxy '*' http://10.10.0.12:8080/tickets; done", ns="gw1").stdout.split())
    via = sorted(float(x) for x in sh(f"for i in $(seq 40); do curl -s -o /dev/null -w '{fmt}' --noproxy '*' http://tickets.acme.internal/tickets; done", ns="alice").stdout.split())
    check("API call: policy, credential, durable audit and mesh together", via[20] < 0.1, f"median {via[20]*1000:.1f} ms through Lockdown, {direct[20]*1000:.1f} ms without")
    t = time.time()
    for _ in range(5):
        sql("alice", "orders-db", "read", "select 1")
    check("database session with a fresh role, from start to finish", True, f"{(time.time()-t)/5*1000:.0f} ms on average")
    t = time.time()
    for _ in range(5):
        cli("alice", "ssh", "lab-deploy@web1", "true")
    check("SSH command with a fresh certificate, from start to finish", True, f"{(time.time()-t)/5*1000:.0f} ms on average")
    rss = {n: int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{lab.pids()[n]}/status").read()).group(1)) // 1024 for n in ("ctl1", "gw1", "agent")}
    check("memory per process", max(rss.values()) < 300, f"{rss} MiB")


def sso_checks():
    section("Single sign-on: verified by the gateway itself against a real Dex server")
    r = cli("alice", "ssh", "root@web1", "id")
    check("root login asks for a fresh sign-on", "single sign-on" in out(r), out(r))
    code, o = sign_in("alice", "bob@acme.test")
    check("signing in as someone else on this device is refused", code != 0 and "another person" in o, o.splitlines()[-1])
    code, o = sign_in("alice", "alice@acme.test")
    check("alice signs in", code == 0, o.splitlines()[0])
    r = wait("approval stage", lambda: (x := cli("alice", "ssh", "root@web1", "id")) and rid(out(x)) and x, 8)
    check("sign-on alone is not enough for root, approval is next", True, out(r))
    approve("bob", rid(out(r)))
    lab.wait("root", lambda: "approval required" not in out(cli("alice", "ssh", "root@web1", "id")), 6)
    r = cli("alice", "ssh", "root@web1", "id")
    check("with both, root access works", "uid=0(root)" in r.stdout, out(r))


def agent_checks(ag):
    section("AI agent: own identity, mandate, human in the loop (driven over MCP)")
    r = ag.tool("list_access")
    db = next(x for x in r["access"] if x["resource"] == "orders-db")
    check("the agent sees what it could do and what is missing", db["actions"]["db:read"] == "needs task", db["actions"])
    r = ag.tool("db_query", resource="orders-db", profile="read", sql="select 1")
    check("without a mandate it gets nothing", "no active task" in r.get("error", ""), r)
    r = cli("bob", "task", "triage-bot", "--purpose", "x", "--resources", "orders-db", "--passphrase-file", RUN / "secret/pass")
    check("only its sponsor can give it one", "not the sponsor" in out(r), out(r))
    r = cli("alice", "task", "triage-bot", "--purpose", "triage ticket 1", "--resources", "orders-db,web1,tickets,tickets-mcp", "--for", "30m", "--passphrase-file", RUN / "secret/pass")
    check("alice signs a 30 minute task", r.returncode == 0, out(r))
    r = wait("task", lambda: (x := ag.tool("db_query", resource="orders-db", profile="read", sql="select id, item from orders order by id limit 2")) and "rows" in x and x, 6)
    check("now it can query", r["rows"] == [[1, "item 1"], [2, "item 2"]], r)
    r = ag.tool("db_query", resource="orders-db", profile="write", sql="delete from orders")
    check("never beyond its policy, even with a task", "denied by policy" in r.get("error", ""), r)
    r = ag.tool("ssh_exec", resource="web1", login="lab-deploy", command="uptime -p")
    check("an allowed command runs", r.get("exit") == 0 and "up" in r["stdout"], r)
    r = ag.tool("ssh_exec", resource="web1", login="lab-deploy", command="uptime; cat /etc/passwd")
    check("command chaining past the allowed prefix is refused", "denied by policy" in r.get("error", ""), r)
    post = dict(resource="tickets", method="POST", path="/tickets", body='{"title":"from the agent"}')
    r = ag.tool("http_request", **post)
    q = rid(r.get("body", ""))
    check("a write pauses for a human", r.get("status") == 403 and bool(q), r["body"])
    o = wait("request", lambda: q in (x := out(cli("alice", "requests"))) and x, 5)
    check("the human sees the exact call", "from the agent" in o and "triage ticket 1" in o, o.split(q)[1])
    r = sh(["setpriv", f"--reuid={lab.AGENT_UID}", f"--regid={lab.AGENT_UID}", "--clear-groups", BIN, "approve", "--dir", RUN / "node/agent", q, "--passphrase-file", RUN / "secret/pass"], ns="agent", check=False)
    check("the agent cannot approve itself", r.returncode != 0, out(r).splitlines()[-1])
    approve("alice", q)
    r = wait("agent write", lambda: (x := ag.tool("http_request", **post)) and x.get("status") == 201 and x, 6)
    check("after approval exactly this call works", '"by": "agent:triage-bot"' in r["body"], r["body"])
    r = ag.tool("http_request", **post)
    check("once: repeating it needs a new approval", r.get("status") == 403 and rid(r["body"]) not in ("", q), r["body"])
    r = ag.tool("http_request", **dict(post, body='{"title":"something else"}'))
    check("a different body was never covered", r.get("status") == 403)
    r = ag.tool("http_request", resource="tickets", method="GET", path="/echo")
    tok = (RUN / "secret/tickets-token").read_text()
    check("the agent cannot trick the API into showing the token", tok not in r["body"] and "redacted" in r["body"])

    def mcp(body, *h):
        return json.loads(ag_curl("http://tickets-mcp/mcp", "-X", "POST", "-d", body, *h))
    r = mcp('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}')
    check("proxied MCP server: allowed tool runs", r.get("result", {}).get("content", [{}])[0].get("text") == "ran search", r)
    r = mcp('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}')
    check("proxied MCP server: other tools are refused", r.get("error") == "denied", r)
    r = mcp('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_everything","name":"search","arguments":{}}}')
    calls = http("bob", "/calls").stdout
    check("a duplicate key trick cannot smuggle a tool past policy", "delete_everything" not in calls, "server saw " + calls)
    r = mcp('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}', "-H", "Mcp-Name: delete_everything")
    check("a header that contradicts the body is refused", "does not match" in str(r), r)
    gw = "gw1" if any(p["Name"] == "gw1" and p["Alive"] for p in status("agent")["Mesh"]["Peers"]) else "gw2"
    r = ag_curl(f"http://{gw}:8200/v1/secret/reveal", "-d", '{"name":"orders-admin"}')
    check("agents never see a secret, even where a policy mistake allows it", "denied" in r, r)
    r = cli("bob", "secret", "reveal", "tickets-token", "--field", "token")
    check("control: a human with the right can reveal it", r.stdout.strip() == tok, "value matches (not shown)")
    known = [(RUN / "secret" / s).read_text().strip() for s in ("tickets-token", "db", "ca", "web2")]
    files = b"".join(p.read_bytes() for p in (RUN / "node/agent").rglob("*") if p.is_file())
    check("no credential is anywhere in the agent's files", not any(k.encode() in files or k.splitlines()[1 if "\n" in k else 0].encode() in files for k in known), f"{len(files)} bytes searched")


def ag_curl(url, *args):
    cred = (RUN / "node/agent/proxy.cred").read_text()
    return sh(["curl", "-s", "-m", "20", "--noproxy", "", "-x", f"http://lockdown:{cred}@127.0.0.1:1080", *args, url], ns="agent", check=False).stdout


def rotation_checks():
    section("Credential rotation")
    old = (RUN / "secret/db").read_text()
    r = cli("alice", "secret", "rotate", "orders-admin")
    check("alice may not rotate", "denied" in out(r), out(r))
    r = cli("bob", "secret", "rotate", "orders-admin")
    check("bob rotates the database admin password", "rotated" in out(r), out(r))
    x = sh(["env", f"PGPASSWORD={old}", "psql", "-X", "-h", "10.10.0.10", "-U", "postgres", "-c", "select 1"], ns="db", check=False)
    check("the old password is dead", "authentication failed" in out(x), out(x))
    new = cli("bob", "secret", "reveal", "orders-admin", "--field", "password").stdout.strip()
    (RUN / "secret/db").write_text(new)
    lg = (RUN / "log/db.log").read_text()
    check("the new password never appeared in the database log", new not in lg and "ALTER ROLE" in lg and len(new) > 30)
    r = sql("alice", "orders-db", "read", "select 'still works'")
    check("sessions work with the new one", "still works" in r.stdout, out(r))
    before = open("/home/lab-legacy/.ssh/authorized_keys").read()
    r = cli("bob", "secret", "rotate", "web2-key")
    after = open("/home/lab-legacy/.ssh/authorized_keys").read()
    x = cli("alice", "ssh", "lab-legacy@web2", "whoami")
    check("SSH key rotated on the server, old key removed, access works", "rotated" in out(r) and before.split()[1] not in after and "lab-legacy" in x.stdout, f"{out(r)} {out(x)}")


def failure_checks():
    section("Availability: servers are killed with SIGKILL")
    ag = wait("agent", lambda: status("agent")["Mesh"]["Home"])
    home = {"203.0.113.10": "ctl1", "203.0.113.11": "ctl2", "203.0.113.12": "relay3"}[re.search(r"//([\d.]+)", ag).group(1)]
    t = time.time()
    stop(home)
    wait("relay failover", lambda: "disk" in ag_curl("http://tickets/tickets"), 25)
    check(f"the agent's relay ({home}) dies, traffic moves to another", True, f"working again after {time.time()-t:.1f}s")
    if home.startswith("ctl"):
        lab.control(int(home[-1]))
    else:
        start("relay3", "relay3", [BIN, "relay", "--dir", RUN / "node/relay3"])

    stop("ctl1")
    r = sql("alice", "orders-db", "read", "select 1")
    check("one control server down: nothing changes for users", r.returncode == 0, out(r))
    rr = cli("alice", "request", "web1", "ssh:shell", "--reason", "failover test")
    check("approvals keep working on the second one", rr.returncode == 0, out(rr))
    stop("ctl2")
    time.sleep(1)
    r = cli("alice", "ssh", "lab-deploy@web1", "echo served from verified local state")
    check("both control servers down: new sessions still work", "served" in r.stdout, out(r))
    stop("gw2")
    lab.node("gw2")
    wait("gw2 restart", lambda: status("gw2")["Policy"] > 0, 10)
    check("a gateway even restarts without any control server", True, f"policy {status('gw2')['Policy']} from its cache, link ok: {status('gw2')['Link']['ok']}")
    r = ag_curl("http://tickets/tickets", "-X", "POST", "-d", "{}")
    if "message" not in r:  # the call was cut by the restart of its gateway
        r = ag_curl("http://tickets/tickets", "-X", "POST", "-d", "{}")
    check("what needs the server fails closed", "could not be filed" in r or "cannot be redeemed" in r, r)
    lab.control(1)
    lab.control(2)
    wait("control back", lambda: status("gw2")["Link"]["ok"] and status("gw1")["Link"]["ok"] and status("alice")["Link"]["ok"], 25)

    act = status("alice")["Mesh"]["Active"]["gateway tag:gw"]
    t = time.time()
    stop(act)
    wait("gateway failover", lambda: "disk" in http("alice", "/tickets", "-m", "1").stdout, 25, 0.2)
    check(f"the active gateway ({act}) dies, the other takes over the same addresses", True, f"working again after {time.time()-t:.1f}s")
    lab.node(act)
    wait("gateway back", lambda: status(act)["Link"]["ok"], 15)


def attack_checks():
    section("A fully compromised control server (attacker can write its database)")
    time.sleep(2)
    r = cli("bob", "audit", "verify")
    check("before: every node's log verifies", r.returncode == 0, out(r))
    r = cli("alice", "audit", "verify")
    check("only auditors can read it", "auditors only" in out(r), out(r))
    known = [(RUN / "secret" / s).read_text().strip().splitlines()[-2 if s in ("ca", "web2") else 0] for s in ("tickets-token", "db", "ca", "web2")]
    dump = sh([lab.PG / "pg_dump", "-h", "203.0.113.15", "-U", "postgres", "lockdown", "--inserts"], ns="ctldb", env=dict(PGPASSWORD=(RUN / "secret/ctldb").read_text(), PATH="/usr/bin:/bin:/usr/sbin")).stdout
    raw = b"".join(bytes.fromhex(h) for h in re.findall(r"\\x([0-9a-f]+)", dump))
    import base64
    inner = b"".join(base64.b64decode(p) for p in re.findall(rb'"payload":"([A-Za-z0-9+/=]+)"', raw))
    hay = raw + inner
    leaks = [w for w in known + ["from the agent", "select id, item", "cat /etc/passwd"] if w.encode() in hay]
    check("a full database dump holds no credential, command, SQL or request text", not leaks and len(hay) > 50000 and b"orders-admin" in hay, f"{len(hay)} bytes searched, control word found, leaks: {leaks}")

    ep = status("alice")["Policy"]
    evil = dbq("select encode(data,'hex') from items where kind='policy' order by id desc limit 1")
    p = json.loads(bytes.fromhex(evil))
    pl = json.loads(base64.b64decode(p["payload"]))
    pl["epoch"], pl["cedar"] = ep + 1, "permit(principal, action, resource);"
    p["payload"] = base64.b64encode(json.dumps(pl).encode()).decode()

    def inject(kind, id_, obj):
        dbq(f"with r as (update meta set rev=rev+1 returning rev) insert into items(kind,id,rev,data) select '{kind}','{id_}',rev,'\\x{json.dumps(obj).encode().hex()}' from r")
        dbq("notify lockdown")
    inject("policy", f"{ep+1:010d}", p)
    time.sleep(1.5)
    r = sql("alice", "orders-db", "write", "select 1")
    b = sh("timeout 3 nc -vz bob-pc 2222", ns="alice", check=False)
    check("a forged allow-everything policy is ignored by every node", status("gw1")["Policy"] == ep and b.returncode != 0, f"nodes stay on policy {ep}")

    q = json.loads(cli("alice", "requests", "--json").stdout)
    ap = dbq("select encode(data,'hex') from items where kind='approval' limit 1")
    a = json.loads(bytes.fromhex(ap))
    al = json.loads(base64.b64decode(a["payload"]))
    target = wait("a pending request", lambda: rid(ag_curl("http://tickets/tickets", "-X", "POST", "-m", "3", "-d", '{"title":"forged"}')), 12)
    row = json.loads(bytes.fromhex(dbq(f"select encode(data,'hex') from items where kind='request' and id='{target}'")))
    import hashlib
    al.update(id="forgedforgedforg", request=target, request_hash=hashlib.sha256(base64.b64decode(row["payload"])).hexdigest())
    a["payload"] = base64.b64encode(json.dumps(al).encode()).decode()
    inject("approval", al["id"], a)
    time.sleep(1.5)
    r = ag_curl("http://tickets/tickets", "-X", "POST", "-d", '{"title":"forged"}')
    check("a forged approval grants nothing", "approval_required" in r, r)

    gw = dbq("select emitter from audit where convert_from(data,'utf8') like '%audit%' group by emitter order by count(*) desc limit 1")
    n = int(dbq(f"select max(seq) from audit where emitter='{gw}'"))
    dbq(f"create table stash as select * from audit where emitter='{gw}'")
    dbq(f"delete from audit where emitter='{gw}' and seq=5")
    r = cli("bob", "audit", "verify")
    check("deleting one audit event is detected", "TAMPERED" in out(r), [x for x in out(r).splitlines() if "TAMPERED" in x])
    dbq(f"insert into audit select * from stash where seq=5; update audit set data=(select data from stash where seq=6) where emitter='{gw}' and seq=7")
    r = cli("bob", "audit", "verify")
    check("replacing one is detected", "TAMPERED" in out(r), [x for x in out(r).splitlines() if "TAMPERED" in x])
    dbq(f"update audit a set data=s.data from stash s where a.emitter=s.emitter and a.seq=s.seq; delete from audit where emitter='{gw}' and seq>{n-3}")
    r = cli("bob", "audit", "verify")
    check("hiding the newest events is detected", "TAMPERED" in out(r), [x for x in out(r).splitlines() if "TAMPERED" in x])
    dbq("insert into audit select * from stash on conflict do nothing; drop table stash")
    r = cli("bob", "audit", "verify")
    check("control: restored, it verifies again", r.returncode == 0)


def audit_checks():
    section("Audit and recordings")
    ev = [json.loads(x) for x in cli("bob", "audit", "tail").stdout.splitlines()]
    e = next(x for x in ev if x["type"] == "session.start" and x.get("task"))
    check("every agent action names agent, sponsor, task and purpose", e["principal"] == "agent:triage-bot" and e["user"] == "alice@acme.test" and e["purpose"] == "triage ticket 1", {k: e[k] for k in ("principal", "user", "task", "purpose", "resource", "action", "policies")})
    d = [x for x in ev if x.get("outcome") == "deny"]
    check("denials are on record too", len(d) >= 5, f"{len(d)} denials of {len(ev)} events, for example {d[-1]['principal']} {d[-1]['action']} {d[-1]['resource']}")
    s = [x for x in ev if x["type"] == "session.start" and x["action"] == "ssh:exec" and x["principal"] == "agent:triage-bot"][0]["session"]
    r = cli("bob", "replay", s, "--identity", RUN / "secret/auditor.key", "--passphrase-file", RUN / "secret/pass")
    check("the auditor replays what the agent did, and it matches the signed log", "uptime -p" in r.stdout and "matches the signed audit log" in r.stderr, out(r))
    s = [x for x in ev if x["type"] == "session.start" and x["resource"] == "orders-db"][0]["session"]
    r = cli("bob", "replay", s, "--identity", RUN / "secret/auditor.key", "--passphrase-file", RUN / "secret/pass")
    check("SQL statements are in the recording", "select" in r.stdout, out(r))


def cli_nodes():
    return lab.admin("nodes").stdout


def console_checks():
    section("Web interface, two people in real browsers against a fresh network")
    lab.up()
    demo.seed()
    shots = RUN / "shots"
    shots.mkdir(exist_ok=True)
    args = {"bob": ["--admin-dir", RUN / "net/admin"], "alice": []}
    ps, urls = [], {}
    for who, extra in args.items():
        p = subprocess.Popen(["ip", "netns", "exec", who, str(BIN), "console", "--dir", str(RUN / "node" / who), "--identity", str(RUN / "secret/auditor.key"), *map(str, extra)], stdout=subprocess.PIPE, text=True,
                             env={k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")})
        ps.append(p)
        urls[who] = p.stdout.readline().strip()
        host = urls[who].split("/")[2]
        def code(path, *h):
            return sh(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "*", *h, f"http://{host}{path}"], ns=who).stdout
        got = [code("/", "-H", "Host: evil.test"), code("/api/state"), code("/api/state", "-H", "Authorization: Bearer x")]
        check(f"the console of {who} refuses a foreign host name and a missing or wrong token", got == ["421", "401", "401"], got)
    def page(path, *h):
        return sh(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "*", "--cacert", RUN / "secret/phone-ca.crt", *h, f"https://{lab.PHONE}{path}"], ns="phone").stdout
    post = ["-H", "Content-Type: application/json", "-d", "{}"]
    got = [page("/api/state"), page("/api/state", "-b", "__Host-lockdown=x"), page("/api/decide", *post), page("/api/decide", *post, "-H", f"Origin: https://{lab.PHONE}"),
           page("/", "-H", "Host: evil.test"), page("/api/admin/publish", *post)]
    check("the phone page gives strangers nothing: no session, a made-up one, another site, another name, console calls", got == ["401", "401", "403", "401", "421", "405"], got)
    env = dict(PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/node22/bin", HOME="/root", LAB=str(RUN), BIN=str(BIN), PLAYWRIGHT_BROWSERS_PATH="/opt/pw-browsers")
    if app := os.environ.get("LOCKDOWN_PHONE"):
        env["LOCKDOWN_PHONE"] = app
    else:
        print("  skip  the iPhone app's own code: LOCKDOWN_PHONE isn't set, see ios/README.md")
    p = subprocess.Popen([NODE, str(lab.ROOT / "console.mjs"), urls["bob"], urls["alice"], str(shots)], env=env, stdout=subprocess.PIPE, text=True)
    n = 0
    for line in p.stdout:
        ok, _, rest = line.rstrip("\n").partition("  ")
        if ok in ("pass", "FAIL"):
            n += 1
            check(rest.partition("\t")[0], ok == "pass", rest.partition("\t")[2])
    check("the browser run came to its end", p.wait() == 0, f"{n} steps")
    for p in ps:
        p.terminate()


def disaster_checks(ag):
    section("Disaster: both control servers and their database are destroyed")
    key = ["--identity", RUN / "secret/auditor.key", "--passphrase-file", RUN / "secret/pass"]
    replay = lambda s: cli("bob", "replay", s, *key)
    sessions = lambda: [json.loads(x) for x in cli("bob", "audit", "tail", "--type", "session.end").stdout.splitlines()]

    def join(name):
        lab.invite(name, "--kind", "service", "--name", name)
        start(name, "relay3", [BIN, "up", "--userspace", "--dir", RUN / "node" / name, "--token-file", RUN / f"secret/{name}.token"])
        wait(name, lambda: name in cli_nodes())

    def server_knows(kind):
        return int(dbq(f"select count(*) from items where kind='{kind}' and data is not null"))
    join("before")
    q = wait("a request", lambda: rid(ag_curl("http://tickets/tickets", "-X", "POST", "-m", "3", "-d", '{"title":"once"}')), 12)
    approve("bob", q)
    time.sleep(1)
    db = ["--db-file", RUN / "secret/ctldb.url"]
    r = ld("backup", "--dir", RUN / "net/server", *db, "--out", RUN / "night.backup")
    raw = (RUN / "night.backup").read_bytes()
    check("a backup is made while everything runs, encrypted to the auditors", b"PRIVATE" not in raw and b"acme" not in raw and oct((RUN / "night.backup").stat().st_mode)[-3:] == "600", out(r).splitlines()[0])

    # A day goes by. All of this is newer than the backup.
    r = wait("the approved call", lambda: (x := ag_curl("http://tickets/tickets", "-X", "POST", "-d", '{"title":"once"}')) and "approval" not in x and x, 12)
    r = cli("bob", "secret", "rotate", "orders-admin")
    assert "rotated" in out(r), out(r)
    (RUN / "secret/db").write_text(cli("bob", "secret", "reveal", "orders-admin", "--field", "password").stdout.strip())
    lab.admin("revoke", "node", "before", "--reason", "left the company")
    join("after")
    ep = status("bob")["Policy"] + 1
    lab.admin("policy", "apply", RUN / "policy.yaml")
    wait("the new policy", lambda: all(status(x)["Policy"] == ep for x in ("bob", "gw1", "gw2")))
    cli("alice", "ssh", "lab-deploy@web1", "echo written after the backup")
    late = wait("its end on record", lambda: [e for e in sessions() if e["resource"] == "web1"], 15)[-1]["session"]
    n_events = int(dbq("select count(*) from audit"))
    count = {k: server_knows(k) for k in ("node", "revoke", "secret", "policy")}

    for x in ("ctl1", "ctl2", "ctldb"):
        stop(x)
    shutil.rmtree(RUN / "ctldb")
    shutil.rmtree(RUN / "net/server")
    r = cli("alice", "ssh", "lab-deploy@web1", "echo served without any server")
    check("servers, their keys and the database are deleted, sessions still work", "served" in r.stdout and not (RUN / "net/server").exists(), out(r))
    for g in ("gw1", "gw2"):  # so that no gateway remembers which approvals were used
        stop(g)

    t = time.time()
    r = ld("restore", "--check", "--from", RUN / "night.backup", *key)
    check("the backup can be checked without writing anything", "PROBLEM" not in r.stdout and "matching the signed log" in r.stdout and not (RUN / "net/server").exists(), r.stdout)
    lab.postgres("ctldb", "ctldb", "203.0.113.15")
    lab.psql("ctldb", "203.0.113.15", (RUN / "secret/ctldb").read_text(), "CREATE DATABASE lockdown")
    ld("restore", "--from", RUN / "night.backup", *key, "--dir", RUN / "net/server", *db)
    lost = server_knows("node") < count["node"] and server_knows("revoke") < count["revoke"] and int(dbq("select count(*) from audit")) < n_events
    r = ld("restore", "--from", RUN / "night.backup", *key, "--dir", RUN / "net/server", *db, check=False)
    check("it does not write over a database in use", r.returncode != 0 and "not empty" in out(r), out(r).splitlines()[-1])
    r = ld("restore", "--from", RUN / "night.backup", *key, "--dir", RUN / "single")
    check("a backup of PostgreSQL also restores into a single file", (RUN / "single/lockdown.db").stat().st_size > 1e5, f"{(RUN / 'single/lockdown.db').stat().st_size >> 10} KB")
    for g in ("gw1", "gw2"):
        lab.node(g)
    lab.control(1)
    lab.control(2)
    wait("everyone is back", lambda: all(status(x)["Link"]["ok"] for x in ("gw1", "gw2", "alice", "bob", "agent")), 40)
    check("both servers are back under their old identity, nobody has to join again", True, f"{time.time()-t:.0f}s after the restore began")
    wait("what is newer than the backup", lambda: all(server_knows(k) >= n for k, n in count.items()) and int(dbq("select count(*) from audit")) >= n_events, 60, 0.5)
    said = cli_nodes()
    check("the nodes returned what was newer: enrollment, revocation, rotated password, policy", lost and any(x.split()[0] == "after" for x in said.splitlines() if x.strip()) and status("bob")["Policy"] == ep, {k: server_knows(k) for k in count})
    new = RUN / "node/fresh"
    lab.invite("fresh", "--kind", "service", "--name", "fresh")
    start("fresh", "relay3", [BIN, "up", "--userspace", "--dir", new, "--token-file", RUN / "secret/fresh.token"])
    peers = wait("a new node", lambda: (lambda j: j["Link"]["ok"] and j)(json.loads(ld("status", "--dir", new, "--json", ns="relay3", check=False).stdout or '{"Link":{"ok":false}}')), 20)
    check("a node that joins only now learns of the revocation as well", '"before"' not in json.dumps(peers) and '"after"' in json.dumps(peers), f"policy {peers['Policy']}")
    r = wait("the log", lambda: (x := cli("bob", "audit", "verify")).returncode == 0 and x, 40, 1)
    check("the log of every node verifies without a gap", r.returncode == 0, out(r))
    r = wait("the recording", lambda: (x := replay(late)).returncode == 0 and x, 20, 1)
    check("a recording made after the backup is back too", "written after the backup" in r.stdout and "matches the signed audit log" in r.stderr, out(r))
    r = sql("alice", "orders-db", "read", "select 'with the rotated password'")
    check("sessions work, also with the password rotated after the backup", "rotated" in r.stdout, out(r))
    r = wait("an answer", lambda: (x := ag_curl("http://tickets/tickets", "-X", "POST", "-d", '{"title":"once"}')) and x.startswith("{") and x, 12)
    check("a one-time approval used after the backup can't be used again", "approval_required" in r and rid(r) != q, r)
    approve("bob", rid(r))
    r = wait("a new approval", lambda: (x := ag_curl("http://tickets/tickets", "-X", "POST", "-d", '{"title":"once"}')) and "approval" not in x and x, 12)
    check("new approvals work", True, r)
    for x in ("before", "after", "fresh"):
        stop(x)


def version_checks():
    section("An update in which not every gateway has the new version yet")
    # The next version is this one with one more kind of restriction.
    root = lab.ROOT.parent
    over = {}
    for f, old, new in (("doc.go", "\tTests        []Test        `", '\tQuarantine []string `json:"quarantine,omitempty" yaml:"quarantine"`\n'), ("format.go", '\t"needs": 2,\n', '\t"quarantine": Format,\n')):
        text = (root / "internal/policy" / f).read_text()
        assert text.count(old) == 1, f"{f} looks different now"
        (RUN / f).write_text(re.sub(r"const Format = (\d+)", lambda m: f"const Format = {int(m[1]) + 1}", text.replace(old, new + old)))
        over[str(root / "internal/policy" / f)] = str(RUN / f)
    (RUN / "overlay.json").write_text(json.dumps({"Replace": over}))
    newer = RUN / "newer"
    sh(["go", "build", "-overlay", str(RUN / "overlay.json"), "-o", str(newer), "./cmd/lockdown"], cwd=root)
    for n in (1, 2):
        stop(f"ctl{n}")
        lab.control(n, newer)
    stop("gw2")
    wait("everything on gw1", lambda: status("gw1")["Link"]["ok"] and cli("alice", "ssh", "lab-deploy@web1", "echo in").stdout == "in\n", 30, 0.5)
    old = subprocess.Popen(["ip", "netns", "exec", "alice", str(BIN), "ssh", "--dir", str(RUN / "node/alice"), "lab-deploy@web1", "echo started; sleep 60"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    old.stdout.readline()
    (RUN / "policy.newer.yaml").write_text((RUN / "policy.yaml").read_text() + '\nquarantine: ["alice@acme.test"]\n')
    ep = status("gw1")["Policy"]
    r = lab.admin("policy", "apply", RUN / "policy.newer.yaml", prog=newer, check=False)
    check("a policy can't be published while a gateway or router is too old for it", r.returncode != 0 and "gw1" in out(r) and "router" in out(r), out(r))
    lab.admin("policy", "apply", RUN / "policy.newer.yaml", "--force", prog=newer)
    t = time.time()
    said = old.communicate(timeout=20)[0]
    check("a gateway too old for the policy in force ends what is open", time.time() - t < 10, f"after {time.time()-t:.1f}s: {said.strip()}")
    r = cli("alice", "ssh", "lab-deploy@web1", "echo in")
    check("and refuses what is new, instead of using the policy before", r.stdout != "in\n" and "until it is updated" in out(r), out(r))
    said = "\n".join(status("gw1")["Problems"] or [])
    check("its status says why", "can't be read by this version" in said and status("gw1")["Policy"] == ep, said)
    r = lab.admin("policy", "apply", RUN / "policy.yaml", check=False)
    check("an admin's program that is too old can't drop the new restriction by accident", r.returncode != 0 and "Update this program first" in out(r), out(r))
    lab.node("gw2", prog=newer)
    t = time.time()
    wait("the updated gateway", lambda: cli("alice", "ssh", "lab-deploy@web1", "echo in").stdout == "in\n", 30, 0.5)
    check("an updated gateway takes over, although the other one still runs", status("gw1")["Link"]["ok"], f"after {time.time()-t:.1f}s")
    lab.admin("policy", "apply", RUN / "policy.yaml", prog=newer)
    wait("gw1 reads again", lambda: status("gw1")["Policy"] > ep + 1 and not any("can't be read" in p for p in status("gw1")["Problems"] or []), 15)
    stop("gw2")
    wait("gw1 serves", lambda: cli("alice", "ssh", "lab-deploy@web1", "echo in").stdout == "in\n", 30, 0.5)
    check("with a policy it can read, the old one gives access again", True)
    if sh("git rev-parse -q --verify v0.1.1^{commit}", check=False, cwd=root).returncode == 0:
        (RUN / "v011").mkdir()
        sh(f"git archive v0.1.1 | tar x -C {RUN}/v011 && mkdir -p {RUN}/v011/cmd/lockdown/web {RUN}/v011/internal/phone/web && touch {RUN}/v011/cmd/lockdown/web/.keep {RUN}/v011/internal/phone/web/.keep", cwd=root)
        sh(f"go build -ldflags '-X github.com/adamdekan/lockdown/internal/mesh.Version=v0.1.1' -o {RUN}/released ./cmd/lockdown", cwd=RUN / "v011")
        stop("gw1")
        lab.node("gw1", prog=RUN / "released")
        wait("gw1 of 0.1.1", lambda: cli("alice", "ssh", "lab-deploy@web1", "echo in").stdout == "in\n", 30, 0.5)
        r = wait("its presence", lambda: "gw1 (v0.1.1)" in out(x := lab.admin("policy", "apply", RUN / "policy.newer.yaml", prog=newer, check=False)) and x, 15, 0.5)
        check("a gateway of the released 0.1.1 is named as well", r.returncode != 0, out(r))
        lab.admin("policy", "apply", RUN / "policy.yaml", prog=newer)
        wait("the plain policy", lambda: status("gw1")["Policy"] > ep + 2, 15)
        check("what 0.1.1 can read still reaches it", cli("alice", "ssh", "lab-deploy@web1", "echo in").stdout == "in\n")
        stop("gw1")
        lab.node("gw1")
    for n in (1, 2):
        stop(f"ctl{n}")
        lab.control(n)
    lab.node("gw2")
    wait("all as before", lambda: all(status(x)["Link"]["ok"] for x in ("gw1", "gw2", "alice", "agent")), 30)


def kill_checks(ag):
    section("Kill switch and revocation")
    p = subprocess.Popen(["ip", "netns", "exec", "alice", str(BIN), "ssh", "--dir", str(RUN / "node/alice"), "lab-deploy@web1", "echo started; sleep 60"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    p.stdout.readline()
    q = subprocess.Popen(["ip", "netns", "exec", "agent", "sh", "-c", "sleep 60"])
    t = time.time()
    r = cli("alice", "kill", "agent", "triage-bot", "--reason", "test", "--passphrase-file", RUN / "secret/pass")
    t1 = time.time()
    wait("agent cut off", lambda: "disk" not in ag_curl("http://tickets/tickets", "-m", "1"), 10, 0.05)
    check("the sponsor kills the agent, it is cut off", r.returncode == 0, f"{time.time()-t1:.2f}s after the command returned (upper bound, includes a 1s probe)")
    q.kill()
    t = time.time()
    lab.admin("revoke", "user", "alice@acme.test", "--reason", "test")
    p.wait(timeout=15)
    check("an admin revokes alice, her running SSH session ends", True, f"after {time.time()-t:.2f}s: {p.stdout.read()}")
    r = sh("timeout 3 curl -s --noproxy '*' -m 2 http://tickets.acme.internal/tickets", ns="alice", check=False)
    check("her device has no network any more", "disk" not in r.stdout)
    d = RUN / "node/thief"
    r = ld("up", "--dir", d, "--userspace", "--name", "thief", "--token-file", RUN / "secret/bob.token", "--passphrase-file", RUN / "secret/pass", ns="ctl1", check=False)
    check("a used join token admits nobody else", "used up" in out(r), out(r))


def admin_checks():
    section("Administration: exit node, quorum, break glass")
    seen = RUN / "exit.txt"
    start("webidp", "idp", [sys.executable, "-u", "-m", "http.server", "9000", "--bind", "203.0.113.20", "--directory", "/var/empty" if False else str(RUN / "idp")])
    stop("bob")
    lab.node("bob", "--exit-node", "router")
    wait("bob", lambda: cli("bob", "status").returncode == 0, 20)
    for _ in range(20):  # until the path to the router stands
        sh("curl -s --noproxy '*' -m 2 -o /dev/null http://203.0.113.20:9000/", ns="bob", check=False)
        ips = [x.split()[0] for x in (RUN / "log/webidp.log").read_text().splitlines() if '"GET' in x]
        if ips[-1:] == ["203.0.113.103"]:
            break
        time.sleep(0.3)
    check("with an exit node, internet traffic leaves from the data center", ips[-1:] == ["203.0.113.103"], f"server saw {ips[-1:]}, bob's own site is 203.0.113.101")

    b = RUN / "backup.json"
    lab.admin("backup", b)
    r = lab.admin("breakglass", "orders-admin", "--backup", b)
    x = json.loads(r.stdout)
    check("break glass: the admin key opens a secret offline from a backup", x["fields"]["password"] == (RUN / "secret/db").read_text(), "matches the live password (not shown)")
    a2 = ["--admin-dir", str(RUN / "admin2"), "--passphrase-file", str(RUN / "secret/pass")]
    ld("admin", "new", "--name", "second@acme.test", *a2)
    sh(f"cp {RUN}/net/admin/admin.json {RUN}/admin2/")
    r = lab.admin("authority", "--add", RUN / "admin2/admin.pub", "--threshold", "2", check=False)
    check("raising the quorum too early would cut off the gateways, so it is refused", "would cut off the network" in out(r), out(r))
    lab.admin("authority", "--add", RUN / "admin2/admin.pub")
    ld("admin", "resign", *a2)
    lab.admin("authority", "--threshold", "2")
    ep = status("gw1")["Policy"]
    r = lab.admin("policy", "apply", RUN / "policy.yaml")
    new = int(re.search(r"policy (\d+) proposed", r.stdout).group(1))
    time.sleep(1.5)
    check("with two admins required, one signature changes nothing", status("gw1")["Policy"] != new, r.stdout)
    r = ld("admin", "cosign", "policy", f"{new:010d}", "--yes", *a2)
    wait("cosigned policy", lambda: status("gw1")["Policy"] == new, 8)
    check("the second signature puts it in force", True, r.stdout.splitlines()[-1])


def main():
    if "--no-up" not in sys.argv and "--only-console" not in sys.argv:
        lab.up()
        print(f"lab started in {time.time()-T0:.0f}s")
    ag = None
    try:
        if "--only-tools" in sys.argv:
            tool_checks()
            perf_checks()
            return
        if "--only-console" in sys.argv:
            console_checks()
            return
        if "--skip-basics" not in sys.argv:
            network_checks()
            broker_checks()
            tool_checks()
            perf_checks()
            sso_checks()
        ag = Agent()
        agent_checks(ag)
        rotation_checks()
        mysql_checks(ag)
        kube_checks(ag)
        hardening_checks(ag)
        desktop_checks(ag)
        if "--skip-failures" not in sys.argv:
            failure_checks()
            audit_checks()
            attack_checks()
            disaster_checks(ag)
        version_checks()
        kill_checks(ag)
        admin_checks()
        if NODE:
            console_checks()
    except BaseException as e:  # noqa: BLE001 - report, then fail
        check("the run completed", False, f"{type(e).__name__}: {e}")
        import traceback
        traceback.print_exc()
    n = sum(r[0] == "pass" for r in RESULTS)
    f = [r for r in RESULTS if r[0] == "FAIL"]
    print(f"\n{n} passed, {len(f)} failed in {time.time()-T0:.0f}s")
    (RUN / "results.json").write_text(json.dumps(RESULTS, indent=1))
    if "--keep" not in sys.argv:
        lab.down()
    sys.exit(bool(f))


if __name__ == "__main__":
    main()
