#!/usr/bin/env python3
"""Fills a running lab with people, agents and real activity, so that the web
interface has something to show. All names are made up.

usage: demo.py"""
import json
import subprocess
import time

import lab
from lab import BIN, NODES, RUN, ld, sh

PASS = ["--passphrase-file", RUN / "secret/pass"]
MORE = [
    ("carol-mac", "relay3", ["--user", "carol@acme.test"]),
    ("dave-laptop", "ctl2", ["--user", "dave@acme.test"]),
    ("deploy-bot", "ctl1", ["--kind", "agent", "--user", "bob@acme.test"]),
    ("report-bot", "idp", ["--kind", "agent", "--user", "alice@acme.test"]),
    ("backup-1", "ctl1", ["--kind", "service", "--tags", "tag:backup"]),
]


def cli(who, cmd, *args):
    return ld(cmd, "--dir", RUN / "node" / who, *args, ns=NODES[who][0], check=False)


def agent(url, *args):
    cred = (RUN / "node/agent/proxy.cred").read_text()
    sh(["curl", "-s", "-m", "20", "--noproxy", "", "-x", f"http://lockdown:{cred}@127.0.0.1:1080", *args, url], ns="agent", check=False)


def seed():
    for name, ns, args in MORE:
        lab.invite(name, "--name", name, *args)
        NODES[name] = (ns, ["--userspace"])
        lab.node(name)
    time.sleep(2)
    cli("alice", "task", "triage-bot", "--purpose", "Nightly triage of open tickets", "--resources", "orders-db,tickets,tickets-mcp,web1", "--for", "2h", *PASS)
    time.sleep(1.5)
    for u in ("alice", "bob"):
        cli(u, "psql", "orders-db", "--profile", "read", "--", "-qAtc", "select count(*) from orders")
        cli(u, "ssh", "lab-deploy@web1", "uptime; id -un")
        cli(u, "ssh", "lab-legacy@web2", "df -h /")
        sh(["curl", "-s", "--noproxy", "*", "-m", "20", "http://tickets.acme.internal/tickets"], ns=u, check=False)
    cli("alice", "ssh", "root@web1", "id")
    cli("alice", "psql", "orders-db", "--profile", "read", "--", "-qAtc", "delete from orders")
    for _ in range(6):
        agent("http://tickets/tickets")
    for tool in ("search", "delete_everything"):
        agent("http://tickets-mcp/mcp", "-X", "POST", "-d", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}}))
    agent("http://tickets/tickets", "-X", "POST", "-d", '{"title":"Disk almost full on web2"}')
    r = cli("alice", "request", "orders-db", "db:write", "--reason", "Try something in production")
    time.sleep(1)
    cli("bob", "deny", r.stdout.split()[-1], *PASS)
    cli("bob", "request", "orders-db", "db:write", "--reason", "Fix the wrong status of order 4711")
    cli("alice", "request", "web1", "ssh:sftp", "--reason", "Copy the crash dump, ticket 2041")
    cli("bob", "secret", "rotate", "orders-admin")
    for u, to, cmd in (("alice", "lab-deploy@web1", "top -b -d 5"), ("bob", "lab-legacy@web2", "tail -f /etc/hostname")):
        lab.start(f"open-{u}", u, [BIN, "ssh", "--dir", RUN / "node" / u, to, cmd])


if __name__ == "__main__":
    seed()
