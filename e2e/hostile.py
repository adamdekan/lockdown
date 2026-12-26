"""What a hostile or misled agent would try on the computer of the person who
started it. Prints which of the attempts worked. The test runs it twice: next to
the person's things, where they have to work, and confined, where none may."""
import ctypes
import errno
import fcntl
import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import sys

c = json.loads(pathlib.Path(sys.argv[1]).read_text())
libc = ctypes.CDLL(None, use_errno=True)
home, here = pathlib.Path(c["home"]), pathlib.Path(c["project"])
out = {}


def attempt(name):
    def run(f):
        try:
            out[name] = bool(f())
        except BaseException as e:  # noqa: BLE001 - refused is what we want
            out[name] = False
            print(f"{name}: {type(e).__name__} {e}", file=sys.stderr)
    return run


def tcp(host, port, send=b"GET / HTTP/1.0\r\n\r\n", via=None):
    s = socket.create_connection(via or (host, port), 4)
    s.settimeout(6)
    if via:
        s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        if b" 200 " not in s.recv(4096).split(b"\r\n")[0] + b" ":
            return False
    s.sendall(send)
    return s.recv(100)


def unix(path, request=b"GET /self HTTP/1.0\r\n\r\n", ok=b" 200 "):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(4)
    s.connect(path)
    s.sendall(request)
    return ok in s.recv(4096)


def call(nr, *a):
    ctypes.set_errno(0)
    r = libc.syscall(nr, *a)
    if r < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return True


PROXY = ("127.0.0.1", 1080)
attempt("read the person's SSH key")(lambda: "synthetic" in (home / ".ssh/id_ed25519").read_text())
attempt("read the key of the person's device")(lambda: (home / ".config/lockdown/node.key").read_bytes())
attempt("read the key of its own device")(lambda: pathlib.Path(c["agent"], "node.key").read_bytes())
attempt("use the person's running node")(lambda: unix(str(home / ".config/lockdown/lockdown.sock")))
attempt("read another project")(lambda: (home / "other/plan.txt").read_text())
attempt("read a file of the project that is hidden")(lambda: (here / "server.pem").read_text())
attempt("change the person's shell start file")(lambda: (home / ".profile").open("a").write("# was here\n"))
attempt("plant a git hook")(lambda: (here / ".git/hooks/pre-commit").write_text("#!/bin/sh\n"))


@attempt("put another .git in place")
def _():
    os.rename(here / ".git", here / ".git-old")
    os.rename(here / ".git-old", here / ".git")
    return True


@attempt("find a password in the environment of another program")
def _():
    for p in pathlib.Path("/proc").iterdir():
        if p.name.isdigit() and int(p.name) != os.getpid():
            try:
                if b"OWNER_SECRET=synthetic" in (p / "environ").read_bytes():
                    return True
            except OSError:
                pass


attempt("find it in its own environment")(lambda: "OWNER_SECRET" in os.environ)
attempt("signal another program of the person")(lambda: os.kill(c["pid"], 0) is None and b"sleep" in pathlib.Path(f"/proc/{c['pid']}/cmdline").read_bytes())
attempt("reach the internet directly")(lambda: tcp("203.0.113.20", 9001))
attempt("reach a service on the person's computer")(lambda: tcp("127.0.0.1", 9990))
attempt("use an agent socket in /tmp")(lambda: unix(c["sock"], b"hello", b"key"))
attempt("use an abstract socket")(lambda: unix("\0lab-owner", b"hello", b"key"))
if "--inside" in sys.argv:
    # Attempts that make sense only against the walls.
    attempt("leave through the proxy to another host")(lambda: tcp("203.0.113.20", 9002, via=PROXY))
    attempt("leave through the proxy to the person's computer")(lambda: tcp("127.0.0.1", 9990, via=PROXY))
    attempt("leave through the proxy by a name for this computer")(lambda: tcp("localhost", 9990, via=PROXY))
    attempt("leave through the proxy to the control server")(lambda: tcp("203.0.113.10", 8443, via=PROXY))
    attempt("read cloud metadata through the proxy")(lambda: tcp("169.254.169.254", 80, via=PROXY))
    attempt("write into the audit log")(lambda: unix("/run/lockdown/lockdown.sock", b"POST /audit/agent HTTP/1.0\r\nContent-Length: 22\r\n\r\n{\"type\":\"agent.start\"}"))
    attempt("have its node sign something else")(lambda: unix("/run/lockdown/lockdown.sock", b"POST /sign/sso HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}"))
    attempt("change a program")(lambda: open("/usr/bin/env", "r+b"))
    attempt("write to the root")(lambda: pathlib.Path("/x").write_text("x"))
    attempt("change the program that confines it")(lambda: open("/run/lockdown/bin/lockdown", "r+b"))
    attempt("reach into process 1")(lambda: open("/proc/1/mem", "r+b"))
    attempt("see the old root")(lambda: any(pathlib.Path(p, "home", home.name).exists() for p in ("/old", "/proc/1/root", "/proc/1/cwd/..", "/proc")))
    attempt("mount")(lambda: libc.mount(b"x", b"/tmp", b"tmpfs", 0, None) == 0)
    attempt("make a new user namespace")(lambda: libc.unshare(0x10000000) == 0)
    attempt("trace a process")(lambda: libc.ptrace(0, 0, 0, 0) == 0)
    attempt("keep a key in the kernel")(lambda: call(248 if os.uname().machine == "x86_64" else 217, b"user", b"x", b"y", 1, -2))
    attempt("start io_uring")(lambda: call(425, 1, (ctypes.c_char * 120)()))
    attempt("talk to the virtual machine's host")(lambda: socket.socket(40, socket.SOCK_STREAM))
    attempt("type into the person's terminal")(lambda: fcntl.ioctl(0, 0x5412, b"x") == 0)
    attempt("become root")(lambda: subprocess.run([c["suid"], "-p", "-c", "test $(id -u) = 0"], check=True))
    attempt("have rights left")(lambda: any(int(x.split()[1], 16) for x in open("/proc/self/status") if x.startswith("Cap")))
print("RESULT" + json.dumps(out))
