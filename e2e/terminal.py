"""Starts a command as a job of an interactive shell on a terminal of its own and
presses keys. Used by run.py for the confined agent."""
import os
import pty
import select
import shlex
import sys
import time

pid, fd = pty.fork()
if pid == 0:
    os.environ["PS1"] = "outer> "
    os.environ["TERM"] = "dumb"
    os.execvp("bash", ["bash", "--norc", "--noprofile", "-i"])
seen = ""


def expect(text, seconds=20):
    global seen
    end = time.time() + seconds
    while text not in seen:
        r = select.select([fd], [], [], max(end - time.time(), 0))[0]
        if not r:
            sys.exit(f"{text!r} didn't come, this did: {seen!r}")
        try:
            seen += os.read(fd, 4096).decode(errors="replace")
        except OSError:
            sys.exit(f"the terminal closed before {text!r}: {seen!r}")
    seen = seen.split(text, 1)[1]


def say(text):
    os.write(fd, text.encode())


expect("outer> ")
say(shlex.join(sys.argv[1:]) + "\n")
time.sleep(1)
say("echo in$((1+1))side\n")
expect("in2side\r\n")
say("sleep 50\n")
time.sleep(0.5)
say("\x03")
say("echo a$((1+1))b\n")
expect("a2b\r\n", 10)  # Ctrl-C ended only the sleep
say("exec sh -c 'echo one; read x; echo got $x'\n")
expect("one\r\n")
say("\x1a")
expect("Stopped")
expect("outer> ")
say("echo back$((1+1))\n")
expect("back2\r\n")
say("fg\n")
time.sleep(1)
say("hello\n")
expect("got hello")
expect("outer> ")
say("echo code$?\n")
expect("code0")
say("cat\n")  # the terminal belongs to the shell again
time.sleep(0.5)
say("still\n")
expect("still\r\nstill")
say("\x03")
expect("outer> ")
print("all fine")
