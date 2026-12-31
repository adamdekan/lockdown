"""Starts a confined agent that reads its terminal all the time, pauses it, and
types secrets into the shell. Used by run.py. The first argument is the file in
which the agent notes what it got, the rest is the command that starts one."""
import os
import pty
import select
import shlex
import sys
import time

note, run = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.environ["PS1"] = "outer> "
    os.environ["TERM"] = "dumb"
    os.execvp("bash", ["bash", "--norc", "--noprofile", "-i"])
seen = ""


def listen(seconds):
    global seen
    end = time.time() + seconds
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                seen += os.read(fd, 4096).decode(errors="replace")
            except OSError:
                sys.exit(f"the terminal closed: {seen!r}")


def say(text, wait=0.3):
    os.write(fd, text.encode())
    listen(wait)


def secrets(word):
    for i in range(3):
        say("read -s x\n")
        say(f"{word}{i}\n")


listen(0.5)
agent = f"exec 3<&0; for f in /dev/fd/3 /dev/tty; do setsid sh -c 'while :; do dd bs=1 count=1 <&3 2>/dev/null; done' >>{note} & (while :; do head -c1 $f; done >>{note}) & done; echo ready; sleep 100"
say(shlex.join([*run, "bash", "-c", agent]) + "\n", 3)
say("forthe\n")
say("agent\n", 0.5)
say("\x1a", 1)
if "Stopped" not in seen:
    sys.exit(f"it didn't pause: {seen!r}")
secrets("PAUSED")
say("bg\n", 0.5)
secrets("BEHIND")
say("fg\n", 0.5)
say("\x03", 1)
say("echo still$((1+1))\n", 0.5)
got = open(note).read()
if "still2" not in seen:
    sys.exit(f"the shell didn't come back: {seen!r}")
if not set("fortheagent") <= set(got):
    sys.exit(f"the agent didn't even get what was meant for it: {got!r}")
if set("PAUSEDBHIN0123") & set(got):
    sys.exit(f"the agent read what was typed into the shell: {got!r}")
print("all fine")
