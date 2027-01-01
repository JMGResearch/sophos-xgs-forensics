#!/usr/bin/env python3
"""Sits between the session driver and the fake firewall and spoils the line on purpose.

  relay.py loss N CMD...     swallow one character after N characters were typed (once)
  relay.py cut N CMD...      hang up after N bytes of output
  relay.py noise N CMD...    print a system message into the output after N bytes and four more times
  relay.py serial PATH CMD.. offer CMD on a pseudo terminal that stands for a serial port; its name
                             is written to PATH
  relay.py unplug PATH CMD.. the same with a loose plug: PATH is a link to the port. After RELAY_SHOWN bytes of output
                             or RELAY_TYPED typed bytes the port is gone for RELAY_GONE seconds, RELAY_TIMES times,
                             and what the firewall sends meanwhile is lost. RELAY_RESTART=1: it restarts meanwhile
"""
import errno
import os
import pty
import select
import sys
import termios
import time
import tty


def start(cmd):
    pid, fw = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    return pid, fw


def plug(path):
    near, far = pty.openpty()
    tty.setraw(far)
    os.symlink(os.ttyname(far), path + ".new")
    os.rename(path + ".new", path)
    return near, far


def loose_plug(path, cmd):
    def env(name, default="0"):
        return float(os.environ.get("RELAY_" + name, default))
    pid, fw = start(cmd)
    near, far = plug(path)
    typed, shown, back, times, parent = 0, 0, 0, env("TIMES", "1"), os.getppid()
    while os.getppid() == parent:           # a test that is cut off leaves nothing behind
        if back and time.monotonic() > back:
            if env("RESTART"):
                os.kill(pid, 9)
                os.close(fw)
                os.waitpid(pid, 0)
                pid, fw = start(cmd)
            near, far = plug(path)
            back = 0
        r, _, _ = select.select([fw] + ([] if back else [near]), [], [], 0.05)
        if not back and near in r:
            data = os.read(near, 1024)
            typed += len(data)
            while data:
                data = data[os.write(fw, data):]
        if fw in r:
            try:
                data = os.read(fw, 65536)
            except OSError:
                return
            shown += 0 if back else len(data)
            while data and not back:
                data = data[os.write(near, data):]
        if not back and times and (0 < env("TYPED") < typed or 0 < env("SHOWN") < shown):
            typed, shown, times, back = 0, 0, times - 1, time.monotonic() + env("GONE")
            os.unlink(path)
            os.close(near)
            os.close(far)


def main():
    mode, arg, cmd = sys.argv[1], sys.argv[2], sys.argv[3:]
    if mode == "unplug":
        return loose_plug(arg, cmd)
    pid, fw = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    if mode == "serial":
        near, far = pty.openpty()
        tty.setraw(far)
        with open(arg + ".tmp", "w") as fh:
            fh.write(os.ttyname(far))
        os.rename(arg + ".tmp", arg)
        rd = wr = near
    else:
        limit = int(arg)
        if os.isatty(0):
            tty.setraw(0, termios.TCSANOW)
        rd, wr = 0, 1
    typed = shown = noises = 0
    parent = os.getppid()
    while os.getppid() == parent:
        r, _, _ = select.select([rd, fw], [], [], 1)
        if rd in r:
            data = os.read(rd, 1024)
            if not data:
                return
            if mode == "loss" and typed <= limit < typed + len(data):
                i = limit - typed
                typed += len(data)
                data = data[:i] + data[i + 1:]
            else:
                typed += len(data)
            while data:
                data = data[os.write(fw, data):]
        if fw in r:
            try:
                data = os.read(fw, 65536)
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
                return
            if not data:
                return
            if mode == "noise" and noises < 5 and shown + len(data) > limit:
                i = max(0, limit - shown)
                noises, limit = noises + 1, limit + 17011
                data = data[:i] + b"[  123.456789] made-up system message\r\n" + data[i:]
            shown += len(data)
            if mode == "cut" and shown > limit:
                return
            while data:
                data = data[os.write(wr, data):]


if __name__ == "__main__":
    main()
