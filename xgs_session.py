#!/usr/bin/env python3
"""xgs_session.py - collect evidence from a running Sophos Firewall over SSH or its serial console.

xgs_forensic.sh runs this for you. You log in yourself; your keys go straight to the firewall and are
never recorded. Once the menu appears, the script picks "Device Management" and "Advanced Shell",
types the collector (xgs_collect.sh) into the shell's memory, checks that it arrived unchanged, and
runs it. Nothing is written to the firewall's disks by this script. Then it asks for the files that
look suspicious, and for a copy of the disks if --raw-disk is given.

  xgs_session.py --case DIR --host 192.0.2.1
  xgs_session.py --case DIR --console /dev/ttyUSB0

Exit status: 0 complete, 3 partly complete (what arrived is kept), 1 failed, 2 wrong usage.
"""
from __future__ import annotations

import argparse
import codecs
import datetime as dt
import errno
import fcntl
import glob
import gzip
import hashlib
import json
import os
import pty
import random
import re
import select
import shlex
import signal
import struct
import subprocess
import sys
import termios
import time
import tty
import zlib

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from xfa import VERSION, triage  # noqa: E402
from xfa import parsers as P  # noqa: E402
from xfa.iocs import load_ioc_paths  # noqa: E402
from xfa.util import MiB, human_bytes, sanitize  # noqa: E402
from xgs_unpack import Parser, Store  # noqa: E402

COLLECTOR = os.path.join(HERE, "xgs_collect.sh")
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[ -/]+[0-~]|[0-OQ-WYZ\\`-~])")
MENU = re.compile(r"(?im)^[ \t]*(\d{1,2})[.)]?[ \t]+(Device Management|Advanced Shell)\b")
EXIT = re.compile(r"(?im)^[ \t]*(\d{1,2})[.)]?[ \t]+(?:Exit|Log ?out)[ \t]*$")
LOGIN = re.compile(r"(?im)^[^\n]{0,80}\b(?:password|login|user ?name)[ \t]*:[ \t]*$")
ASKS_NUMBER = re.compile(r"(?i)\b(select|enter|choose)\b.*(menu|number|option|choice).*:\s*$")
PROMPT = re.compile(r"^(?=.*[A-Za-z0-9~/])[^\n]{0,200}[#$]\s*$")
# the collector of an earlier run that was cut off, still at work on this console
LEFT = re.compile(r"(?m)^@@[a-z]{16} (?:BEGIN|END|DONE|READY)\b")
SYS_TTY = "/sys/class/tty"
RAW_PIECE = 32      # MiB asked for at a time
# snapshots that are compared with each other: if one has to be taken again, all are
TOGETHER = (("proc/ps_before", "proc/processes", "proc/hidden", "proc/ps_after"), ("net/proc_net", "proc/fds", "net/netstat"))
CTRL_C, CTRL_T, CTRL_Q = b"\x03", b"\x14", b"\x1d"


def utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hms(s: float) -> str:
    return "%02d:%02d:%02d" % (s // 3600, s % 3600 // 60, s % 60)


class Closed(Exception):
    """The connection ended."""


class Stopped(Exception):
    """The user, or the time limit, ended the collection."""


class Unplugged(Exception):
    """The serial port has disappeared: a loose plug, or the USB adapter was reset."""


class Replugged(Exception):
    """It is back, but part of the collector was lost on its way to the firewall."""


def adapter(port: str) -> tuple:
    """Maker, product, serial number, interface and port number of the USB adapter behind a serial port. () for other ports."""
    def text(name):
        try:
            with open(os.path.join(d, name), encoding="utf-8", errors="replace") as fh:
                return fh.read().strip()
        except OSError:
            return ""
    d = os.path.realpath(os.path.join(SYS_TTY, os.path.basename(os.path.realpath(port)), "device"))
    number, interface = text("port_number"), ""
    while len(d) > 1:
        interface = interface or text("bInterfaceNumber")
        if text("idVendor"):
            return text("idVendor"), text("idProduct"), text("serial"), interface, number
        d = os.path.dirname(d)
    return ()


def serial_ports(like: tuple) -> list:
    """The serial ports whose USB adapter looks like this one."""
    try:
        names = sorted(n for n in os.listdir(SYS_TTY) if n.startswith(("ttyUSB", "ttyACM")))
    except OSError:
        return []
    return ["/dev/" + n for n in names if like and adapter("/dev/" + n) == like]


def also_open_in(port: str) -> list:
    """Other programs that have this port open. They would take part of the data away."""
    real, found = os.path.realpath(port), set()
    for fd in glob.glob("/proc/[0-9]*/fd/*"):
        pid = fd.split("/")[2]
        try:
            if int(pid) != os.getpid() and os.readlink(fd) == real:
                with open("/proc/%s/comm" % pid, encoding="utf-8", errors="replace") as fh:
                    found.add("%s (process %s)" % (sanitize(fh.read().strip(), 40), pid))
        except OSError:
            pass
    return sorted(found)


def kernel_says() -> list:
    """What this computer's kernel said about USB and serial ports in the last two minutes."""
    try:
        out = subprocess.run(["dmesg"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for line in out.decode("utf-8", "replace").split("\n"):
        m = re.match(r"\[ *(\d+)\.\d+\] (.*\b(?:usb|tty(?:USB|ACM)\d).*)", line)
        if m and time.monotonic() - int(m.group(1)) < 120:
            found.append(sanitize(m.group(2), 160))
    return found[-6:]


class DisplayFilter:
    """Text from the firewall as it may be shown on the user's terminal. Colours, cursor movement and
    clearing pass; everything else a terminal would obey (title changes, clipboard access, questions
    the terminal answers by typing) is removed."""
    CONTROL = re.compile("[\x00-\x06\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]")
    ESCAPE = re.compile(r"(\x1b\[[0-9;]*[ABCDGHJKdfm])|" + ANSI.pattern + r"|\x1b")

    def __init__(self):
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")
        self.held = ""

    def __call__(self, data: bytes) -> bytes:
        text = self.held + self.CONTROL.sub("", self.dec.decode(data))
        self.held = ""
        i = text.rfind("\x1b")
        if i >= 0 and len(text) - i < 4096 and not ANSI.match(text, i):     # perhaps the start of a sequence
            text, self.held = text[:i], text[i:]
        return self.ESCAPE.sub(lambda m: m.group(1) or "", text).encode("utf-8")


class Link:
    """The connection: a program (ssh, or a serial terminal program) on a pseudo terminal, or a serial
    device opened directly."""

    def __init__(self, argv=None, device=None, speed=38400):
        self.pid, self.fd, self.out, self.rate = 0, -1, bytearray(), 0
        self.device, self.speed, self.empty = device, speed, 0
        if device:
            self.plug_in(device)
            self.rate = speed // 10
            self.adapter = adapter(device)
            self.others = [p for p in serial_ports(self.adapter) if p != os.path.realpath(device)]
        else:
            self.pid, self.fd = pty.fork()
            if self.pid == 0:
                os.environ["TERM"] = "vt100"
                try:
                    os.execvp(argv[0], argv)
                except OSError as e:
                    os.write(2, ("cannot run %s: %s\r\n" % (argv[0], e.strerror)).encode())
                os._exit(127)
            fcntl.fcntl(self.fd, fcntl.F_SETFL, fcntl.fcntl(self.fd, fcntl.F_GETFL) | os.O_NONBLOCK)

    def plug_in(self, port: str) -> None:
        fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            a = termios.tcgetattr(fd)
            a[0] = a[1] = a[3] = 0
            a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            a[4] = a[5] = getattr(termios, "B%d" % self.speed)
            a[6][termios.VMIN], a[6][termios.VTIME] = 1, 0
            termios.tcsetattr(fd, termios.TCSANOW, a)
        except termios.error as e:
            os.close(fd)
            raise OSError(*e.args)
        self.fd, self.port, self.settings, self.empty = fd, port, a, 0

    def plug_in_again(self) -> bool:
        """Open the port if it is back. Its name can be another one then (ttyUSB0, ttyUSB1), so a USB adapter is known by
        its maker, product and serial number, and a second one of the same kind is never taken for it."""
        for port in [p for p in serial_ports(self.adapter) if p not in self.others] if self.adapter else [self.device]:
            try:
                self.plug_in(port)
                return True
            except OSError:
                pass
        return False

    def unplugged(self) -> None:
        os.close(self.fd)
        self.fd = -1
        raise Unplugged()

    def resize(self, rows: int, cols: int) -> None:
        if self.pid:
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def flush(self) -> None:
        try:
            n = os.write(self.fd, bytes(self.out[:self.rate // 20 or 4096]))
            del self.out[:n]
            if self.rate:
                termios.tcdrain(self.fd)
        except (OSError, termios.error) as e:
            if e.args[0] not in (errno.EAGAIN, errno.EINTR):
                if self.device:
                    self.unplugged()
                raise Closed(str(e))

    def read(self) -> bytes:
        try:
            data = os.read(self.fd, 262144)
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EINTR):
                return b""
            data = b""      # EIO: the program on the pseudo terminal has ended
        self.empty = 0 if data else self.empty + 1
        if not data:
            if not self.device or self.empty > 100:
                raise Closed("the connection was closed")
            try:        # works if the port is still there: another program has taken the data or changed the settings
                termios.tcsetattr(self.fd, termios.TCSANOW, self.settings)
            except termios.error:
                self.unplugged()
            time.sleep(0.05)
        return data

    def close(self) -> int:
        try:
            os.close(self.fd)
        except OSError:
            pass
        if not self.pid:
            return 0
        for sig in (0, signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
            if sig:
                try:
                    os.kill(self.pid, sig)
                except OSError:
                    pass
            for _ in range(20):
                pid, st = os.waitpid(self.pid, os.WNOHANG)
                if pid:
                    return os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)
                time.sleep(0.05)
        return -1


class Session:
    def __init__(self, args):
        self.a = args
        self.case = args.case
        self.nonce = "".join(random.SystemRandom().choice("abcdefghjkmnpqrstuvwxz") for _ in range(16))
        self.mark = ("@@" + self.nonce).encode()
        self.link = None
        self.state = "login"            # login: keys go to the firewall; collect: only Ctrl-C counts
        self.filter = DisplayFilter()
        self.tail = b""                 # recent output, searched for markers
        self.screen = ""                # what the firewall has shown since the last Enter
        self.typed = False              # the user has typed something that is not sent yet
        self.force = False
        self.quit = False
        self.last = time.monotonic()
        self.t0 = self.last
        self.warned = False
        self.recording = True
        self.resized = True
        self.isatty = os.isatty(0)
        self.keys_open = True
        self.saved_tty = None
        self.status_shown = ""
        self.received = 0
        self.breaks = 0                 # how often the serial port was gone for a while
        self.nudged = float("-inf")     # when an empty line was sent last, to find out whether the collector is waiting
        self.stale = False              # its answers may still be on their way
        self.parser = Parser(self.nonce)
        self.store = Store(os.path.join(self.case, "collected"))
        self.events = []
        self.info = {"tool": "xgs_session %s" % VERSION, "method": "console" if args.console else "ssh", "target": args.console or args.host,
                     "started_utc": utc(), "status": "not started", "prompt": "", "mode": args.mode, "logs": args.logs}
        for d in ("raw", "logs", "collected"):
            os.makedirs(os.path.join(self.case, d), mode=0o700, exist_ok=True)
        self.rec = open(os.path.join(self.case, "raw", "session_output.log"), "wb")
        self.typed_log = open(os.path.join(self.case, "logs", "session_typed.txt"), "w", encoding="utf-8")
        self.typed_log.write("# what this script typed into the firewall's session (your own keys are not recorded)\n")

    # ------------------------------------------------------------ user's terminal
    def raw_terminal(self) -> None:
        if self.isatty and self.saved_tty is None:
            self.saved_tty = termios.tcgetattr(0)
            tty.setraw(0)

    def restore_terminal(self) -> None:
        if self.saved_tty is not None:
            termios.tcsetattr(0, termios.TCSADRAIN, self.saved_tty)
            self.saved_tty = None

    def say(self, text: str) -> None:
        if self.status_shown:
            sys.stderr.write("\r\x1b[K" if self.isatty else "\n")
            self.status_shown = ""
        sys.stderr.write(text.replace("\n", "\r\n") + "\r\n" if self.saved_tty is not None else text + "\n")
        sys.stderr.flush()

    def status(self, text: str) -> None:
        text = text[:78]
        if self.isatty and text != self.status_shown:
            sys.stderr.write("\r\x1b[K" + text)
            sys.stderr.flush()
            self.status_shown = text

    # ------------------------------------------------------------ input and output
    def pump(self, wait: float = 0.2) -> bytes:
        """One round of moving data: keys to the firewall, its output into the recording."""
        if self.resized and self.isatty:
            self.resized = False
            try:
                rows, cols = struct.unpack("HHHH", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))[:2]
                self.link.resize(rows or 24, cols or 80)
            except OSError:
                pass
        r = [self.link.fd] + ([0] if self.keys_open else [])
        w = [self.link.fd] if self.link.out else []
        try:
            r, w, _ = select.select(r, w, [], wait)
        except InterruptedError:
            return b""
        if 0 in r:
            keys = os.read(0, 4096)
            if keys:
                self.on_keys(keys)
            else:
                self.keys_open = False
        try:
            if w:
                self.link.flush()
            if self.link.fd not in r:
                return b""
            data = self.link.read()
        except Unplugged:
            self.cable_lost()
            return b""
        if data:
            self.last, self.warned = time.monotonic(), False
            self.received += len(data)
            if self.recording:
                self.rec.write(data)
            self.tail = (self.tail + data)[-65536:]
        return data

    def cable_lost(self) -> None:
        """The serial port is gone. The collector on the firewall goes on, so wait for the port and go on as well."""
        note = {"lost_utc": utc()}
        self.info.setdefault("cable_lost", []).append(note)
        self.breaks += 1
        self.link.out.clear()
        wait = min(self.a.cable_wait, 60) if self.state == "leave" else self.a.cable_wait       # only the logout is left then
        time.sleep(0.5)         # until the kernel has said why
        self.say("The connection to %s is lost: a loose plug, or the USB adapter was reset.\n%sCheck the plugs at both ends. Waiting up to %d seconds "
                 "for it to come back. Ctrl-C: do not wait." % (self.link.port, "".join("  kernel: %s\n" % x for x in kernel_says()), wait))
        end = time.monotonic() + wait
        try:
            while not self.link.plug_in_again():
                if time.monotonic() > end or self.breaks > 50:
                    raise Closed("the USB adapter of the console cable disappeared and did not come back within %d seconds" % wait)
                if self.keys_open and select.select([0], [], [], 0.5)[0]:
                    keys = os.read(0, 4096)
                    self.keys_open = bool(keys)
                    if CTRL_C in keys or CTRL_Q in keys:
                        raise Closed("the USB adapter of the console cable disappeared, and the user did not wait for it")
                elif not self.keys_open:
                    time.sleep(0.5)
        finally:
            note["kernel"] = kernel_says()
        note.update(back_utc=utc(), port=self.link.port)
        self.say("It is back (%s). Going on." % self.link.port)
        self.screen, self.typed, self.last, self.warned = "", False, time.monotonic(), False
        self.nudged = float("-inf")
        if self.state == "collect" and not self.parser.started:
            raise Replugged()

    def on_keys(self, keys: bytes) -> None:
        if self.state != "login":
            if CTRL_C in keys and self.state == "collect":
                raise Stopped("stopped by the user")
            if CTRL_Q in keys and self.state == "leave":
                self.quit = True
            return
        if CTRL_T in keys:
            self.force = True
            keys = keys.replace(CTRL_T, b"")
        if CTRL_Q in keys:
            self.quit = True
            keys = keys.split(CTRL_Q)[0]
        if keys:
            self.link.out += keys
            self.typed = not keys.endswith((b"\r", b"\n"))
            if not self.typed:
                self.screen = ""

    def type_line(self, line: str, note: str = "") -> None:
        self.typed_log.write("%s %s\n" % (utc(), note or line))
        self.typed_log.flush()
        self.link.out += line.encode() + b"\r"

    def expect(self, rx: bytes, seconds: float):
        """Wait until the output contains rx. Output that was there before does not count."""
        self.tail = b""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            data = self.pump()
            if data and self.state == "login":
                self.show(data)
            m = re.search(rx, self.tail)
            if m:
                return m
        return None

    def who_answers(self, seconds: float) -> str:
        """After Ctrl-C: "shell" if the marker comes back, "menu" if the shell has ended and a menu asks for a number, "login" if
        the firewall asks for a name or password, else ""."""
        self.tail = b""
        end = time.monotonic() + seconds
        while time.monotonic() < end and not self.quit:
            self.pump()
            self.screen = ANSI.sub("", self.tail.decode("utf-8", "replace")).replace("\r", "")
            if re.search(re.escape(self.mark) + rb"END", self.tail):
                return "shell"
            if EXIT.search(self.screen) and ASKS_NUMBER.search(self.screen.rstrip("\n").rsplit("\n", 1)[-1].strip()):
                return "menu"
            if self.at_login():
                return "login"
        return ""

    def at_login(self) -> bool:
        """The firewall asks for a name or password: the session has ended. Nothing may be typed there."""
        last = ANSI.sub("", self.tail[-400:].decode("utf-8", "replace")).replace("\r", "").rsplit("\n", 1)[-1]
        return time.monotonic() - self.last > 0.5 and bool(LOGIN.match(last))

    def take_back(self) -> str:
        """End what runs in the shell. Returns who answers then, see who_answers()."""
        there, tries = "", 0
        while not there and not self.quit:
            tries += 1
            if tries <= 4:
                # Ctrl-C drops the rest of the collector: the prompt must never get it as commands. While the shell is still
                # switching the terminal it only counts as text, so it is repeated until someone answers. Some shells end
                # with it, and the menu is back: another Ctrl-C or a command would go to the menu then.
                self.link.out[:] = CTRL_C
                there = self.who_answers(1)
                if not there:
                    if tries > 1:       # Ctrl-C may be switched off here: end the transfer of the collector, or the collector
                        for line in ("", self.mark.decode() + " EOF", "QUIT"):
                            self.type_line(line)
                    self.type_line("printf '\\n%%s%%s\\n' %s END" % self.mark.decode())
                    there = self.who_answers(4)
            elif time.monotonic() - self.last > 30:
                break
            else:
                if tries == 5:
                    self.say("Ctrl-C has no effect on this firewall. Waiting until the collector ends. Ctrl-]: do not wait.")
                there = self.who_answers(5)
        return there

    def show(self, data: bytes) -> None:
        os.write(1, self.filter(data))

    # ------------------------------------------------------------ login and menu
    def login(self) -> bool:
        """Relay the login, walk the menu, return True at a shell prompt."""
        self.say("Log in as admin. Your keys go straight to the firewall and are not recorded.\n"
                 "%s\nCtrl-T: start at this prompt if it does not start by itself.   Ctrl-]: give up.\n%s" % (
                     "Go to the advanced shell yourself (5, then 3)." if self.a.manual_menu else
                     "The menu (5 Device Management, 3 Advanced Shell) is chosen for you.", "-" * 78))
        self.raw_terminal()
        self.screen, picked, tried, seen, enters, ended = "", {}, 0, "", 0, 0
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        calm = time.monotonic()
        limit = calm + self.a.login_timeout
        while True:
            data = self.pump()
            if self.quit:
                raise Stopped("given up during the login")
            if time.monotonic() > limit:
                raise Stopped("no shell after %d minutes" % (self.a.login_timeout // 60))
            if data:
                self.show(data)
                self.screen = (self.screen + ANSI.sub("", dec.decode(data)).replace("\r", ""))[-20000:]
                limit = max(limit, time.monotonic() + min(120, self.a.login_timeout))
            if ended < 2 and LEFT.search(self.screen):
                ended += 1
                self.say("\nAn earlier run that was cut off is still at work on the firewall. Ending it.")
                self.take_back()
                self.screen, self.last = LEFT.split(self.screen)[-1], time.monotonic()
                continue
            line = self.screen.rstrip("\n").rsplit("\n", 1)[-1].strip()
            if self.force:
                self.force = False
                if self.probe(line):
                    return True
                self.say("\nNo shell answered at this prompt.")
                continue
            quiet = time.monotonic() - self.last
            if quiet >= 0.8:
                calm = time.monotonic()
            elif time.monotonic() - calm > 10:
                calm = float("inf")         # say it once
                self.say("\nThis text does not stop. If it belongs to a run that was cut off, press Ctrl-C once.")
            if quiet < 0.8 or self.typed or self.link.out:
                continue
            if self.screen == seen:
                # Logged in, but nothing to recognize: a message of the system may sit on top of the menu or
                # prompt (common on a console). Enter shows it again. Never at a question.
                if quiet > 3 and enters < 3 and (picked or MENU.search(self.screen)) and not self.a.manual_menu and not re.search(r"[:?\])]$", line):
                    enters += 1
                    self.last = time.monotonic()
                    self.type_line("", "(Enter)")
                continue
            seen = self.screen
            if PROMPT.match(line) and not re.search(r"(?i)password|passphrase|login", line) and tried < 3:
                tried += 1
                if self.probe(line):
                    return True
                continue
            if self.a.manual_menu or not ASKS_NUMBER.search(line):
                continue
            items = MENU.findall(self.screen)
            if items:
                number, label = items[-1]
                label = label.title()
                if picked.get(label, 0) < 2:
                    picked[label] = picked.get(label, 0) + 1
                    self.screen = ""
                    self.type_line(number)

    def probe(self, line: str) -> bool:
        """Ask the prompt to print a marker. Only a shell can."""
        self.type_line("printf '%%s%%s\\n' %s OK" % self.mark.decode())
        if not self.expect(re.escape(self.mark) + rb"OK", 10):
            return False
        self.info["prompt"] = sanitize(line, 200)
        return True

    # ------------------------------------------------------------ sending and starting the collector
    def bootstrap(self) -> bool:
        with open(COLLECTOR, encoding="ascii") as fh:
            text = fh.read()
        want = text.rstrip("\n") + "\n"
        if max(map(len, want.split("\n"))) > 4000:
            raise ValueError("a line of the collector is too long for a terminal")
        n = self.mark.decode()
        self.info["collector_sha256"] = hashlib.sha256(want.encode()).hexdigest()
        for attempt in range(2):
            # only the shell's own commands: BusyBox sed reads a line ahead and would swallow the next command
            self.type_line("stty -echo -opost;printf '%%s%%s\\n' %s RDY;S=$(while IFS= read -r l;do case $l in ('%s EOF')break;;esac;printf '%%s\\n' \"$l\";done)" % (n, n))
            if not self.expect(re.escape(self.mark) + rb"RDY", 15):
                self.say("The shell does not answer.")
                return False
            self.typed_log.write("%s (the text of xgs_collect.sh, sha256 %s)\n" % (utc(), self.info["collector_sha256"]))
            body = want + n + " EOF\n"
            step = 1 << 20 if attempt == 0 else 512
            for i in range(0, len(body), step):
                self.link.out += body[i:i + step].encode()
                while self.link.out:
                    self.status("sending the collector: %d of %d KiB" % ((len(body) - len(self.link.out)) // 1024 if attempt == 0 else i // 1024, len(body) // 1024))
                    self.pump(0.05)
                if attempt:
                    time.sleep(0.05)        # second try: slowly, for lines that lose characters
            self.type_line("printf '%%s%%s\\n' %s \"$(printf '%%s\\n' \"$S\"|{ sha256sum||md5sum;}|cut -c1-64)\"" % n)
            m = self.expect(re.escape(self.mark) + rb"([0-9a-f]{64}|[0-9a-f]{32}) *(?:-|\r|\n)", 60)
            got = m.group(1).decode() if m else ""
            if got and got in (self.info["collector_sha256"], hashlib.md5(want.encode()).hexdigest()):
                self.info["collector_check"] = "sha256" if len(got) == 64 else "md5"
                return True
            self.say("The collector did not arrive unchanged%s." % (", trying again more slowly" if attempt == 0 else ""))
        return False

    def start_over(self) -> None:
        """The cable was gone while the collector was typed in, so part of it is missing: back to the prompt first."""
        there = self.take_back()
        if there == "menu":
            self.type_line("", "(Enter)")       # shows the menu again
        if there != "shell":
            self.state = "login"
            self.login()
            self.state = "collect"

    def start_collector(self) -> None:
        a = self.a
        self.state = "collect"
        self.tail = b""
        self.type_line("printf '%%s\\n' \"$S\"|XC_NONCE=%s XC_MODE=%s XC_LOGS=%s XC_LOG_KB=%d XC_GET_KB=%d XC_LOOP=1 sh;printf '\\n%%s%%s\\n' %s END" % (
            self.nonce, a.mode, a.logs, a.log_kb, a.get_kb, self.mark.decode()))

    # ------------------------------------------------------------ receiving
    def next_event(self):
        """The next event from the collector."""
        while not self.events:
            data = self.pump(0.5)
            if data:
                self.events += self.parser.feed(data)
                if not self.events and self.mark + b"END" in self.tail:
                    raise Closed("the collector ended early")
            idle = time.monotonic() - self.last
            if idle > 5 and self.at_login():
                raise Closed("the firewall asks for a login again, so its session has ended")
            if self.breaks and idle > 5 and time.monotonic() - self.nudged > 30:
                # the end may have been lost: a collector that is waiting for requests answers an empty line with READY
                self.nudged, self.stale = time.monotonic(), True
                self.link.out += b"\n"
            if idle > self.a.idle_limit:
                raise Stopped("nothing arrived for %d minutes" % (self.a.idle_limit // 60))
            if idle > self.a.idle_limit / 2 and not self.warned:
                self.warned = True
                self.say("Nothing has arrived for %d minutes. Still waiting; Ctrl-C stops and keeps what is here." % (idle // 60))
            cur = self.parser.current[0] if self.parser.current else ""
            self.status("%s  %3d sections  %s  %s" % (hms(time.monotonic() - self.t0), len(self.store.rows), human_bytes(self.received), cur))
        return self.events.pop(0)

    def collect(self) -> None:
        self.t0, bad = time.monotonic(), []
        while True:
            kind, value = self.next_event()
            if kind == "start":
                self.info["collector_version"] = value
            elif kind == "section":
                self.store.save(value)
                if value.state not in ("ok", "not hashed"):
                    self.say("  %s: %s" % (value.name, value.state))
                    if not self.a.console or len(value.data) < 1 * MiB:
                        bad.append(value.name)
            elif kind == "ready":
                break
            elif kind == "bye":
                raise Closed("the collector ended early")
        for name in self.names_sent():
            if name not in self.store.names:
                self.say("  %s: lost" % name)
                bad.append(name)
        for _ in range(3):
            names = []
            for b in bad:
                names += [n for n in next((g for g in TOGETHER if b in g), (b,)) if n not in names]
            bad = []
            for name in names:
                state = "lost"
                for sec in self.request("AGAIN " + name):
                    state = sec.state
                    if state in ("ok", "not hashed"):
                        self.store.save(sec, again=True)
                        self.info.setdefault("collected_again", []).append(name)
                if state not in ("ok", "not hashed"):
                    bad.append(name)
                self.say("  %s, once more: %s" % (name, state))
        self.info["lost"] = [n for n in bad if n not in self.store.names]

    def names_sent(self) -> list:
        """The sections by the collector's own account: one can be lost without a trace."""
        for _ in range(3):
            for sec in self.request("NAMES"):
                if sec.name == "get/names" and sec.state in ("ok", "not hashed"):
                    return sec.data.decode("utf-8", "replace").split("\n")[:-1]
        return []

    def request(self, line: str):
        """Send one request line and return the sections it produced."""
        if self.stale:
            self.stale, end = False, time.monotonic() + 1
            while time.monotonic() < end:
                data = self.pump()
                if data:
                    self.parser.feed(data)
                    end = time.monotonic() + 1
            self.events.clear()
        self.link.out += line.encode("utf-8", "surrogateescape") + b"\n"
        out = []
        while True:
            kind, value = self.next_event()
            if kind == "section":
                out.append(value)
            elif kind == "ready":
                return out
            elif kind == "bye":
                raise Closed("the collector ended early")

    # ------------------------------------------------------------ single files
    def pull(self) -> None:
        wanted = [(p, "asked for with --get") for p in self.a.get]
        if not self.a.no_pull:
            wanted += triage.choose(self.case, load_ioc_paths(self.a.ioc))
        sizes = {r.path: r.size for r in P.file_list(self.section_text("files/list"))} if wanted else {}
        folder = os.path.join(self.case, "pulled")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        budget, rows, done = self.a.pull_mb * MiB, [], set()
        self.say("Files to copy for a closer look: %d" % len(wanted))
        for path, why in wanted:
            if path in done or re.search(r"[\x00-\x1f\x7f]", path) or len(path) > 3000 or not path.startswith("/"):
                continue
            done.add(path)
            if min(sizes.get(path, 0), self.a.get_kb * 1024) > budget:
                rows.append(("", path, why, sizes[path], "", "", "", "", "", "skipped: more than --pull-mb in total"))
                continue
            for _ in range(3):
                secs = self.request("GET " + path)
                if secs and all(s.state in ("ok", "not hashed") for s in secs):
                    break
            info, data = "", None
            for s in secs:
                if s.name.endswith(".info"):
                    info = s.data.decode("utf-8", "replace")
                elif s.name.endswith(".data"):
                    data = s
            f = {}
            for ln in info.split("\n"):
                if ln.startswith("mode="):
                    f.update(P.fields(ln))
            m = re.search(r"^(?:sha256sum|md5sum)=([0-9a-f]+)$", info, re.M)
            there = m.group(1) if m else ""
            if data is None:
                rows.append(("", path, why, f.get("size", ""), f.get("mode", ""), f.get("uid", ""), f.get("mtime", ""), there, "", "not found or not a file"))
                continue
            name = "%03d_%s" % (len(rows) + 1, re.sub(r"[^A-Za-z0-9._-]", "_", path.strip("/").replace("/", "_"))[-80:])
            with open(os.path.join(folder, name), "wb") as fh:
                fh.write(data.data)
            os.chmod(os.path.join(folder, name), 0o400)
            budget -= len(data.data)
            here = (hashlib.sha256 if len(there) != 32 else hashlib.md5)(data.data).hexdigest()
            state = data.state if data.state not in ("ok", "not hashed") else "complete" if here == there else \
                "first %d bytes only" % len(data.data) if f.get("size", "").isdigit() and int(f["size"]) > len(data.data) else \
                "changed while it was read" if there else "complete, but the firewall gave no hash to compare it with"
            rows.append((name, path, why, f.get("size", len(data.data)), f.get("mode", ""), f.get("uid", ""), f.get("mtime", ""), there,
                         hashlib.sha256(data.data).hexdigest(), state))
        with open(os.path.join(folder, "index.tsv"), "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write("file\tpath_on_firewall\treason\tsize\tmode\tuid\tmtime\thash_on_firewall\tsha256_of_copy\tstate\n")
            fh.writelines("\t".join(str(x) for x in r) + "\n" for r in rows)
        self.info["files_copied"] = sum(bool(r[0]) for r in rows)
        self.say("  copied: %d" % self.info["files_copied"])

    def section_text(self, name: str) -> str:
        try:
            with open(os.path.join(self.case, "collected", name + ".txt"), encoding="utf-8", errors="surrogateescape") as fh:
                return fh.read()
        except OSError:
            return ""

    # ------------------------------------------------------------ disks, read while the firewall runs
    def raw_disks(self) -> None:
        found = {}
        for line in self.section_text("boot/disks").split("\n"):
            d = P.fields(line)
            if line.startswith("disk ") and d.get("sectors", "").isdigit() and not re.match(r"(dm-|md\d|sr\d|fd\d|nbd|\w*rpmb$)", d.get("name", "")):
                found[d["name"]] = (int(d["sectors"]) * 512, d)
        names = [n for n in found if found[n][1].get("bus") == "internal" and found[n][0]] if "all" in self.a.raw_disk else self.a.raw_disk
        gz = re.search(r"^tool gzip=(?!missing)", self.section_text("device/collector"), re.M)
        folder = os.path.join(self.case, "disk")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        ev = open(os.path.join(folder, "evidence.txt"), "w", encoding="utf-8")
        pieces = open(os.path.join(folder, "raw_map.tsv"), "w", encoding="utf-8")
        pieces.write("disk\toffset\tbytes\tsha256\ttries\ttime_utc\n")
        ev.write("imager_version: xgs_session %s\nmethod: live (the firewall was running and changed its disks while they were read)\nstarted_utc: %s\n" % (VERSION, utc()))
        good = bool(names)
        for name in names:
            if name not in found:
                self.say("  no disk named %s on this firewall" % name)
                good = False
                continue
            size, d = found[name]
            begun, whole, t0, lost = utc(), hashlib.sha256(), time.monotonic(), 0
            self.say("Copying disk %s (%s) while the firewall runs" % (name, human_bytes(size)))
            with open(os.path.join(folder, name + ".img"), "wb") as img:
                img.truncate(size)
                for off in range(0, size, RAW_PIECE * MiB):
                    want, data, tries = min(RAW_PIECE * MiB, size - off), b"", 0
                    while tries < 3 and len(data) != want:
                        tries += 1
                        self.recording = False      # the pieces are kept in the image, not in the recording as well
                        try:
                            secs = self.request("RAW %s %d %d" % (name, off // MiB, RAW_PIECE))
                        finally:
                            self.recording = True
                        data = secs[0].data if secs and secs[0].state in ("ok", "not hashed") else b""
                        if gz and data:
                            try:
                                data = gzip.decompress(data)
                            except (OSError, EOFError, zlib.error):
                                data = b""
                    if len(data) != want:
                        lost += 1
                        data = data[:want].ljust(want, b"\0")
                    whole.update(data)
                    if data.count(0) != len(data):
                        img.seek(off)
                        img.write(data)
                    pieces.write("%s\t%d\t%d\t%s\t%d\t%s\n" % (name, off, want, hashlib.sha256(data).hexdigest(), tries, utc()))
                    if off // (RAW_PIECE * MiB) % 32 == 0:
                        s, got = time.monotonic() - t0, off + want
                        self.say("  %s %3d%%  %s/s  %s left" % (name, 100 * got // size, human_bytes(int(got / max(s, 0.1))), hms(s / got * (size - got))))
            good = good and not lost
            ev.write("disk: name=%s file=%s.img format=raw size=%d sha256=%s verified=%s bad_sectors=%d started=%s finished=%s lbs=%s model=%s\n" % (
                name, name, size, whole.hexdigest(), "no" if lost else "yes", lost * RAW_PIECE * 2048, begun, utc(), d.get("lbs", "512"),
                d.get("model", "").replace(" ", "_") or "unknown"))
            if lost:
                self.say("  %d piece(s) of %d MiB could not be read and are filled with zeros" % (lost, RAW_PIECE))
        ev.write("finished_utc: %s\nstatus: %s\n" % (utc(), "complete" if good else "incomplete"))
        ev.close()
        pieces.close()
        self.info["raw_disk"] = "complete" if good else "incomplete"

    # ------------------------------------------------------------ end
    def hand_back(self, finished: bool) -> None:
        """Serial console: leave the shell and log out, so that no open session stays behind."""
        self.state = "leave"
        there = "login" if self.at_login() else ""
        if finished:
            self.link.out += b"QUIT\n"
            self.expect(re.escape(self.mark) + rb"END", 15)
        elif not there:
            there = self.take_back()
        if there == "login":
            self.say("Nobody is logged in on the firewall's console any more.")
            return
        if there != "menu":
            self.screen = ""
            self.type_line("stty echo opost;unset S;exit")
        tried = not self.a.manual_menu
        if tried and self.log_out():
            self.say("Logged out of the firewall. The console cable is no longer needed.")
            return
        if self.quit:
            return
        if not self.isatty:
            end = time.monotonic() + 1
            while time.monotonic() < end:
                self.pump()
            return
        self.say("Please log out of the firewall yourself: 0 (Exit) in each menu. When it asks for a password you are\n"
                 "logged out. Do not type it, press Ctrl-] to close.\n" + "-" * 78)
        self.state = "login"
        if tried:
            self.show(self.screen[-2000:].replace("\n", "\r\n").encode("utf-8", "replace"))
        while not self.quit:
            data = self.pump()
            if data:
                self.show(data)

    def log_out(self) -> bool:
        """Choose Exit in each menu until the firewall asks for a login again. Types nothing but the number
        in front of the word Exit, and only when a menu asks for a number."""
        self.say("Logging out of the firewall. Ctrl-]: skip.")
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        picks = enters = 0          # self.screen holds the menu if it is there already
        self.last = time.monotonic()
        end = self.last + 60
        while time.monotonic() < end and not self.quit:
            try:
                data = self.pump()
            except Closed:
                return True
            self.screen = (self.screen + ANSI.sub("", dec.decode(data)).replace("\r", ""))[-20000:]
            quiet = time.monotonic() - self.last
            if quiet < 0.8 or self.link.out:
                continue
            items = EXIT.findall(self.screen)
            if items and ASKS_NUMBER.search(self.screen.rstrip("\n").rsplit("\n", 1)[-1].strip()):
                if picks == 4:
                    return False
                picks += 1
                self.screen, self.last = "", time.monotonic()
                self.type_line(items[-1], items[-1] + " (Exit)")
            elif not items and LOGIN.search(self.screen):
                return True
            elif items and quiet > 3 and enters < 3:        # a message of the system sits on top of the menu
                enters += 1
                self.last = time.monotonic()
                self.type_line("", "(Enter)")
            elif quiet > 12:
                return False
        return False

    def save_info(self) -> None:
        self.info["sections"] = len(self.store.rows)
        self.info["damaged"] = [r[1] for r in self.store.rows if r[4] in ("DAMAGED", "not decoded")]
        self.info["bytes_received"] = self.received
        with open(os.path.join(self.case, "session.json"), "w", encoding="utf-8") as fh:
            json.dump(self.info, fh, indent=1)
            fh.write("\n")

    def run(self) -> int:
        a = self.a
        if a.console and a.console.startswith("/dev/"):
            self.link = Link(device=a.console, speed=a.speed)
            self.say("Connected to %s at %d baud. Press Enter if nothing appears." % (a.console, a.speed))
            others = also_open_in(a.console)
            if others:
                self.info["port_also_open_in"] = others
                self.say("Warning: %s has this port open as well and may take part of the data away. Close it if you can." % ", ".join(others))
        elif a.console:
            self.link = Link(argv=shlex.split(a.console))
        else:
            self.link = Link(argv=ssh_command(a))
            self.info["command"] = " ".join(shlex.quote(x) for x in ssh_command(a))
        signal.signal(signal.SIGWINCH, lambda *_: setattr(self, "resized", True))
        signal.signal(signal.SIGTERM, on_term)
        signal.signal(signal.SIGINT, on_term)       # only without a terminal; otherwise Ctrl-C arrives as a key
        shell = False
        try:
            self.login()
            shell, self.state = True, "collect"
            self.say("\r\n" + "-" * 78 + "\nShell reached. The collection runs on its own now. Ctrl-C stops it and keeps what has arrived.")
            again = False
            while True:
                try:
                    if again:
                        self.start_over()
                    if not self.bootstrap():
                        raise Closed("the collector could not be started")
                    self.start_collector()
                    self.info["status"] = "running"
                    self.collect()
                    break
                except Replugged:
                    again = True
            self.store.write_index()
            self.save_info()
            self.say("Collected %d sections, %s." % (len(self.store.rows), human_bytes(self.received)))
            if a.get or not a.no_pull:
                self.pull()
            if a.raw_disk:
                self.raw_disks()
            self.info["status"] = "complete"
        except Stopped as e:
            self.info["status"] = str(e)
        except Closed as e:
            self.info["status"] = "connection lost: %s" % e
        try:
            if a.console and shell and self.link.fd >= 0:
                self.hand_back(self.info["status"] == "complete")
        except (Stopped, Closed):
            pass
        finally:
            self.restore_terminal()
            rest = self.parser.pending() if self.parser.started else None
            if rest and not rest.name.startswith(("get/", "raw/")):
                self.store.save(rest)
            self.info["finished_utc"] = utc()
            self.store.write_index()
            self.save_info()
            self.rec.close()
            self.typed_log.close()
            code = self.link.close()
        st = self.info["status"]
        self.say("%s: %s" % ("Finished" if st == "complete" else "Ended early", st))
        if a.console and shell and self.link.fd < 0:
            self.say("You are still logged in on the firewall's console. Plug the cable in and start again: this ends the old run and logs out.")
        if st == "complete":
            return 3 if self.info["damaged"] or self.info.get("lost") or self.info.get("raw_disk") == "incomplete" else 0
        if not self.store.rows:
            self.say("Nothing was collected%s." % (" (ssh ended with status %d)" % code if a.host and code > 0 else ""))
            return 1
        return 3


def on_term(*_):
    raise Stopped("ended by a signal")


def ssh_command(a) -> list:
    cmd = ["ssh", "-tt", "-e", "none"]
    for o in ("ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "ServerAliveInterval=30",
              "ServerAliveCountMax=10", "ControlMaster=no", "ControlPath=none"):
        cmd += ["-o", o]
    for o in a.ssh_option:
        cmd += ["-o", o]
    if a.port:
        cmd += ["-p", str(a.port)]
    if a.identity:
        cmd += ["-i", a.identity]
    return cmd + ["-l", a.user, "--", a.host]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="xgs_session.py", description=__doc__.split("\n\n")[0], epilog="xgs_forensic.sh runs this for you.")
    ap.add_argument("--case", required=True, metavar="DIR", help="case folder")
    ap.add_argument("--host", help="name or address of the firewall (SSH)")
    ap.add_argument("--user", default="admin", help="SSH user (default admin)")
    ap.add_argument("--port", type=int, help="SSH port")
    ap.add_argument("--identity", metavar="FILE", help="SSH key file")
    ap.add_argument("--ssh-option", action="append", default=[], metavar="OPT", help="extra ssh -o option")
    ap.add_argument("--console", metavar="DEVICE", help="serial device such as /dev/ttyUSB0, or a command in quotes that connects to the console")
    ap.add_argument("--speed", type=int, default=38400, help="serial speed (default 38400)")
    ap.add_argument("--mode", choices=("full", "quick"), help="how much to collect (default: full over SSH, quick over a console)")
    ap.add_argument("--logs", choices=("key", "all", "none"), default="key", help="which logs (default key)")
    ap.add_argument("--log-kb", type=int, help="newest KiB of each log (default 2048 over SSH, 64 over a console)")
    ap.add_argument("--get", action="append", default=[], metavar="PATH", help="also copy this file from the firewall")
    ap.add_argument("--no-pull", action="store_true", help="do not copy the files that look suspicious")
    ap.add_argument("--pull-mb", type=int, help="most MiB of single files (default 256 over SSH, 2 over a console)")
    ap.add_argument("--raw-disk", action="append", default=[], metavar="NAME", help="copy this disk while the firewall runs (all = every internal disk)")
    ap.add_argument("--manual-menu", action="store_true", help="do not pick menu entries; go to the advanced shell yourself")
    ap.add_argument("--ioc", action="append", default=[], metavar="FILE", help="indicator file used to choose the files to copy")
    ap.add_argument("--cable-wait", type=int, default=300, metavar="SECONDS", help="how long to wait if the USB adapter of the console cable disappears (default 300)")
    ap.add_argument("--login-timeout", type=int, default=900, help=argparse.SUPPRESS)
    ap.add_argument("--idle-limit", type=int, default=1800, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if bool(a.host) == bool(a.console):
        ap.error("give either --host or --console")
    if a.host and not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.:%-]*$|^::[A-Za-z0-9_.:%-]*$", a.host):
        ap.error("--host: not a host name or address")
    if not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$", a.user):
        ap.error("--user: not a user name")
    if a.console and not a.console.startswith("/dev/") and re.match(r"(\S*/)?(screen|minicom|tmux)\b", a.console):
        ap.error("--console: screen, minicom and tmux redraw the text. Give the device itself (/dev/ttyUSB0), or use picocom, tio or cu")
    if a.console and a.console.startswith("/dev/") and not hasattr(termios, "B%d" % a.speed):
        ap.error("--speed: not a serial speed this system knows")
    for d in a.raw_disk:
        if not re.match(r"^[a-z0-9]+$", d):
            ap.error("--raw-disk: a disk name such as sda, or all")
    con = bool(a.console)
    a.mode = a.mode or ("quick" if con else "full")
    a.log_kb = a.log_kb if a.log_kb is not None else 64 if con else 2048
    a.pull_mb = a.pull_mb if a.pull_mb is not None else 2 if con else 256
    a.get_kb = 512 if con else 65536
    a.case = os.path.realpath(a.case)
    os.umask(0o077)
    os.makedirs(a.case, exist_ok=True)
    try:
        return Session(a).run()
    except OSError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
