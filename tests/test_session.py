"""xgs_session.py against the fake firewall: ways to connect, shells, bad lines, interruptions.
All sessions run side by side when the class starts; each test looks at one of them.
Needs root, because the fake firewall lives in namespaces of its own."""
import concurrent.futures
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

import fakefw
import helpers as H
import xgs_session
from xgs_session import ANSI, DisplayFilter
from xgs_unpack import unpack

SESSION = os.path.join(H.ROOT, "xgs_session.py")


class StopTests(H.TempCase):
    def test_collector_stops_when_told_so(self):
        """QUIT ends it between two sections, for shells in which Ctrl-C is switched off. Other text does not."""
        root = os.path.join(self.tmp, "empty")
        os.makedirs(root + "/etc")
        for text, first, last in ((b"noise\nQUIT\n", None, b"BYE"), (b"noise\n", b"BEGIN net/resolver", b"READY")):
            run = H.Driven(["setsid", "--ctty", "--wait", "/bin/sh", "-c", "XC_ROOT='%s' XC_MODE=access XC_NONCE=abcdefgh XC_LOOP=1 exec '%s' sh <'%s'" % (
                root, os.environ.get("XGS_TEST_BUSYBOX") or shutil.which("busybox"), os.path.join(H.ROOT, "xgs_collect.sh"))],
                steps=[("START", text)] + ([("READY", b"QUIT\n")] if first else []), terminal=True)
            self.assertIn(last, run.out)
            self.assertEqual(b"DONE" in run.out, first is not None, run.out[-600:])
            self.assertEqual(run.rc, 0)
            if first:
                self.assertIn(first, run.out)


class PortTests(H.TempCase):
    def setUp(self):
        self.addCleanup(setattr, xgs_session, "SYS_TTY", xgs_session.SYS_TTY)
        xgs_session.SYS_TTY = tempfile.mkdtemp(dir=self.tmp)

    def plug(self, name, usb, serial="A1", interface="00"):
        base = os.path.join(xgs_session.SYS_TTY, "devices", usb)
        port = os.path.join(base, usb + ":1.0", name)
        os.makedirs(port)
        for path, text in (("idVendor", "1a86"), ("idProduct", "7523"), ("serial", serial), (usb + ":1.0/bInterfaceNumber", interface),
                           (usb + ":1.0/%s/port_number" % name, "0")):
            if text:
                with open(os.path.join(base, path), "w") as fh:
                    fh.write(text + "\n")
        os.makedirs(os.path.join(xgs_session.SYS_TTY, name))
        os.symlink(port, os.path.join(xgs_session.SYS_TTY, name, "device"))

    def link(self, port):
        """A connection to this port, and the ports that were tried when it was plugged in again."""
        link, tried = xgs_session.Link.__new__(xgs_session.Link), []
        link.device, link.adapter = port, xgs_session.adapter(port)
        link.others = [p for p in xgs_session.serial_ports(link.adapter) if p != port]
        link.plug_in = tried.append
        return link, tried

    def test_adapter_is_found_under_another_name(self):
        self.plug("ttyUSB0", "1-2")
        self.assertEqual(xgs_session.adapter("/dev/ttyUSB0"), ("1a86", "7523", "A1", "00", "0"))
        self.assertEqual(xgs_session.adapter("/dev/ttyS0"), ())
        link, tried = self.link("/dev/ttyUSB0")
        shutil.rmtree(os.path.join(xgs_session.SYS_TTY, "ttyUSB0"))
        self.plug("ttyUSB1", "1-3", serial="B2")
        self.assertFalse(link.plug_in_again())      # another adapter
        self.plug("ttyUSB2", "1-4")
        self.assertTrue(link.plug_in_again())
        self.assertEqual(tried, ["/dev/ttyUSB2"])

    def test_second_adapter_of_the_same_kind_is_left_alone(self):
        self.plug("ttyUSB0", "1-2", serial="")
        self.plug("ttyUSB1", "1-3", serial="")
        link, tried = self.link("/dev/ttyUSB0")
        shutil.rmtree(os.path.join(xgs_session.SYS_TTY, "ttyUSB0"))
        self.assertFalse(link.plug_in_again())
        self.assertEqual(tried, [])


@unittest.skipUnless(fakefw.able(), "needs root, namespaces and busybox")
class SessionTests(H.TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        tree = fakefw.build(os.path.join(cls.tmp, "fw"))
        for sh in ("/bin/bash", "/bin/dash"):
            if os.path.exists(sh):
                tree.program(sh)
        cls.enter = fakefw.enter_script(tree.root, os.path.join(cls.tmp, "enter"))
        os.makedirs(os.path.join(cls.tmp, "bin"))
        with open(os.path.join(cls.tmp, "bin", "ssh"), "w") as fh:
            fh.write("#!/bin/sh\nprintf '%%s\\n' \"$@\" >'%s/ssh_args'\nexec %s\n" % (cls.tmp, H.MOCK))
        os.chmod(os.path.join(cls.tmp, "bin", "ssh"), 0o755)
        relay = lambda how, n: "%s %s %d %s" % (H.RELAY, how, n, H.MOCK)  # noqa: E731
        quick = ["--no-pull"]
        plans = {
            "console": dict(source=H.MOCK, args=["--get", "/etc/version", "--get", "/nope"]),
            "ssh": dict(host="fw.example", args=["--mode", "quick", "--port", "2222", "--no-pull"], env={"PATH": os.path.join(cls.tmp, "bin") + ":" + os.environ["PATH"]}),
            "bash": dict(source=H.MOCK, args=quick, env={"FAKE_SHELL": "/bin/bash --norc --noprofile"}),
            "dash": dict(source=H.MOCK, args=quick, env={"FAKE_SHELL": "/bin/dash"}),
            "loss": dict(source=relay("loss", 9000), args=quick),
            "cut": dict(source=relay("cut", 60000), args=quick),
            "stop": dict(source=H.MOCK, args=quick, steps=[H.PASSWORD, ("Shell reached", b"")], stop=b"\x03"),
            # some shells (BusyBox 1.30) end after Ctrl-C, so that the menu is back at once
            "stop_ends_shell": dict(source=H.MOCK, args=quick, steps=[H.PASSWORD, ("Shell reached", b"")], stop=b"\x03",
                                    env={"FAKE_SHELL": "/bin/bash --norc --noprofile", "PROMPT_COMMAND": "[ $? != 130 ] || exit"}),
            # and in some Ctrl-C is switched off; dash cannot look for typed text without waiting, so there the collector ends first
            "stop_ignored": dict(source=H.MOCK, args=quick, steps=[H.PASSWORD, ("Shell reached", b"")], stop=b"\x03", env={"FAKE_NO_CTRL_C": "1"}),
            "stop_ignored_dash": dict(source=H.MOCK, args=quick, steps=[H.PASSWORD, ("Shell reached", b"")], stop=b"\x03",
                                      env={"FAKE_NO_CTRL_C": "1", "FAKE_SHELL": "/bin/dash"}),
            "stop_early_ignored": dict(source=H.MOCK, args=quick, steps=[H.PASSWORD, ("Shell reached", b"\x03")], env={"FAKE_NO_CTRL_C": "1"}),
            "term": dict(source=H.MOCK, args=quick, stop=signal.SIGTERM),
            "terminal": dict(source=H.MOCK, args=quick, terminal=True, env={"MOCK_CONSOLE": "1"}),
            "leave": dict(source=H.MOCK, args=quick + ["--manual-menu"], terminal=True, env={"MOCK_CONSOLE": "1"}, steps=[
                H.PASSWORD, ("Select Menu Number", b"5\r"), ("Select Menu Number", b"3\r"), ("press Ctrl-]", b""), ("Select Menu Number", b"0\r"),
                ("Select Menu Number", b"0\r"), ("Password: ", b"\x1d")]),
            "no_exit": dict(source=H.MOCK, args=quick, terminal=True, env={"MOCK_CONSOLE": "1", "MOCK_EXIT": "other"}, steps=[
                H.PASSWORD, ("press Ctrl-]", b""), ("Leave", b""), ("Select Menu Number", b"0\r"), ("Main Menu", b"\x1d")]),
            "odd_prompt": dict(source=H.MOCK, args=quick, env={"MOCK_PROMPT": "firewall> "}, steps=[H.PASSWORD, ("firewall> ", b"\x14")]),
            "by_hand": dict(source=H.MOCK, args=quick + ["--manual-menu"], steps=[H.PASSWORD, ("Select Menu Number", b"5\r"), ("Select Menu Number", b"3\r")]),
            "noise": dict(source=relay("noise", 40000), args=["--get", "/etc/version"], env={"MOCK_NOISE": "1"}),
            "password": dict(source=H.MOCK, args=quick, steps=[("password:", b"wrong\r")]),
            "other_menu": dict(source=H.MOCK, args=quick + ["--login-timeout", "4"], env={"MOCK_MENU": "other"}),
            "no_program": dict(source="/nonexistent/program", args=quick),
            "endless": dict(source="sh -c 'while sleep 0.1; do echo some text; done'", args=quick, steps=[("press Ctrl-C once", b"\x1d")]),
        }
        cls.runs = {}
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            jobs = {n: pool.submit(cls.session, n, **p) for n, p in plans.items()}
            jobs["serial"] = pool.submit(cls.serial, "serial", ["--no-pull", "--speed", "460800"])
            jobs["stop_early"] = pool.submit(cls.serial, "stop_early", ["--no-pull", "--speed", "115200"], [H.PASSWORD, ("Shell reached", b"\x03")])
            quick = ["--no-pull", "--speed", "460800"]
            loose = {
                "plug_back": pool.submit(cls.loose, "plug_back", {"SHOWN": 60000, "GONE": 1.5}, quick),
                "plug_typed": pool.submit(cls.loose, "plug_typed", {"TYPED": 9000, "GONE": 1}, quick),
                "plug_thrice": pool.submit(cls.loose, "plug_thrice", {"SHOWN": 25000, "GONE": 1, "TIMES": 3}, ["--get", "/etc/version"]),
                "plug_gone": pool.submit(cls.loose, "plug_gone", {"SHOWN": 60000, "GONE": 12}, quick + ["--cable-wait", "1"], again=True),
                "plug_gone_busy": pool.submit(cls.loose, "plug_gone_busy", {"SHOWN": 60000, "GONE": 2.5}, quick + ["--cable-wait", "1"], again=True),
                "plug_restart": pool.submit(cls.loose, "plug_restart", {"SHOWN": 60000, "GONE": 1, "RESTART": 1}, quick),
            }
            for n, j in jobs.items():
                cls.runs[n] = j.result()
            for j in loose.values():
                cls.runs.update(j.result())

    @classmethod
    def case(cls, name):
        return os.path.join(cls.tmp, "case_" + name)

    @classmethod
    def session(cls, name, source=None, host=None, args=(), env=None, stop=None, **kw):
        argv = [sys.executable, "-I", SESSION, "--case", cls.case(name)] + (["--host", host] if host else ["--console", source]) + list(args)
        sections = os.path.join(cls.case(name), "collected")

        def interrupt(run):     # as soon as a few sections are here
            if stop is not None and not getattr(run, "stopped", False) and os.path.isdir(os.path.join(sections, "proc")):
                run.stopped = True
                if isinstance(stop, bytes):
                    os.write(run.near, stop)
                else:
                    os.kill(run.p.pid, stop)
        env = dict({"MOCK_SHELL": cls.enter, "MOCK_LOG": os.path.join(cls.tmp, name + ".menu"), "MOCK_PROMPT": "XGS2100_RL01_%s# " % fakefw.CLEAN_VERSION}, **(env or {}))
        return H.Driven(argv, env=env, on_tick=interrupt, **kw)

    @classmethod
    def serial(cls, name, args, steps=(H.PASSWORD,)):
        """The same through a serial port, opened by the driver itself."""
        port = os.path.join(cls.tmp, "port_" + name)
        env = dict(os.environ, MOCK_SHELL=cls.enter, MOCK_PROMPT="XGS2100_RL01_%s# " % fakefw.CLEAN_VERSION, MOCK_CONSOLE="1")
        p = subprocess.Popen("exec %s serial '%s' %s" % (H.RELAY, port, H.MOCK), shell=True, env=env, stdin=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if os.path.exists(port):
                    break
                time.sleep(0.1)
            with open(port) as fh:
                device = fh.read()
            return cls.session(name, source=device, args=args, steps=steps)
        finally:
            p.kill()
            p.wait()

    @classmethod
    def loose(cls, name, relay, args, again=False):
        """The same through a USB adapter with a loose plug. again: start a second time after the first run has given up."""
        folder = tempfile.mkdtemp(prefix="xgs_test_", dir="/dev/shm")
        port = os.path.join(folder, "ttyUSB0")
        log = os.path.join(cls.tmp, name + ".menu")
        env = dict(os.environ, MOCK_SHELL=cls.enter, MOCK_PROMPT="XGS2100_RL01_%s# " % fakefw.CLEAN_VERSION, MOCK_CONSOLE="1", MOCK_LOG=log,
                   **{"RELAY_" + k: str(v) for k, v in relay.items()})
        p = subprocess.Popen("exec %s unplug '%s' %s" % (H.RELAY, port, H.MOCK), shell=True, env=env, stdin=subprocess.DEVNULL)
        try:
            runs = {}
            for n, steps in ((name, [H.PASSWORD]), (name + "_again", [("Press Enter", b"\r")]))[:2 if again else 1]:
                for _ in range(300):
                    if os.path.exists(port):
                        break
                    time.sleep(0.1)
                runs[n] = cls.session(n, source=port, args=args, steps=steps)
            return runs
        finally:
            p.kill()
            p.wait()
            shutil.rmtree(folder)

    def info(self, name):
        with open(os.path.join(self.case(name), "session.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def read(self, name, rel):
        with open(os.path.join(self.case(name), rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def assertComplete(self, name):
        run, info = self.runs[name], self.info(name)
        self.assertEqual((run.rc, info["status"], info["damaged"]), (0, "complete", []), run.text[-3000:])
        self.assertGreater(info["sections"], 45)
        self.assertNotIn("DAMAGED", self.read(name, "collected/sections.tsv"))

    def test_console(self):
        self.assertComplete("console")
        with open(os.path.join(self.tmp, "console.menu")) as fh:
            self.assertEqual(fh.read().split("\n"), ["main 5", "device 3", "device 0", "main 0", ""])
        rows = [r.split("\t") for r in self.read("console", "pulled/index.tsv").splitlines()]
        got = {r[1]: r for r in rows[1:]}
        self.assertEqual((got["/etc/version"][9], got["/etc/version"][7]), ("complete", got["/etc/version"][8]))
        self.assertEqual(self.read("console", "pulled/" + got["/etc/version"][0]), fakefw.CLEAN_VERSION + "\n")
        self.assertEqual(got["/nope"][9], "not found or not a file")

    def test_password_is_not_recorded(self):
        for d, _, files in os.walk(self.case("console")):
            for fn in files:
                with open(os.path.join(d, fn), "rb") as fh:
                    for line in fh.read().split(b"\n"):
                        self.assertNotRegex(line, rb"^test\r?$", fn)
        self.assertEqual(stat.S_IMODE(os.stat(self.case("console")).st_mode), 0o700)

    def test_ssh(self):
        self.assertComplete("ssh")
        with open(os.path.join(self.tmp, "ssh_args")) as fh:
            args = fh.read().split("\n")
        self.assertEqual(args[0], "-tt")
        self.assertEqual(args[-6:-1], ["2222", "-l", "admin", "--", "fw.example"])
        for o in ("ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes"):
            self.assertIn(o, args)

    def test_other_shells(self):
        for sh in ("bash", "dash"):
            if os.path.exists("/bin/" + sh):
                self.assertComplete(sh)

    def test_serial_port(self):
        self.assertComplete("serial")

    def sections(self, name):
        return {r.split("\t")[0] for r in self.read(name, "collected/sections.tsv").splitlines()[1:]}

    def assertLoggedOut(self, name):
        with open(os.path.join(self.tmp, name + ".menu")) as fh:
            self.assertEqual(fh.read().split("\n")[:4], ["main 5", "device 3", "device 0", "main 0"], name)

    def test_cable_loses_contact_for_a_moment(self):
        """The run goes on, and what was lost meanwhile is collected again."""
        for name, times in (("plug_back", 1), ("plug_typed", 1), ("plug_thrice", 3)):
            self.assertComplete(name)
            self.assertEqual(self.sections(name), self.sections("serial"), name)
            lost = self.info(name)["cable_lost"]
            self.assertEqual((len(lost), all(x.get("back_utc") for x in lost)), (times, True), lost)
            self.assertEqual(self.info(name)["lost"], [])
            self.assertLoggedOut(name)
        self.assertIn(fakefw.CLEAN_VERSION, self.read("plug_thrice", "pulled/001_etc_version"))

    def test_start_again_after_the_cable_was_gone(self):
        """The console still belongs to the run that was cut off, whether its collector is done or still sending."""
        for name in ("plug_gone", "plug_gone_busy"):
            run = self.runs[name]
            self.assertEqual(run.rc, 3, run.text[-2000:])
            self.assertIn("did not come back within 1 seconds", self.info(name)["status"])
            self.assertIn("You are still logged in on the firewall's console", run.text)
            self.assertIn("An earlier run that was cut off is still at work", self.runs[name + "_again"].text)
            self.assertComplete(name + "_again")
            self.assertEqual(self.sections(name + "_again"), self.sections("serial"), name)
            self.assertLoggedOut(name)

    def test_text_that_does_not_stop(self):
        self.assertEqual(self.info("endless")["status"], "given up during the login", self.runs["endless"].text[-500:])
        self.assertEqual(self.runs["endless"].text.count("press Ctrl-C once"), 1)

    def test_firewall_restarts_meanwhile(self):
        """It asks for a login then. Nothing may be typed there."""
        self.assertEqual(self.runs["plug_restart"].rc, 3)
        self.assertIn("the firewall asks for a login again", self.info("plug_restart")["status"])
        self.assertNotIn("Permission denied", self.read("plug_restart", "raw/session_output.log"))
        self.assertNotIn("stty echo", self.read("plug_restart", "logs/session_typed.txt"))

    def test_lost_character_is_noticed_and_sent_again(self):
        self.assertIn("did not arrive unchanged, trying again more slowly", self.runs["loss"].text)
        self.assertComplete("loss")

    def menus(self, name):
        with open(os.path.join(self.tmp, name + ".menu")) as fh:
            return fh.read().split("\n")

    def test_logs_out_by_itself(self):
        """Exit in both menus, nothing typed when the firewall asks for the next login, and no key needed from the user."""
        run = self.runs["terminal"]
        self.assertComplete("terminal")
        self.assertIn(b"Logged out of the firewall", run.out)
        self.assertEqual(run.before, run.after, "the terminal was not restored")
        self.assertNotIn(b"evil title", run.out)        # nothing from the firewall may drive the user's terminal
        self.assertEqual(self.menus("terminal"), ["main 5", "device 3", "device 0", "main 0", ""])
        # also with a system message on top of the menu, and after an early stop
        self.assertEqual([n for n in self.menus("noise") if not n.endswith(" ")][-3:], ["device 0", "main 0", ""])
        for name in ("stop", "stop_ends_shell", "stop_ignored", "stop_ignored_dash", "stop_early_ignored"):
            self.assertEqual(self.menus(name), ["main 5", "device 3", "device 0", "main 0", ""], name)

    def test_the_user_logs_out(self):
        """With --manual-menu, or when a menu has no Exit: the tool types no number and says what to do."""
        for name, menus in (("leave", ["main 5", "device 3", "device 0", "main 0", ""]), ("no_exit", ["main 5", "device 3", "device 0", ""])):
            run = self.runs[name]
            self.assertComplete(name)
            self.assertEqual(run.unsent, [], name)
            self.assertEqual(run.before, run.after, name)
            self.assertEqual(self.menus(name), menus)
            self.assertNotIn("(Exit)", self.read(name, "logs/session_typed.txt"))

    def test_prompt_and_menu_by_hand(self):
        self.assertComplete("odd_prompt")
        self.assertComplete("by_hand")
        self.assertNotRegex(self.read("by_hand", "logs/session_typed.txt"), r"(?m)Z [0-9]+$")

    def test_messages_on_top_of_the_menu_and_the_prompt(self):
        self.assertComplete("noise")
        self.assertIn("made-up kernel message", self.runs["noise"].text)
        self.assertIn("(Enter)", self.read("noise", "logs/session_typed.txt"))
        self.assertNotIn("(Enter)", self.read("console", "logs/session_typed.txt"))
        # what the messages damaged was collected again, and the recording unpacks to the same files
        self.assertTrue(self.info("noise")["collected_again"])
        for d, _, files in os.walk(os.path.join(self.case("noise"), "collected")):
            for n in files:
                with open(os.path.join(d, n), "rb") as fh:
                    self.assertNotIn(b"made-up system message", fh.read(), n)
        self.assertNotIn("collected_again", self.info("console"))
        folder = os.path.join(self.tmp, "noise_again")
        store, finished = unpack([os.path.join(self.case("noise"), "raw/session_output.log")], folder)
        self.assertTrue(finished)
        with open(os.path.join(folder, "SHA256SUMS")) as fh:
            self.assertEqual([x for x in fh.read().split("\n") if "  get/" not in x], self.read("noise", "collected/SHA256SUMS").split("\n"))

    def test_interruptions_keep_what_arrived(self):
        for name, status in (("cut", "connection lost"), ("stop", "stopped by the user"), ("term", "ended by a signal")):
            run, info = self.runs[name], self.info(name)
            self.assertEqual(run.rc, 3, (name, run.text[-2000:]))
            self.assertIn(status, info["status"])
            self.assertGreater(info["sections"], 3)
            self.assertIn("proc/", self.read(name, "collected/sections.tsv"))
            res, _ = H.analyze(self.case(name))
            self.assertIn("collection", [c["area"] for c in res["coverage"] if c["status"] in ("partial", "missing")], name)

    def test_stopping_during_the_transfer_types_no_leftovers(self):
        run = self.runs["stop_early"]
        self.assertEqual((run.rc, self.info("stop_early")["status"]), (1, "stopped by the user"), run.text[-2000:])
        shown = self.read("stop_early", "raw/session_output.log")
        # a second try asks more, and a shell does not know these two lines; nothing else may be taken for a command
        shown = "\n".join(x for x in shown.split("\n") if not re.search(r"(QUIT|@@\w+): not found", x))
        self.assertIn(self.info("stop_early")["prompt"], shown)
        self.assertNotIn("not found", shown)
        self.assertNotIn("xc_", shown)
        self.assertIn("(Exit)", self.read("stop_early", "logs/session_typed.txt"))
        self.assertLess(run.seconds, 20, self.read("stop_early", "logs/session_typed.txt"))

    def test_failures_type_nothing(self):
        for name in ("password", "other_menu", "no_program"):
            self.assertEqual(self.runs[name].rc, 1, name)
            self.assertIn("Nothing was collected", self.runs[name].text)
            self.assertEqual(len(self.read(name, "logs/session_typed.txt").splitlines()), 1, name)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "other_menu.menu")))
        self.assertIn("cannot run /nonexistent/program", self.runs["no_program"].text)

    def test_nothing_is_left_on_the_firewall(self):
        """The folder that plays the firewall is the same as a freshly built one, apart from access times."""
        fresh = fakefw.build(os.path.join(self.tmp, "fresh")).root

        def listing(root):
            out = {}
            for d, dirs, files in os.walk(root):
                for n in dirs + files:
                    p = os.path.join(d, n)
                    st = os.lstat(p)
                    out[os.path.relpath(p, root)] = (st.st_mode, st.st_size if stat.S_ISREG(st.st_mode) else 0, int(st.st_mtime) if stat.S_ISREG(st.st_mode) else 0)
            return out
        a, b = listing(os.path.join(self.tmp, "fw")), listing(fresh)
        new = {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
        self.assertEqual({k for k in new if not k.startswith(("lib", "usr/lib")) and k not in ("bin/bash", "bin/dash")}, set())


class UnitTests(unittest.TestCase):
    def test_nothing_from_the_firewall_drives_the_terminal(self):
        f = DisplayFilter()
        self.assertEqual(f(b"a\x1b]0;title\x07b\x1b[31mred\x1b[0m\x1b[6n\x1b]52;c;QUJD\x07c\x1bP+q544e\x1b\\d\x9b6n\r\n"), b"ab\x1b[31mred\x1b[0mcd\xef\xbf\xbd6n\r\n")
        f = DisplayFilter()
        self.assertEqual(b"".join(f(bytes([c])) for c in b"x\x1b]0;evil\x07y\x1b[1mz\xc3\xa4"), "xy\x1b[1mz\u00e4".encode())

    def test_escape_sequences_are_removed_from_text(self):
        self.assertEqual(ANSI.sub("", "\x1b[2J\x1b[H\x1b]0;t\x07\x1b(B5. Device\x1b[0m"), "5. Device")

    def test_ssh_cannot_be_given_options_through_the_address(self):
        for args in (["--host", "-oProxyCommand=x"], ["--host", "fw", "--user", "-x"], ["--host", "a b"], ["--host", "fw", "--console", "x"], [],
                     ["--console", "screen /dev/ttyUSB0"], ["--host", "fw", "--raw-disk", "../x"]):
            p = subprocess.run([sys.executable, "-I", SESSION, "--case", "/nonexistent/x"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(p.returncode, 2, args)
        self.assertFalse(os.path.exists("/nonexistent"))


if __name__ == "__main__":
    unittest.main()
