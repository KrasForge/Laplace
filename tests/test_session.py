"""tools/laplace_session.py, the replay receipt's reading of the disk, and laplace-check's verdicts, without QEMU."""

import importlib.machinery
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import laplace_mcp_host as host  # noqa: E402
import laplace_session as ls  # noqa: E402


def script(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(ROOT, "tools", name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


check = script("laplace-check")


def copy(epoch, seq, active=0):
    body = struct.pack("<QIIQII", 0x494B4F53534E4250, 2, active, epoch, 7, 0).ljust(496, b"\0") + struct.pack("<Q", seq) + b"LAB2"
    return body + struct.pack("<I", host.crc32c(body))


class Superblock(unittest.TestCase):
    def disk(self, regions, slot=16):
        """A label and, per region, its two superblock copies."""
        f = tempfile.NamedTemporaryFile()
        self.addCleanup(f.close)
        f.write(b"LLAPACE1" + struct.pack("<IIIII", 8, len(regions), slot, 640, 8))
        for i, (a, b) in enumerate(regions):
            f.seek((12 + i * (2 + 2 * slot)) * 512)
            f.write(a + b)
        f.flush()
        return f.name

    def test_crc32c(self):
        self.assertEqual(host.crc32c(b"123456789"), 0xE3069283)

    def test_the_newest_keyframe_and_its_current_copy_count(self):
        empty = copy(0, 1, 0xFFFFFFFF)
        path = self.disk([(copy(4, 3), copy(20, 4)), (copy(5, 3), empty), (empty, bytes(512))])
        self.assertEqual(host.newest_superblock(path), (20, f"{int.from_bytes(copy(20, 4)[508:], 'little'):#010x}"))

    def test_a_torn_copy_does_not_count(self):
        torn = copy(20, 4)[:300] + bytes(212)
        self.assertEqual(host.newest_superblock(self.disk([(copy(4, 3), torn)]))[0], 4)

    def test_no_recording(self):
        self.assertIsNone(host.newest_superblock(self.disk([(copy(0, 1, 0xFFFFFFFF), bytes(512))])))
        self.assertIsNone(host.newest_superblock("/dev/null"))


class Closure(unittest.TestCase):
    def test_a_dynamic_program(self):
        program = os.path.realpath(sys.executable)
        loader, names = ls.elf_needs(program)
        self.assertIn(os.path.basename(loader), ls.LOADERS)
        self.assertTrue(names)
        inside = [to for _, to in ls.closure(program)]
        self.assertIn(loader, inside)
        self.assertEqual({os.path.basename(p) for p in inside if "libc." in p}, {"libc.so.6"})

    def test_the_program_is_never_started(self):
        with mock.patch.object(ls.subprocess, "run", wraps=subprocess.run) as run:
            ls.closure(os.path.realpath(sys.executable))
        self.assertEqual([os.path.basename(c.args[0][0]) for c in run.call_args_list], ["ldconfig"])

    def test_not_a_program(self):
        for data in (b"", b"#!/bin/sh\n", b"\x7fELF\x02\x01" + bytes(20), b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\0" + b"\xff" * 60):
            with tempfile.NamedTemporaryFile() as f:
                f.write(data)
                f.flush()
                with self.assertRaises(ls.SessionError):
                    ls.elf_needs(f.name)


class Refused(unittest.TestCase):
    def refused(self, **options):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(ls.subprocess, "Popen") as popen:
            with self.assertRaises(ls.SessionError):
                ls.Session(sys.executable, dir=options.pop("dir", d), **options)
            popen.assert_not_called()
            self.assertEqual(os.listdir(d), [])

    def test_words_that_would_add_kernel_options(self):
        for word in ('x" selftest', "a b", "a,b", "", 'a"', "a\n"):
            self.refused(args=[word])
        self.refused(beside=["noise exit"])
        self.refused(args=["x" * 600])

    def test_a_path_outside_the_image(self):
        for to in ("relative", "/a/../b", "/a:b"):
            self.refused(files=[("/etc/hostname", to)])

    def test_a_directory_too_long_for_a_socket(self):
        with tempfile.TemporaryDirectory() as d:
            deep = os.path.join(d, "x" * 90)
            os.mkdir(deep)
            self.refused(dir=deep)
            self.assertEqual(os.listdir(deep), [])


class Workspace(unittest.TestCase):
    def test_only_real_files_below_it(self):
        with tempfile.TemporaryDirectory() as d:
            ws = os.path.join(d, "ws")
            os.makedirs(os.path.join(ws, "bin"))
            for path in ("secret", "ws/bin/a"):
                with open(os.path.join(d, path), "w") as f:
                    f.write(path)
            os.symlink("../secret", os.path.join(ws, "link"))
            os.symlink("..", os.path.join(ws, "up"))
            os.mkfifo(os.path.join(ws, "pipe"))
            ls.copy_from(ws, "bin/a", os.path.join(d, "ok"))
            with open(os.path.join(d, "ok")) as f:
                self.assertEqual(f.read(), "ws/bin/a")
            for name in ("link", "up/secret", "../secret", "/etc/hostname", "", None, "bin", "pipe", "bin/./a", "missing", "a\0"):
                with self.assertRaises(ls.SessionError, msg=repr(name)):
                    ls.copy_from(ws, name, os.path.join(d, "no"))
                self.assertFalse(os.path.exists(os.path.join(d, "no")))

    def test_the_tool_is_there_only_with_a_workspace(self):
        for workspace in (None, "/tmp"):
            h = host.Host(workspace=workspace)
            self.addCleanup(h.close)
            tools = [t["name"] for t in h.handle({"id": 1, "method": "tools/list"})["result"]["tools"]]
            self.assertEqual("open_program" in tools, bool(workspace))
            answer = h.handle({"id": 2, "method": "tools/call", "params": {"name": "open_program", "arguments": {"path": "../x"}}})
            self.assertTrue(answer["result"]["isError"])
            self.assertIn("workspace", answer["result"]["content"][0]["text"])


class Verdict(unittest.TestCase):
    EXACT = {"ok": True, "epochs": 3, "epochs_diverged": 0}

    def test_stops(self):
        for stop, after, why in (
                ("exit: pid 1 is the last process and is exiting", 0, None),
                ("exit: pid 1 is the last process and is exiting with status 3", 0, "program_failed"),
                ("signal: pid 1 got SIGABRT with no handler", 0, "program_failed"),
                ("fault: pid 1 SIGSEGV (vector 14 error 4 address 0)", 20, "program_failed"),
                ("break: pid 1 asserted (code bad)", 20, "program_failed"),
                ("idle: nothing left to run", 0, "program_failed"),
                ("interrupt: a debugger asked to stop", 20, None),
                ("interrupt: a debugger asked to stop", 0, "program_failed"),
                (None, 0, "timeout")):
            self.assertEqual(check.judge(stop, after, self.EXACT), why, stop)

    def test_replays(self):
        stop = "exit: pid 1 is the last process and is exiting"
        self.assertEqual(check.judge(stop, 0, {"ok": False, "epochs": 3, "epochs_diverged": 1}), "replay_diverged")
        self.assertEqual(check.judge(stop, 0, {"ok": False, "epochs": 0, "epochs_diverged": 0}), "replay_failed")


if __name__ == "__main__":
    unittest.main()
