#!/usr/bin/env python3
"""Bundles and the MCP server's host tools (#281, #285).

A C++ program with a seeded heap corruption (tests/fixtures/heapcorrupt.cpp,
this computer's g++, libstdc++ and glibc) is recorded to a disk until it
aborts. Then:

  1. laplace-bundle packs the recording (after a verified replay), and
     verifies the bundle twice from cold boots. A bundle with one changed byte
     is refused.
  2. An agent that has nothing but tools/laplace-mcp --no-machine opens the
     bundle and works back from the abort to the store that did the damage. It
     decides each step from the tools' answers, and none is over 2 KiB.
"""

import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostprog  # noqa: E402
import targets_gate as tg  # noqa: E402

ROOT, check = tg.ROOT, tg.check
TOOL = os.path.join(ROOT, "tools", "laplace-bundle")


class Agent:
    def __init__(self):
        self.p = subprocess.Popen([sys.executable, os.path.join(ROOT, "tools/laplace-mcp"), "--no-machine"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.n = self.largest = self.total = self.calls = 0
        self.notes = []
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})

    def ask(self, method, params=None):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}) + "\n")
        while True:
            r = json.loads(self.p.stdout.readline())
            if r.get("id") == self.n:
                return r["result"]
            self.notes.append(r["method"])

    def tool(self, name, **args):
        r = self.ask("tools/call", {"name": name, "arguments": args})
        text = r["content"][0]["text"]
        self.calls += 1
        self.largest = max(self.largest, len(text.encode()))
        self.total += len(text.encode())
        print(f"  [mcp] {name}({json.dumps(args)[1:-1]})\n" + "\n".join("      " + x[:150] for x in text.splitlines()[:9]),
              flush=True)
        return "" if r["isError"] else text

    def close(self):
        self.p.stdin.close()
        self.p.wait(30)


def record(seed, disk, run):
    with open(disk, "wb") as f:
        f.truncate(1 << 30)
    args = tg.qemu_args(seed, f'run="{run}" exit', "256M") + [
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-nic", "none",
        "-drive", f"file={disk},format=raw,if=ide,index=0", "-serial", "stdio", "-serial", "null", "-serial", "null"]
    r = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)
    return r.stdout.decode(errors="replace").replace("\r", "")


def diagnose(a, bundle):
    """From the abort to the store: what a root-cause debugger does."""
    def listed():
        return {t["name"]: t for t in a.ask("tools/list")["tools"]}
    early = listed()
    check("missing: path; unknown: file" in a.ask("tools/call", {"name": "load_bundle", "arguments": {"file": bundle}})
          ["content"][0]["text"], "a wrong argument name is answered with the right one")
    check("no machine" in a.ask("tools/call", {"name": "get_registers", "arguments": {}})["content"][0]["text"],
          "the machine's tools say that a bundle has to be opened first")
    check("replayed byte-exact" in a.tool("load_bundle", path=bundle), "the agent opens the bundle")
    check(early == listed(), "a client that lists the tools only once, before that, has them all "
          "(else renew tools/laplace_mcp_tools.json)")
    check("notifications/tools/list_changed" in a.notes, "... and hears that the machine's tools are there now")
    names = [t["name"] for t in a.ask("tools/list")["tools"]]
    check({"load_bundle", "continue_reverse", "reverse_stepi", "watch_last_write", "read_memory_and_regs",
           "inspect_backtrace", "verify_bundle_determinism"} <= set(names), "all of its tools are listed")
    stack = a.tool("inspect_backtrace")
    m = re.search(r"^#(\d+)\s.*Inventory::audit", stack, re.M)
    if not check(m is not None, "the backtrace runs from abort() through libc to Inventory::audit"):
        return
    frame = int(m[1])
    found = re.search(r"\bi = (\d+)", a.tool("inspect_backtrace", frames=1, locals=True, frame=frame))
    if not check(found is not None, "its locals name the damaged part"):
        return
    check("= 64" in a.tool("evaluate", expression="parts_.size()", frame=frame), "containers answer as in the source")
    value = a.tool("evaluate", expression="&parts_[i]->alive", frame=frame)       # a vector of unique_ptr
    at = re.search(r"0x[0-9a-f]+", value)
    if not check(at is not None, "the damaged field has an address"):
        return
    hit = a.tool("watch_last_write", pid=1, addr=at[0], len=4)
    check("last write at" in hit, "watch_last_write finds the store that damaged it")
    stack = a.tool("inspect_backtrace", locals=True)
    check(re.search(r"^#0 .*copy_label", stack, re.M) is not None and "a-label-of-26-characters-ab" in stack,
          "the store is copy_label's, copying a 27-byte label into 24")
    check(re.search(r"^#\d .*rename", stack, re.M) is not None and re.search(r"heapcorrupt\.cpp:\d+", stack) is not None,
          "... called from Inventory::rename, with source lines")
    index = re.search(r"^i = (\d+)$", stack, re.M)
    check(index is not None and int(index[1]) >= 24, "... at an index past the label's end")
    check("0xa11ce5ed" not in a.tool("evaluate", expression=f"*(unsigned*){at[0]}").lower(), "the damage is there now")
    # gdb's way to the same place, from the end of the recording.
    a.tool("read_memory_and_regs", pid=1, addr=at[0], len=16)
    back = a.tool("continue_reverse", **{"break": "Inventory::rename"})
    check("Inventory::rename" in back and "position" in back, "continue_reverse runs back to the call")
    check("i=" in back or "rename" in back.splitlines()[0], "... and says where it is")
    here = a.tool("where")
    check("epochs_diverged=0" in a.tool("verify_replay") and a.tool("where") == here, "verify_replay leaves the position as it was")
    # Mistakes that agents make: each is said, and none moves the machine.
    here = a.tool("where")
    for name, args, answer in (("continue_reverse", {"break": "no_such_function"}, "no such place"),
                               ("continue_reverse", {"break": "Inventory::rename", "frame": 3}, "unknown: frame"),
                               ("continue_reverse", {"len": 4}, "len goes with watch"),
                               ("watch_last_write", {"rip": "0x401000"}, "unknown: rip")):
        r = a.ask("tools/call", {"name": name, "arguments": args})
        check(r["isError"] and answer in r["content"][0]["text"] and a.tool("where") == here,
              f"{name}({json.dumps(args)[1:-1]}): '{answer}', and the position stays")
    check("rip=" in a.tool("get_registers"), "without a pid, the current thread's registers")
    a.tool("rewind_to", epoch=1, offset=0)
    a.tool("step_forward")
    here = a.tool("where").split(" stop=")[0]
    r = a.ask("tools/call", {"name": "continue_reverse", "arguments": {"break": "Inventory::rename"}})
    check(r["isError"] and "not reached" in r["content"][0]["text"] and a.tool("where").split(" stop=")[0] == here,
          "a function that did not run before: said, and the position stays")
    end = re.search(r"rewind_to epoch=(\d+) offset=(\d+)", a.tool("continue_reverse"))
    check(end is not None and "end of the recording" in a.tool("rewind_to", epoch=int(end[1]), offset=int(end[2])),
          "at the start, the way back to the end is told")
    check(a.tool("continue_reverse", **{"break": "main if $_shell(1)"}) == "", "a breakpoint with a condition is refused")
    check(a.tool("evaluate", expression='$_shell("id")') == "", "an expression that calls out is refused")
    check("byte-exact" in a.tool("verify_bundle_determinism"), "the bundle replays byte-exact")
    check(a.largest <= 2048, f"no answer is over 2 KiB (the largest: {a.largest}; {a.calls} calls, {a.total} bytes in all)")


def main():
    with tempfile.TemporaryDirectory() as d:
        program = hostprog.cxx("heapcorrupt", "-O0")
        seed = hostprog.image([(program, "/bin/heapcorrupt")])
        disk, bundle = os.path.join(d, "disk.img"), os.path.join(d, "heap.laplace")
        try:
            text = record(seed, disk, "/bin/heapcorrupt 1")
            check("is damaged" in text and "SIGABRT" in text, "the program aborts with a damaged part")
            r = subprocess.run([sys.executable, TOOL, "pack", "--disk", disk, "--seed", seed, "--program", program,
                                "--append", "run=/bin/heapcorrupt 1", "-o", bundle], stdout=subprocess.PIPE, text=True)
            print("  " + r.stdout.strip())
            check(r.returncode == 0 and "byte-exact" in r.stdout, "laplace-bundle packs the recording")
        finally:
            os.unlink(seed)
        twice = subprocess.Popen([sys.executable, TOOL, "verify", "--times", "2", bundle], stdout=subprocess.PIPE, text=True)
        bad = os.path.join(d, "bad.laplace")
        with open(bundle, "rb") as f:
            data = bytearray(f.read())
        data[len(data) // 2] ^= 1
        with open(bad, "wb") as f:
            f.write(data)
        r = subprocess.run([sys.executable, TOOL, "verify", bad], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        check(r.returncode != 0, "a bundle with one changed bit is refused")
        a = Agent()
        try:
            diagnose(a, bundle)
        finally:
            a.close()
        out = twice.communicate(timeout=1800)[0]
        check(twice.returncode == 0 and "2 cold replays" in out, "the bundle verifies, twice")
    print("FAILED" if tg.FAILS else "PASSED")
    return 1 if tg.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
