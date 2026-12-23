#!/usr/bin/env python3
"""Fuzzing a native C++17 parser, from its libFuzzer entry point to the store
that corrupted its heap (#286, #287).

fuzz/plan_parser.cpp is built with fuzz/build and fuzzed in RAM, starting from
one valid plan:

  1. under KVM, at least RATE (1000) runs a second, with the driver and the
     machine sharing one CPU;
  2. the planted off-by-one is found and its input minimized, and
     receipt.json (schemas/laplace.fuzz-receipt-v1.json) names the input and a
     .laplace bundle that replays byte-exact;
  3. an agent opens that bundle with laplace-mcp, and watch_last_write leads
     from the crash to the line that wrote past the walls.

Environment: QEMU, QEMU_ACCEL=kvm, RATE, FUZZ_SEED.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostprog  # noqa: E402
import targets_gate as tg  # noqa: E402
from bundle_gate import Agent  # noqa: E402

ROOT, check = tg.ROOT, tg.check
sys.path.insert(0, os.path.join(ROOT, "tools"))
import laplace_bundle  # noqa: E402

KVM = os.environ.get("QEMU_ACCEL") == "kvm"
PLAN = b'{"rooms":[{"name":"hall","poly":[[0,0],[4,0],[4,3]],"doors":[1]}]}'


def fuzz(program, seeds, out, *args, prefix=()):
    cmd = [*prefix, sys.executable, os.path.join(ROOT, "tools/laplace-fuzz"), "--program", program, "--seeds", seeds,
           "--mutate", "bytes", "--out", out, "--seed", os.environ.get("FUZZ_SEED", "1"), *args]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=1800)
    print("\n".join("  " + x[:220] for x in r.stdout.splitlines()[-8:]))
    return r.returncode


def hunt(program, seeds, out, seconds):
    """Several seeds at once, one per CPU, until the first has the crash: how long one takes is chance (20,000 to
    400,000 runs), and the same each time. Returns the directory of the one that has it, or None."""
    first, n = int(os.environ.get("FUZZ_SEED", "1")), max(1, min(4, len(os.sched_getaffinity(0))))
    jobs = {}
    for seed in range(first, first + n):
        d = f"{out}-{seed}"
        os.makedirs(d)
        log = open(d + ".log", "w+")
        jobs[d] = log, subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tools/laplace-fuzz"), "--program", program, "--seeds", seeds, "--mutate",
             "bytes", "--out", d, "--seed", str(seed), "--time", str(seconds), "--stop-on-crash"],
            stdout=log, stderr=subprocess.STDOUT,
            # A shell's background job ignores SIGINT, and its children with it.
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    try:
        while True:
            over = [d for d, (_, p) in jobs.items() if p.poll() is not None]
            has = [d for d in over if os.path.isdir(d + "/verified_crashes") and os.listdir(d + "/verified_crashes")]
            if has or len(over) == n:
                for d in has[:1] or over:
                    jobs[d][0].seek(0)
                    print("\n".join("  " + x[:220] for x in jobs[d][0].read().splitlines()[-8:]))
                return has[0] if has else None
            time.sleep(0.2)
    finally:
        for log, p in jobs.values():
            if p.poll() is None:
                p.send_signal(signal.SIGINT)          # it ends its machine, and removes its files
        for log, p in jobs.values():
            p.wait(timeout=30)
            log.close()


def valid(receipt):
    try:
        import jsonschema
    except ImportError:
        print("  (python3-jsonschema is not installed: the schema is not checked)")
        return True
    with open(os.path.join(ROOT, "schemas/laplace.fuzz-receipt-v1.json")) as f:
        jsonschema.validate(receipt, json.load(f))
    return True


def main():
    os.makedirs(hostprog.OUT, exist_ok=True)
    program = os.path.join(hostprog.OUT, "plan_parser")
    subprocess.run([os.path.join(ROOT, "fuzz/build"), program, os.path.join(ROOT, "fuzz/plan_parser.cpp")], check=True)
    with tempfile.TemporaryDirectory(prefix="fuzz-native-") as d:
        seeds = os.path.join(d, "seeds")
        os.mkdir(seeds)
        with open(os.path.join(seeds, "hall.json"), "wb") as f:
            f.write(PLAN)

        print("==> 1. runs a second, on one CPU")
        cpu = str(max(os.sched_getaffinity(0)))
        rc = fuzz(program, seeds, d + "/rate", "--time", "10", "--no-minimize", prefix=("taskset", "-c", cpu))
        with open(d + "/rate/stats.json") as f:
            st = json.load(f)
        rate = st["execs"] / st["wall_s"]
        want = float(os.environ.get("RATE", "1000" if KVM else "0"))
        check(rc == 0 and rate >= want, f"{rate:.0f} runs a second on CPU {cpu} alone (at least {want:.0f})")

        print("==> 2. the planted bug, minimized, with its receipt")
        found = os.path.join(hunt(program, seeds, d + "/hunt", 600) or d, "verified_crashes")
        names = os.listdir(found) if os.path.isdir(found) else []
        if not check(len(names) == 1, f"a verified crash: {names}"):
            return 1
        at = os.path.join(found, names[0])
        with open(os.path.join(at, "receipt.json")) as f:
            receipt = json.load(f)
        bundle = os.path.join(at, receipt["bundle"]["file"])
        with open(os.path.join(at, "input.bin"), "rb") as f:
            poc = f.read()
        print("  input:", poc[:200])
        check(valid(receipt) and receipt["replay"]["epochs_diverged"] == 0, "receipt.json is a laplace.fuzz-receipt-v1")
        check(receipt["bundle"]["sha256"] == laplace_bundle.sha256_file(bundle), "... and names the bundle's SHA-256")
        r = subprocess.run([program, os.path.join(at, "input.bin")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           cwd=d)
        check(r.returncode < 0, f"the input crashes the program outside Laplace too (signal {-r.returncode})")
        check(laplace_bundle.verify(bundle)["ok"], "the bundle replays byte-exact from a cold boot")

        print("==> 3. from the crash to its cause")
        a = Agent()
        try:
            a.tool("load_bundle", path=bundle)
            check("::plan" in a.tool("inspect_backtrace"), "the crash is in plan(), long after the store")
            m = re.search(r"\) (0x[0-9a-f]+)", a.tool("evaluate", expression="&tag->owner"))
            if check(m is not None, "the damaged pointer has an address"):
                check("last write at" in a.tool("watch_last_write", pid=1, addr=m[1], len=8), "watch_last_write finds the store")
                where = re.search(r"plan_parser\.cpp:(\d+)", a.tool("inspect_backtrace"))
                with open(os.path.join(ROOT, "fuzz/plan_parser.cpp")) as f:
                    line = f.read().splitlines()[int(where[1]) - 1] if where else ""
                check(re.match(r"\s+wall\.(x0|door) ", line) is not None, f"it is the store past the walls: {line.strip()}")
        finally:
            a.close()
    print("FAILED" if tg.FAILS else "PASSED")
    return 1 if tg.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
