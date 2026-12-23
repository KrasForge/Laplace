#!/usr/bin/env python3
"""In-QEMU gate for guest coverage and the reference driver (#269).

  1. tools/laplace-fuzz finds the planted heisenbug (user/laplace/heisenbug.c)
     by mutating the schedule and the entropy, from an empty test case and
     with no timing seed given, minimizes the fuzz-case.v1, and emits a crash
     bundle only after a cold-boot verify_replay() replays it byte-exact.
  2. On the multi-branch fixture (user/linux/fuzzmaze.c, built with
     -fsanitize-coverage=trace-pc and the shim in user/fuzzcov/), the coverage
     the driver collects grows step by step as it walks the maze.
"""

import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FUZZ = os.path.join(ROOT, "tools", "laplace-fuzz")
fails = 0


def check(cond, what):
    global fails
    print(("[ok] " if cond else "[FAIL] ") + what, flush=True)
    fails += 0 if cond else 1


def fuzz(out, *args):
    r = subprocess.run([sys.executable, FUZZ, "--out", out, *args], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=3600, cwd=ROOT)
    text = r.stdout.decode(errors="replace")
    for line in text.splitlines():
        print("  " + line)
    return r.returncode, text


def main():
    subprocess.run(["make", "-s"], cwd=ROOT, check=True)
    work = tempfile.mkdtemp(prefix="fuzz-driver-gate-")

    print("==> 1. the heisenbug, found by schedule and entropy mutation")
    seed = int(os.environ.get("FUZZ_SEED", "269"))
    for attempt in range(5):
        out = os.path.join(work, f"heisenbug{attempt}")
        rc, text = fuzz(out, "--run", "heisenbug,noise,noise", "--mutate", "schedule,entropy",
                        "--time", os.environ.get("HEISENBUG_BUDGET_S", "900"), "--stop-on-crash",
                        "--seed", str(seed + attempt))
        if not re.search(r"crash \S+ after 1 execs", text):
            break
        # The first case is the empty one. A busy computer's own timing can be enough for the bug,
        # and then no mutation found it and there is nothing to minimize.
        print("  the unmutated run crashed by itself: once more, with another seed")
    vdir = os.path.join(out, "verified_crashes")
    bundles = sorted(os.listdir(vdir)) if os.path.isdir(vdir) else []
    check(rc == 0 and bundles and bundles[0].startswith("assert-"),
          f"a verified crash bundle: {bundles}")
    if bundles:
        b = os.path.join(vdir, bundles[0])
        with open(os.path.join(b, "replay_receipt.json")) as f:
            rec = json.load(f)
        v = rec["verify_replay"]
        check(v["ok"] and v["epochs_diverged"] == 0 and v["epochs"] > 0,
              f"verify_replay on a cold boot: {v['epochs']} epochs, {v['epochs_diverged']} diverged")
        check(all(os.path.exists(os.path.join(b, f)) for f in ("case.fc1", "disk.img")),
              "the bundle holds the minimized fuzz-case.v1 and the disk image")
        meta = rec["meta"]
        check("preempt=[]" not in meta["minimized"] or "entropy=[]" not in meta["minimized"],
              f"the minimized case keeps what makes it crash: {meta['minimized']}")
        check(len(meta["minimized"]) <= len(meta["original"]), "minimizing did not grow it")
        print(f"  the bundle's recording: the {meta['recording']} case's run")
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import laplace_fuzz_proto as lfp
        with open(os.path.join(b, "case.fc1"), "rb") as f:
            fc = lfp.FuzzCase.decode(f.read())
        check(repr(fc) == meta["minimized"], "case.fc1 is the bundled fuzz-case.v1")
    check("laplace-fuzz: crash assert-" in text and "verify_replay: " in text,
          "the driver reports the crash and its replay")

    print("==> 2. coverage grows across iterations on a multi-branch fixture")
    out = os.path.join(work, "maze")
    rc, text = fuzz(out, "--run", "musl_fuzzmaze", "--mutate", "bytes", "--execs",
                    os.environ.get("MAZE_EXECS", "4000"), "--seed", "1")
    with open(os.path.join(out, "stats.json")) as f:
        st = json.load(f)
    hist = st["edges_history"]
    edges = [e for _, e in hist]
    check(rc == 0 and len(hist) >= 5, f"the corpus grew {len(hist)} times: {hist}")
    check(all(b > a for a, b in zip(edges, edges[1:])), "each new corpus entry added edges (monotonic growth)")
    check(edges and edges[-1] >= edges[0] + 8, f"from {edges[0] if edges else 0} to {edges[-1] if edges else 0} edges")

    if fails:
        print(f"FAILED (kept {work})")
        sys.exit(1)
    print("PASSED: the reference driver finds the heisenbug by schedule and entropy, minimizes it, verifies "
          "it cold, and its coverage grows")


if __name__ == "__main__":
    main()
