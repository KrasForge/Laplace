#!/usr/bin/env python3
"""Branching from deep states (#292), booted.

  same      a state kept deep in a search is the state its plan leads to from a
            cold boot, byte for byte, for a sample of them
  clean     thousands of futures of the correct lease: no violation
  faster    a promise written without fsync breaks the lease only when a
            leader's messages are late, it falls silent, the others elect a
            new one, and a voter loses its power at the right moment. Branching
            gets there at least 5 times faster per CPU-minute than restarting
            schedules of four faults, even when those restart from RAM too

  python3 tests/qemu/multiverse_gate.py [CHECK...]    QEMU_ACCEL=kvm for KVM
"""

import concurrent.futures
import os
import random
import resource
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from aether import multiverse, oracles, sandbox, transcript  # noqa: E402

KVM = os.environ.get("QEMU_ACCEL") == "kvm"
JOBS = max(1, min(6, (os.cpu_count() or 2) // 2))
TRIALS, LIMIT = 12, 30 if KVM else 90
UNSYNCED = ["musl_lease skip=fsync"] * 3
fails = []


def check(ok, what):
    print(f"[{'ok' if ok else 'FAIL'}] {what}", flush=True)
    if not ok:
        fails.append(what)


def same():
    for name in ("lease", "ledger"):
        scn = sandbox.Scenario.load(name)
        e = multiverse.Explorer(scn, 5)
        t = time.time()
        while time.time() - t < 4:
            e.step()
        some = random.Random(1).sample(e.states[1:], min(12, len(e.states) - 1))

        def one(s):
            # A cold boot prints that the nodes start; base 0 is just after that.
            flat = [x for x in sandbox.run(scn, 5, s.steps).lines if x[0] or "starts" not in x[2]]
            return flat[:len(s.lines)] == s.lines
        with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
            good = sum(pool.map(one, some))
        check(some and good == len(some), f"{name}: {e.runs} runs, {len(e.states)} states kept; {good} of {len(some)} "
              "sampled are what their plan gives from a cold boot")
        e.close()


def clean():
    e = multiverse.Explorer(sandbox.Scenario.load("lease"), 7)
    t, hit = time.time(), None
    while time.time() - t < 10 and not hit:
        hit = e.step()
    check(not hit, f"the correct lease: {e.runs} runs from {len(e.states)} states, every rule held")
    e.close()


def cpu(machine=None):
    """CPU seconds of this process, its children that ended, and a machine that still runs."""
    a, b = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    used = a.ru_utime + a.ru_stime + b.ru_utime + b.ru_stime
    if machine:
        with open(f"/proc/{machine.proc.pid}/stat") as f:
            used += sum(int(x) for x in f.read().rpartition(")")[2].split()[11:13]) / os.sysconf("SC_CLK_TCK")
    return used


def booted(machine):
    """Wait until it answers. Both searches boot once, and how long that takes depends on the computer:
    it is not part of what they are compared by."""
    machine.go(0, 1, [])
    return cpu(machine)


def trial(job):
    """(found, CPU seconds of the machine and this process after the boot, runs)"""
    how, seed = job
    scn = sandbox.Scenario.load("lease").variant(run=UNSYNCED)
    hit, runs = None, 0
    if how == "branch":
        e = multiverse.Explorer(scn, seed)
        c, t = booted(e.machine), time.time()
        while not hit and time.time() - t < LIMIT:
            hit = e.step()
        runs = e.runs
        used = cpu(e.machine) - c
        e.close()
        if hit and not transcript.same(sandbox.run(scn, seed, hit[0]).violation, hit[1]):
            hit = None                       # not real unless a cold boot does it too
    else:
        rng = random.Random(f"flat-{seed}")
        with multiverse.Machine(scn, seed) as m:
            c, t = booted(m), time.time()
            while not hit and time.time() - t < LIMIT:
                s = rng.randrange(1 << 40)
                r = m.go(0, 10**12, transcript.draw(scn, s, 4) + [{"when": "at 1ms", "do": f"reseed {s}"}])[0]
                runs += 1
                hit = oracles.judge(scn, r)
            used = cpu(m) - c
    return how, bool(hit), used, runs


def faster():
    jobs = [(how, s) for s in range(1, TRIALS + 1) for how in ("branch", "flat")]
    each = {}
    with concurrent.futures.ProcessPoolExecutor(JOBS, max_tasks_per_child=1) as pool:
        for how in ("branch", "flat"):
            rs = [r for r in pool.map(trial, [j for j in jobs if j[0] == how])]
            found, secs, runs = sum(r[1] for r in rs), sum(r[2] for r in rs), sum(r[3] for r in rs)
            each[how] = secs / max(found, 1)
            print(f"  {how}: found by {found} of {TRIALS} searches, {secs:.1f} CPU seconds, {runs} runs: "
                  f"{each[how]:.2f} CPU seconds for each")
            if how == "branch":
                check(found == TRIALS, "branching finds it every time, and a cold boot agrees")
    scn = sandbox.Scenario.load("lease")
    c = cpu()
    for i in range(4):
        sandbox.run(scn, i + 1, transcript.draw(scn, i + 1, 4))
    boot = (cpu() - c) / 4
    print(f"  (a restart by booting takes {boot:.2f} CPU seconds: about {boot * runs / max(found, 1):.0f} for each)")
    check(each["flat"] >= 5 * each["branch"], f"{each['flat'] / each['branch']:.1f} times faster per CPU-minute than "
          "four-fault schedules restarted from RAM (at least 5)")


def main():
    every = {"same": same, "clean": clean, "faster": faster}
    for name in sys.argv[1:] or every:
        every[name]()
    print("FAILED" if fails else "PASSED")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
