#!/usr/bin/env python3
"""The cluster simulator (#288, #289, #291), booted.

  hour      three nodes, an hour of leases and faults: under 5 s of wall time
            (with KVM), and the same log on two boots
  replay    recorded runs with every kind of fault replay byte-exact from a
            cold boot
  fsync     without an fsync, power cuts expose a torn manifest, the same way
            every time; with it they never do
  sabotage  each planted bug is found by a sweep
  oracles   200 schedules of many faults in under two minutes, no violation

  python3 tests/qemu/sim_gate.py [CHECK...]        QEMU_ACCEL=kvm for KVM
"""

import concurrent.futures
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from aether import campaign, sandbox, transcript  # noqa: E402
import laplace_fuzz_proto as lfp  # noqa: E402

KVM = os.environ.get("QEMU_ACCEL") == "kvm"
# How much longer than #288 and #289 ask for a slow computer may take: CI's is a
# virtual machine itself, where each exit from ours costs several times as much.
SLOWER = float(os.environ.get("SIM_SLOWER", "1"))
JOBS = max(1, min(8, (os.cpu_count() or 2) // 2))
fails = []


def check(ok, what):
    print(f"[{'ok' if ok else 'FAIL'}] {what}", flush=True)
    if not ok:
        fails.append(what)


def step(when, do):
    return {"when": when, "do": do}


HOUR = [step("at 5m", "cut 1-* for 2m"), step("at 15m", "power 2 for 90s"), step("at 25m", "pause 3 for 1m"),
        step("at 35m", "kill 1 for 30s"), step("at 45m", "skew 2 -30s"), step("at 50m", "slow 3 by 3s for 1m")]


def hour(pool):
    scn = sandbox.Scenario.load("lease").variant(end=["1h", "fail"])
    walls, logs = [], []
    for _ in range(2):
        t = time.time()
        r = sandbox.run(scn, 1, HOUR, timeout=300)
        walls.append(time.time() - t)
        logs.append(r.log())
    led = sum("leads gen=" in x[2] for x in r.lines)
    check(r.lines[-1][0] == 3600 * 10**9 and not r.violation and led >= 4,
          f"an hour of three nodes: {len(r.lines)} lines, {led} leaders, every rule held")
    check(logs[0] == logs[1], "the same log on two boots")
    limit = 5 * SLOWER if KVM else 60
    check(min(walls) < limit, f"in {min(walls):.2f} s of wall time (limit {limit:g})")


def replay(pool):
    faults = [step("disk 1 rename 3", "power 1 for 1s"), step("at 300ms", "kill 1 for 200ms"), step("msg 2>1 9", "drop"),
              step("msg 2>1 12", "dup"), step("msg 1>2 14", "delay 300ms"), step("at 2s", "cut 1>2 for 1s"),
              step("at 4s", "pause 2 for 1s"), step("say 2 1 \"acked batches=9\"", "slow it by 1s for 1s")]

    def one(job):
        name, steps = job
        with tempfile.TemporaryDirectory(prefix="sim-gate-") as d:
            disk, seed = os.path.join(d, "disk"), os.path.join(d, "seed")
            r = sandbox.run(sandbox.Scenario.load(name), 3, steps, disk=disk, keep_seed=seed)
            return name, r, lfp.verify_replay(disk, initrd=seed)

    for name, r, v in pool.map(one, [("ledger", faults), ("ledger", []), ("lease", HOUR[:1] + faults[3:7])]):
        check(v["ok"] and not r.violation, f"{name}: recorded, {v['epochs']} epochs replayed from a cold boot, "
              f"{v['epochs_diverged']} diverged")


def fsync(pool):
    good = sandbox.Scenario.load("ledger")
    bad = good.variant(run=["musl_ledger serve skip=file", good.run[1]])
    cut = [step("disk 1 rename 7", "power 1 for 1s")]
    torn = [r.violation for r in pool.map(lambda s: sandbox.run(bad, s, cut), range(1, 13))]
    held = [r.violation for r in pool.map(lambda s: sandbox.run(good, s, cut), range(1, 13))]
    n = sum(bool(v and "TORN" in v["text"]) for v in torn)
    check(n >= 4, f"without the manifest's fsync, {n} of 12 power cuts leave it torn")
    check(not any(held), "with it, none does")
    # Found by laplace-sim nightly: killed between rename and fsync, the server
    # came back and acknowledged a batch that was only in memory.
    found = [step("disk 1 rename 6", "kill 1 for 1946ms"), step('say 2 1 "acked batches=6"', "power 1 for 100ms")]
    lost = [r.violation for r in pool.map(lambda s: sandbox.run(good, s, found), range(1, 25))]
    check(not any(lost), f"a restart acknowledges only what is on the disk: {sum(map(bool, lost))} of 24 seeds lose a batch")
    again = [r.violation for r in pool.map(lambda s: sandbox.run(bad, s, cut), range(1, 13))]
    check(again == torn, "and each does what it did before")


def sabotage(pool):
    for name, runs, seeds, faults in (
            ("ledger", ["musl_ledger serve skip=file", "musl_ledger feed 40"], 24, 6),
            ("ledger", ["musl_ledger serve skip=dir", "musl_ledger feed 40"], 24, 6),
            ("ledger", ["musl_ledger serve skip=rows", "musl_ledger feed 40"], 24, 6),
            ("lease", ["musl_lease skip=fence"] * 3, 150, 8)):
        r = campaign.sweep(sandbox.Scenario.load(name).variant(run=runs), range(1, seeds + 1), faults, pool)
        check(r["broken"], f"{runs[0]}: {len(r['broken'])} of {seeds} schedules break a rule")


def oracles(pool):
    t = time.time()
    for name, faults in (("ledger", 6), ("lease", 8)):
        r = campaign.sweep(sandbox.Scenario.load(name), range(1000, 1100), faults, pool,
                           found=lambda s, v: print(f"  seed {s}: {v}"))
        check(not r["broken"], f"{name}: {r['schedules']} schedules of {faults} faults, {r['virtual_s']:.0f} virtual "
              f"seconds, {len(r['broken'])} violations")
    t = time.time() - t
    check(t < 120 * SLOWER, f"200 schedules in {t:.1f} s (limit {120 * SLOWER:g})")


def main():
    every = {"hour": hour, "replay": replay, "fsync": fsync, "sabotage": sabotage, "oracles": oracles}
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        for name in sys.argv[1:] or every:
            every[name](pool)
    print("FAILED" if fails else "PASSED")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
