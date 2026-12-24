#!/usr/bin/env python3
"""watch_last_write on a long trace (#284): user/linux/corrupt.c runs over ten
million instructions without a system call, and one stray store in the first
third corrupts a guard word.

  1. MCP's watch_last_write and gdb's reverse-continue on a watchpoint find the
     same store, in put(). Where the CPU counts instructions (QEMU_ACCEL=kvm
     with a vPMU) each takes less than a second.
  2. Positions read off the counter are those single steps give: the same
     searches with `nopmu` land on the same instruction, and so do steps
     backward from it (a shorter trace: single steps are slow; both recordings
     are of one schedule seed, so they are the same).
     The same with `sabotage=dr6`, which leaves DR6 empty at every 97th debug
     trap, as KVM inside another hypervisor does now and then on some Intel CPUs.
     With `sabotage=dr6old`, where DR6 still names the breakpoint of the trap
     before, gdb's reverse-continue stops at the breakpoint and not after it.
  3. gdb takes debug registers for itself (library events), so its searches may
     need all four, over a recording that is full of preemption points: none is
     left for those, and the replay has to find them by stepping.
  4. A replay after the debugger was idle for some seconds: KVM delivers the
     timer ticks of that time in one burst, and they do not count as the program
     getting nowhere.
"""

import concurrent.futures
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import targets_gate as tg  # noqa: E402

check, field = tg.check, tg.field
ELF = os.path.join(tg.ROOT, "build/user/musl_corrupt.elf")
SYMS = tg.symbols(ELF)
GUARD = SYMS["g_table"][0] + 256


def search(rounds, more="", steps=12):
    """MCP and gdb on one recording: positions, registers, and seconds."""
    m = tg.Machine(None, f'run="musl_corrupt {rounds}" interval=1000 {more}', "256M")
    try:
        r = {"counter": "preemption points use the branch counter" in m.text()}
        mcp = tg.Mcp(m.mcp_port)
        end = mcp.tool("where")
        t = time.monotonic()
        hit = mcp.tool("watch_last_write", pid=1, addr=GUARD, len=4)
        r["mcp_s"] = time.monotonic() - t
        r["pos"] = tuple(field(hit, k) for k in ("epoch", "offset", "insn", "rip"))
        r["back"] = []
        for _ in range(steps):
            at = mcp.tool("reverse_stepi")
            r["back"].append(tuple(field(at, k) for k in ("offset", "insn", "rip")))
        # From the end, back over the last segment's length too.
        mcp.tool("rewind_to", epoch=field(end, "epoch"), offset=3)
        at = mcp.tool("reverse_stepi")
        r["last"] = tuple(field(at, k) for k in ("offset", "insn", "rip"))
        mcp.tool("rewind_to", epoch=field(end, "epoch"), offset=field(end, "offset"))
        mcp.close()
        g = subprocess.run(["gdb", "-batch", "-nx", "-ex", "set remotetimeout 3000", ELF,
                            "-ex", f"target remote 127.0.0.1:{m.gdb_port}", "-ex", f"watch *(int*){GUARD:#x}",
                            "-ex", "python import time; t = time.monotonic()", "-ex", "reverse-continue",
                            "-ex", 'python print("took", time.monotonic() - t)', "-ex", 'printf "at %#lx\\n", $pc',
                            "-ex", "stepi", "-ex", 'printf "then %#lx\\n", $pc'],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=3000)
        out = g.stdout
        took = re.search(r"^took ([0-9.]+)", out, re.M)
        r["gdb_s"] = float(took[1]) if took else None
        r["gdb"] = tuple(int(x[1], 16) if x else None
                         for x in (re.search(rf"^{k} (0x[0-9a-f]+)$", out, re.M) for k in ("at", "then")))
        r["gdb_out"] = out[-600:]
        return r
    finally:
        m.close()


def back_to_put(more):
    """Where gdb's reverse-continue to a breakpoint on put() stops, from the store in it and from the end."""
    m = tg.Machine(None, f'run="musl_corrupt 2000" interval=1000 sched_seed=1 {more}', "256M")
    try:
        mcp = tg.Mcp(m.mcp_port)
        end, r = mcp.tool("where"), []
        for start in ("the store", "the end"):
            if start == "the store":
                mcp.tool("watch_last_write", pid=1, addr=GUARD, len=4)
            else:
                mcp.tool("rewind_to", epoch=field(end, "epoch"), offset=field(end, "offset"))
            m.gdb("break *put", "reverse-continue")
            at = mcp.tool("where")
            r.append(tuple(field(at, k) for k in ("epoch", "offset", "insn", "rip")))
        mcp.close()
        return r
    finally:
        m.close()


def no_register_left(rounds=4000000):
    """Search back over a recording with preemption points, all four breakpoints in use."""
    m = tg.Machine(None, f'run="musl_spinner compute A {rounds}","musl_spinner compute B {rounds}" interval=10 keyframes=4', "256M")
    try:
        text = m.text()
        interleaved = text.rfind("start") < text.find("done")
        if not interleaved and rounds < 200000000:           # a fast computer: the first was done before the second began
            return no_register_left(rounds * 4)
        places = [f"hbreak *{0x10000 + 64 * i:#x}" for i in range(4)]        # reached by nobody
        out = m.gdb(*places, "reverse-continue", "monitor where")
        # The start: of the oldest epoch that is kept (a slow computer records more of them).
        at, oldest = (re.search(rf"^{x} (\d+)", out, re.M) for x in ("position epoch", "window epochs"))
        back = (re.search(r"Reached end of recorded history|No more reverse-execution history", out) and
                at and oldest and at[1] == oldest[1] and " step 0 insn 0" in out)
        return interleaved, back, out
    finally:
        m.close()


def idle_first(tries=8, idle=6):
    """Replays that start after a pause; the loop is three instructions, so many
    start on the very instruction of their next preemption point."""
    bad = []
    m = tg.Machine(None, 'run="musl_spinner memloop A 9000000","musl_spinner memloop B 9000000" interval=10 '
                   "keyframes=8 nopmu", "256M")
    try:
        mcp = tg.Mcp(m.mcp_port)
        last = field(mcp.tool("where"), "epoch")
        for i in range(tries):
            time.sleep(idle)
            epoch = max(1, last - i % 6)
            at = mcp.tool("rewind_to", epoch=epoch, offset=1)
            if (field(at, "epoch"), field(at, "offset")) != (epoch, 1):
                bad.append(at + m.text()[-300:])
        mcp.close()
        return bad
    finally:
        m.close()


def main():
    lo, size = SYMS["put"]
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        full, idle = pool.submit(no_register_left), pool.submit(idle_first)
        big = pool.submit(search, 1000000, steps=2)     # each runs the segment again
        short, stepped = pool.submit(search, 20000, "sched_seed=1"), pool.submit(search, 20000, "sched_seed=1 nopmu")
        silent = pool.submit(search, 20000, "sched_seed=1 nopmu sabotage=dr6")
        lost = pool.submit(search, 20000, "sched_seed=1 nopmu sabotage=drs")
        old = [pool.submit(back_to_put, more) for more in ("nopmu", "sabotage=dr6old", "nopmu sabotage=dr6old")]
        big, short, stepped, silent = big.result(), short.result(), stepped.result(), silent.result()
        lost = lost.result()
        interleaved, reached, out = full.result()
        idle = idle.result()
        old = [x.result() for x in old]
    print(f"  10M+ instructions: {big['pos']}, MCP {big['mcp_s']:.3f} s, gdb {big['gdb_s']} s")
    for name, r in (("the long trace", big), ("a short one", short), ("a short one without counters", stepped),
                    ("a short one with DR6 empty at times", silent),
                    ("a short one with breakpoints lost at times", lost)):
        check(r["pos"][3] is not None and lo < r["pos"][3] < lo + size, f"{name}: MCP finds the store in put")
        check(r["gdb"] == (r["back"][0][2], r["pos"][3]), f"{name}: gdb finds the same one")
        if r["gdb"] != (r["back"][0][2], r["pos"][3]):
            print(r["gdb"], r["gdb_out"])
    if big["counter"]:
        check(big["mcp_s"] < 1 and big["gdb_s"] < 1, "each search of the long trace takes less than a second")
    else:
        print("  no instruction counter here: not timed")
    same = all(short[k] == stepped[k] for k in ("pos", "back", "last"))
    check(same, "positions are the same with the counter and by single steps")
    if not same:
        print(short, stepped, sep="\n")
    same = all(silent[k] == stepped[k] for k in ("pos", "back", "last"))
    check(same, "and when every 97th debug trap does not say what it is for")
    if not same:
        print(silent, stepped, sep="\n")
    same = all(lost[k] == stepped[k] for k in ("pos", "back", "last"))
    check(same, "and when the breakpoints' addresses vanish now and then")
    if not same:
        print(lost, stepped, sep="\n")
    right = old[0]
    check(all(x[3] == lo for x in right), "gdb's reverse-continue stops at a breakpoint on put")
    for at, name in zip(old[1:], ("counted", "stepped")):
        if not check(at == right, f"and at the same one when DR6 still names the breakpoint of the trap before ({name})"):
            print(at, right, sep="\n")
    check(interleaved, "two loops preempt each other")
    check(reached, "with all four debug registers in use, a search runs back over them to the start")
    if not reached:
        print(out[-600:])
    check(not idle, "replays after the debugger was idle for seconds do not count that as going nowhere")
    print(*idle[:2], sep="\n")
    print("FAILED" if tg.FAILS else "PASSED")
    return 1 if tg.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
