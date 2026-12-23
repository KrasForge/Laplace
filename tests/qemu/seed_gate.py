#!/usr/bin/env python3
"""Schedule seeds (#283): a known lock-free ABA bug (user/linux/aba.c).

  1. tools/laplace-seeds finds seeds that break it, and seeds that do not.
  2. A failing seed fails again at the same position with the same output,
     with the branch counter (where there is one) and without it.
  3. Its recording replays byte-exact, and gdb walks it backward: to the
     exchange that found the node already held, then instruction by instruction
     through the pop. Two boots of the seed give the same walk.
"""

import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import targets_gate as tg  # noqa: E402

ROOT, check = tg.ROOT, tg.check
RUN = "musl_aba 3000"
QUANTUM = 500
SEEDS = os.environ.get("SEEDS", "1-16")


def seeds(which, *more):
    with tempfile.NamedTemporaryFile(suffix=".json") as f:
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/laplace-seeds"), "--run", RUN, "--quantum",
                            str(QUANTUM), "--seeds", which, "--jobs", "4", "--timeout", "300", "--json", f.name, *more],
                           stdout=subprocess.PIPE, text=True)
        return r.returncode, r.stdout, json.load(open(f.name))


def walk(m, elf):
    """gdb: back to the last write to the doubly held node's owner, then 24
    instructions further back, and forward again. The visited PCs."""
    node = int(re.search(r"aba: node (\d) popped", m.text()).group(1))
    base = tg.symbols(elf)["g_nodes"][0]
    cmds = [f"watch *(long*){base + 16 * node + 8:#x}", "reverse-continue", "printf \"at %#lx\\n\", $pc", "delete"]
    cmds += ["reverse-stepi", "printf \"back %#lx rsp %#lx\\n\", $pc, $rsp"] * 24
    cmds += ["stepi", "printf \"forth %#lx rsp %#lx\\n\", $pc, $rsp"] * 24
    return node, m.gdb(*cmds)


def main():
    elf = os.path.join(ROOT, "build/user/musl_aba.elf")
    rc, out, found = seeds(SEEDS, "--all")
    bad = [r for r in found if r["failed"]]
    print(f"  {len(bad)} of {len(found)} seeds break it")
    check(rc == 0 and bad and all("SIGABRT" in r["stop"] and "aba: node" in r["console"] for r in bad),
          "the search finds seeds that break the stack, and one of them breaks it again")
    if rc:
        print(out)
    check(len(bad) < len(found), "other seeds do not")
    if not bad:
        return 1
    s = min(bad, key=lambda r: r["step"] + 100000 * r["epoch"])
    seed = str(s["seed"])
    append = f'sched_seed={seed} sched_quantum={QUANTUM} run="{RUN}"'

    def one_walk():
        m = tg.Machine(None, append, "256M")
        try:
            node, g = walk(m, elf)
        finally:
            m.close()
        at = re.search(r"^at (0x[0-9a-f]+)$", g, re.M)
        return (node, at and at[1], re.findall(r"^back (.*)$", g, re.M), re.findall(r"^forth (.*)$", g, re.M))

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        again = pool.submit(seeds, seed)
        nopmu = pool.submit(seeds, seed, "--append", "nopmu")
        recorded = pool.submit(tg.record_and_verify, None, append, "256M")
        walks = [pool.submit(one_walk) for _ in range(2)]
        for what, f in (("again", again), ("without a branch counter", nopmu)):
            r = f.result()[2][0]
            check(r == s, f"seed {seed} {what}: the same stop at epoch {s['epoch']} step {s['step']}")
            if r != s:
                print(r, s, sep="\n")
        check(re.search(r"selftest: verify rc=0: \d+ epochs replayed, 0 diverged", recorded.result()) is not None,
              "its recording replays byte-exact")
        walks = [w.result() for w in walks]
    node, at, back, forth = walks[0]
    print(f"  node {node}: its owner was last written just before {at}")
    lines = subprocess.run(["addr2line", "-f", "-i", "-e", elf, hex(int(at, 16) - 1)] if at else ["true"],
                           stdout=subprocess.PIPE, text=True).stdout
    check("pop" in lines, "gdb reverse-continues to the exchange in pop")
    check(len(back) == 24 and len(set(back)) > 8, "gdb steps 24 instructions back from there")
    check(forth[:23] == back[22::-1], "and forward again over the same ones")
    check(walks[0] == walks[1], "a second boot of the seed gives the same walk")
    print("FAILED" if tg.FAILS else "PASSED")
    return 1 if tg.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
