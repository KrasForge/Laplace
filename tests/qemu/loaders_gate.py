#!/usr/bin/env python3
"""Loaders, droppers, and protectors: programs that make programs.

1. user/linux/loaders.c runs copies of itself from a file it wrote, deleted while
   it runs, and from a memfd; shares memory between processes; traces and is
   traced; sets traps for a debugger; and reads what /proc says of the machine;
   its addresses change from run to run unless it asks otherwise.
   Every check it makes also holds on Linux. Recorded under TCG, and under KVM
   where /dev/kvm is usable, at several keyframe intervals, it replays
   byte-exact.
2. A CPU may call registers that are all zero "in use" at one moment and not at the
   next. A signal frame, which is the program's memory, must not show it
   (`sabotage=xinuse` stands for such a CPU).
3. Memory that two processes share, debugged over MCP: watch_last_write in the
   parent lands on the child's store.
"""

import os
import re
import subprocess
import sys
import tempfile

import antidebug_gate as ad
import targets_gate as tg
from targets_gate import ROOT, check, field

CHECKS = 38


def gate_run(name, accel, interval, run="musl_loaders", seed=None):
    out = ad.boot(f"run={run} interval={interval} keyframes=64", accel, seed)
    lines = re.findall(r"(?m)^(?:exec|memfd|shared|ptrace|traps|addresses|vdso|machine): .*: (?:yes|NO)$", out)
    bad = [l for l in lines if l.endswith("NO")]
    for l in bad:
        print(f"  [{name}] {l}")
    check(len(lines) == CHECKS and not bad and "loaders: done" in out,
          f"{name}: {len(lines) - len(bad)} of {CHECKS} checks hold, as on Linux")
    tg.show(name, out, r"selftest: (verify rc|first divergence)")
    check(re.search(r"selftest: verify rc=0: [0-9]+ epochs replayed, 0 diverged", out) is not None,
          f"{name}: every retained epoch replays byte-exact")


def gate_pie():
    """The same, position-independent: the program moves too."""
    with tempfile.TemporaryDirectory() as d:
        elf = os.path.join(d, "pie")
        subprocess.run([os.environ.get("MUSL_CC", "musl-gcc"), "-march=x86-64", "-static-pie", "-fPIE", "-O2", "-o", elf,
                        os.path.join(ROOT, "user", "linux", "loaders.c")], check=True)
        seed = tg.seed_image([(elf, "/bin/pie")])
    try:
        gate_run("pie", [], 20, "/bin/pie", seed)
    finally:
        os.unlink(seed)


SIGNALS = """
#include <signal.h>
#include <stdio.h>
static void on(int s) { (void)s; }
int main(void) {
    signal(SIGUSR1, on);
    for (int i = 0; i < 3000; i++) {
        long r = 39;                                    /* getpid, then kill, with every XMM register zero */
        __asm__ volatile("syscall; mov %%rax, %%rdi; mov $10, %%esi; mov $62, %%eax;"
                         "pxor %%xmm0, %%xmm0; pxor %%xmm1, %%xmm1; pxor %%xmm2, %%xmm2; pxor %%xmm3, %%xmm3;"
                         "pxor %%xmm4, %%xmm4; pxor %%xmm5, %%xmm5; pxor %%xmm6, %%xmm6; pxor %%xmm7, %%xmm7;"
                         "pxor %%xmm8, %%xmm8; pxor %%xmm9, %%xmm9; pxor %%xmm10, %%xmm10; pxor %%xmm11, %%xmm11;"
                         "pxor %%xmm12, %%xmm12; pxor %%xmm13, %%xmm13; pxor %%xmm14, %%xmm14; pxor %%xmm15, %%xmm15;"
                         "syscall" : "+a"(r) : : "rcx", "r11", "rdi", "rsi", "memory", "xmm0", "xmm1", "xmm2", "xmm3",
                         "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    }
    puts("signals: done");
    return 0;
}
"""


def gate_signals():
    with tempfile.TemporaryDirectory() as d:
        elf = os.path.join(d, "signals")
        subprocess.run([os.environ.get("MUSL_CC", "musl-gcc"), "-march=x86-64", "-static", "-O2", "-x", "c", "-", "-o", elf],
                       input=SIGNALS, text=True, check=True)
        seed = tg.seed_image([(elf, "/bin/signals")])
    cpus = [("tcg", ["-cpu", ad.tcg_cpu()])]                # with XSAVE, which QEMU's default CPU has not
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        cpus.append(("kvm", ["-enable-kvm", "-cpu", "host"]))
    try:
        for name, accel in cpus:
            out = ad.boot("run=/bin/signals interval=2 keyframes=64 sabotage=xinuse", accel, seed)
            tg.show(f"signals, {name}", out, r"selftest: (verify rc|first divergence)")
            check("signals: done" in out and "(XSAVE)" in out, f"signals, {name}: they arrive, on a CPU with XSAVE")
            check(re.search(r"selftest: verify rc=0: [0-9]+ epochs replayed, 0 diverged", out) is not None,
                  f"signals, {name}: the frames are the same whatever the CPU says was in use")
    finally:
        os.unlink(seed)


def gate_shared():
    syms = tg.symbols(os.path.join(ROOT, "build", "user", "musl_loaders.elf"))
    m = tg.Machine(None, "run=musl_loaders interval=2000 keyframes=64")
    try:
        mcp = tg.Mcp(m.mcp_port)
        page = field(mcp.tool("read_memory", pid=1, addr=syms["g_talk"][0], len=8), "u64")
        check(field(mcp.tool("read_memory", pid=1, addr=page + 4, len=4), "u32") == 42 or
              "bytes=2a000000" in mcp.tool("read_memory", pid=1, addr=page + 4, len=4), "shared: the answer is there")
        hit = mcp.tool("watch_last_write", pid=1, addr=page + 4, len=4)
        lo, size = syms["answer"]
        check(lo <= (field(hit, "rip") or 0) < lo + size and field(hit, "pid") not in (None, 1),
              "shared: the parent's memory is traced to the child's store")
        mcp.close()
    finally:
        m.close()


def main():
    for interval in (5, 20):
        gate_run(f"tcg, {interval} ms", [], interval)
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        for interval in (3, 20):
            gate_run(f"kvm, {interval} ms", ["-enable-kvm", "-cpu", "host"], interval)
    else:
        print("[skip] /dev/kvm is not usable", flush=True)
    gate_pie()
    gate_signals()
    gate_shared()
    if tg.FAILS:
        print(f"FAILED: {tg.FAILS} check(s)")
        return 1
    print("PASSED: programs run programs they made, share memory, and trace each other, and it all replays")
    return 0


if __name__ == "__main__":
    sys.exit(main())
