---
type: architecture
title: Running Linux programs
description: How the Laplace kernel boots, loads unmodified Linux x86-64 programs, and gives them memory, files, processes, signals, and a network that replay exactly.
tags: [kernel, linux-abi, processes, memory, filesystem, network]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:07:57.960Z
sources:
  - id: openwiki-source-1d9b0c1b240073ff6829623f
    resource: repo://include/core/files.h
  - id: openwiki-source-5c5756a2bc3716855f1594f5
    resource: repo://include/core/fpu.h
  - id: openwiki-source-22371d86d5e409008c9c9e51
    resource: repo://include/core/ksig.h
  - id: openwiki-source-f1b0ab682e604c99ba8c9ac5
    resource: repo://include/core/linux.h
  - id: openwiki-source-2db45fd853618a1053d64115
    resource: repo://include/core/net.h
  - id: openwiki-source-fc612b7abc84774dff8e917a
    resource: repo://include/core/pctl.h
  - id: openwiki-source-21ccad053026a94a45efdf04
    resource: repo://include/core/procfs.h
  - id: openwiki-source-10be3e9ee0d1f96aef59eee6
    resource: repo://include/core/ptrace.h
  - id: openwiki-source-b85d06ffade4598f895c3f44
    resource: repo://include/core/tty.h
  - id: openwiki-source-bc5f41f87b9988e869222f83
    resource: repo://include/core/vm.h
  - id: openwiki-source-cc36053ee985222cfa5422ab
    resource: repo://kernel/core/linux.c
  - id: openwiki-source-39579f74aa8406c9c0c41833
    resource: repo://kernel/core/main.c
  - id: openwiki-source-4cafadc5b53d95bb3a4e74cc
    resource: repo://kernel/core/net.c
generated: { by: "claude-code", at: "2026-12-24T00:07:57.960Z" }
---

# Running Linux programs

Laplace has its own kernel, built to be recorded. It runs unmodified Linux x86-64 binaries: static and
dynamically linked, musl and glibc, C, C++, Rust, Go, CPython, and the JVM. This page says how the
kernel does it and where it stops.

## Boot

`laplace_main` (`kernel/core/main.c`) is entered by a Multiboot loader, which is QEMU's `-kernel` or
GRUB. It reads the command line, sets up the CPU, memory, and clocks, opens the filesystem's seed
image, and picks the recording disk. Then it either resumes the recording on that disk or starts the
programs in `run=`.

## The rule behind every call

A Linux program enters the kernel with `syscall`, a Laplace program (`user/laplace/`) with `int 0x80`.
Both build the same trap frame, and each entry is one [step](record-and-replay.md).

**Whatever a call returns must be a function of the machine's state, or come from a journaled
source.** Clock reads go through `ktime_read`, random bytes through `kentropy_fill`, and other outside
input through `kio_input`. Keep to this when you add a call, or replays will diverge.

`linux_syscall` (`kernel/core/linux.c`) first offers a call to the files layer, then to processes, then
to signals, and handles the rest itself. An unknown call returns `ENOSYS` and is logged once.

## Memory

An address space is a sorted list of regions. Pages appear on first touch. Such a fault is not a step,
because it depends only on the program and on which pages are present, and keyframes record that.
Addresses are random as on Linux, and the randomness is recorded. `noaslr` turns it off.

`fork` shares frames until a write. That copy-on-write meets the keyframe's own in one fault path: the
keyframe's image is saved first, then the frame is copied.

## Files

The filesystem is in memory and inside the recording. It starts from a cpio seed image: the module
`root=` names, else the first cpio module. `rootfs/` is the default one. What programs change is kept
in keyframes, with its own divergence component. File times come from the last journaled wall-clock
read. `/proc` and `/sys` are text made from the machine's state (`kernel/core/procfs.c`).

## Processes, threads, and signals

- `fork`, `execve`, `wait4`, zombies, and orphans work as on Linux. Pids are deterministic.
- Threads are scheduling units of a group and share its memory and descriptors. `futex` waiters wake in
  table order, so wakeups replay.
- Signals are delivered only when a process is about to run after a kernel entry. Timer expiries are
  journaled.
- A fault with no handler stops the machine for the [debugger](../workflows/reverse-debugging.md)
  instead of killing the program.
- `ptrace` works between programs in the machine. Laplace's own debuggers are not tracers, so programs
  do not see them.

## Console and network

Bytes typed on COM1 and frames from the e1000 card are collected outside the machine. They enter it at
a kernel entry and are journaled with that step. A replay takes them from the journal and touches
neither device. What the stack transmits is suppressed in a replay.

The stack has one address, 10.0.2.15, with a gateway at 10.0.2.2, as in QEMU's user-mode network.

Without a card, connecting to another machine fails at once. Whether there was a card is part of the
recording, so a replay does not depend on the machine it runs on.

## CPU state

The kernel is built without x87 and vector instructions, so those registers always belong to the
process that ran last. They are saved when another process runs, without a trap, so recording and
replay see the same entries.

## What is not there

- One CPU.
- IPv4 only. TCP takes segments in order and has no retransmission timer. No `AF_UNIX`.
- AVX-512 is not offered.
- `ptrace` has no debug registers, `LISTEN`, `SYSEMU`, or seccomp.
- The signal masks of `ppoll` and `pselect6` are not applied.
- `rdrand`, `rdseed`, and `rdpid` cannot be trapped. See [platforms](../operations/platforms.md).

The README's "Limits & Non-Goals" has the longer list.

## Tests

`linux_gate.sh`, `loader_gate.sh`, `vm_gate.sh`, `files_gate.sh`, `proc_gate.sh`, `signal_gate.sh`,
`threads_gate.sh`, `console_gate.py`, `net_gate.py`, `dynamic_gate.py`, `loaders_gate.py`, and
`runtimes_gate.py` in `tests/qemu/` each cover one part.
