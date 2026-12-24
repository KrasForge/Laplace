---
type: architecture
title: Record and replay
description: How Laplace records a machine, finds any past instruction again, checks that a replay is byte-exact, and searches backward.
tags: [record-replay, determinism, preemption, verification, time-travel]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-521f654a4e07f7e044fb2d0b
    resource: repo://include/core/kio.h
  - id: openwiki-source-c37e9220de244def80414586
    resource: repo://include/core/machine.h
  - id: openwiki-source-8bae4f3697f9404814c3b260
    resource: repo://include/core/pmu.h
  - id: openwiki-source-e46516c3a4ad6ef67c0e7845
    resource: repo://include/iorec.h
  - id: openwiki-source-8d4bc795d797c37e7ecfe373
    resource: repo://include/pmatch.h
  - id: openwiki-source-a531b2aadc532722bd4784e7
    resource: repo://kernel/core/machine.c
  - id: openwiki-source-39579f74aa8406c9c0c41833
    resource: repo://kernel/core/main.c
  - id: openwiki-source-baa13e52e1f084f74b81ed5d
    resource: repo://kernel/core/timetravel.c
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Record and replay

Laplace records a whole machine from inside its kernel. It keeps a
[keyframe](keyframes-and-storage.md) from time to time and journals every input in between. To get to a
past moment, it restores the keyframe before it and runs the programs again with the recorded inputs.

```mermaid
flowchart LR
    P[Programs] -->|each kernel entry is a step| M[machine.c]
    M -->|inputs| J[(journal per epoch)]
    M -->|every interval| K[(keyframes)]
    K --> R[restore, then run again]
    J --> R
    R --> V[verify: compare checksums]
    R --> S[search: gdb and MCP]
```

## Steps and positions

Every kernel entry of a program is one step: a system call, a fault, or a preemption. A position is
`(epoch, step, insn)`:

- the epoch is the number of the keyframe it follows;
- `insn` 0 is the moment the entry has trapped and is not handled yet;
- `insn` 1 is right after it was handled, and `insn` k is k−1 user instructions later.

The part between two entries is called a segment.

## What is journaled

The kernel switches processes only at entries. Everything else that is not a function of memory and
registers goes into the input journal (`include/iorec.h`): clock reads, random bytes, calls answered
from outside, preemption points, console bytes, network frames, and faults a fuzzer injected.

While replaying, the live source never runs. The program must make the recorded call, at the recorded
step, with the same arguments. If it does not, the replay stops there and reports the `inputs`
component.

User `rdtsc` and `rdtscp` trap and are answered from the journal. User `cpuid` is answered from a
recorded table where the CPU can make it trap.

## Preemption at any instruction

A timer interrupt in user code becomes a step when the machine wants an entry there: another process
is ready and the slice is over, a deadline passed, a keyframe is due, or a debugger asked to stop.

No counter is needed to find that instruction again. The record describes it by state: registers, a
checksum of the vector state, and hashes of the pages written since the last such point. A replay sets
a hardware breakpoint at the recorded address and compares the state at every hit. The first match is
the point, or one with the same future.

This is slow for a hot loop, which traps once or twice per iteration. If the boot probe finds an exact
branch counter, the breakpoint is armed only shortly before the recorded count. See
[the measurements](../testing/gates-and-ci.md#with-a-branch-counter).

## Going somewhere

`tt_goto` restores the epoch's keyframe, loads its journal, and runs to the step. An instruction inside
a segment is reached by single-stepping, or with an exact instruction counter by running to shortly
before it and stepping the rest.

`tt_resume_live` replays to the end of the recording and records on from there. A stopped machine is
sealed first: the pending keyframe and the open journal are written, so the whole run can be replayed.

## Verification

At the end of every epoch the recorder journals checksums of user pages, registers, the process table,
the scheduler, and each kernel subsystem that has one. `tt_verify` runs every retained epoch again and
compares them. It reports the first component that differs.

The recorder also journals a rolling hash of the registers every few entries. The first one that
differs narrows the search, and the window is single-stepped to find an instruction that cannot be
recorded, such as `rdrand`.

`selftest` also damages replays on purpose, and fails if the damage is not noticed.

## Searching backward

Hardware breakpoints and watchpoints are armed only during searches and continues.

- `tt_reverse_continue` runs each epoch forward once, newest first, and takes the last hit.
- `tt_last_change` finds where up to 8 bytes last changed. It compares them after every store that hits
  the watchpoint, and at the start of every segment, which also sees what the kernel wrote.
- Watched memory that is shared is watched through its other mappings too.

[gdb](../workflows/reverse-debugging.md) and the [MCP server](../integrations/mcp-server.md) are two
front ends to these functions.

## Lost breakpoints under nested KVM

When KVM runs inside another hypervisor, some Intel CPUs now and then get an older copy of the debug
registers back (seen on Xeon 8573C and 6973P-C). A breakpoint is then at its old address, and a replay
runs past it. `kernel/core/machine.c` does three things about it:

1. It remembers what the registers should hold, and puts that back at debug traps, timer ticks, and
   page faults.
2. It forces an exit with `cpuid` after it sets them, on hosts that need it.
3. It counts losses. What failed after one is done again, up to 8 tries in all. A true divergence comes
   back every time.

`sabotage=drs` and `sabotage=dr6` cause such losses on purpose, for tests.

## Where to change what

| To change | Look at |
|---|---|
| what a step does | `handle_entry` and `dispatch` in `kernel/core/machine.c` |
| when keyframes are taken, navigation, searches | `kernel/core/timetravel.c` |
| how a new kind of input is journaled | `include/core/kio.h`, `include/iorec.h` |
| how a preemption point is matched | `include/pmatch.h`, `kernel/core/preempt.c` |

## Tests

`make selftest` checks all of this in the kernel. `tests/qemu/timetravel_e2e.py` does it over gdb and
MCP. `preempt_gate.sh`, `determinism_gate.sh`, `lastwrite_gate.py`, and `runtimes_gate.py` in
`tests/qemu/` go deeper.
