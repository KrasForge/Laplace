---
type: testing
title: Gates, CI, and what recording costs
description: Which tests exist, how to run the right ones, what CI does, and the measured cost of recording and replaying.
tags: [testing, ci, benchmarks, performance]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-5270927907b33187eeea5d33
    resource: repo://.github/workflows/laplace.yml
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-13a8e50daa86c36056d4d370
    resource: repo://scripts/bench/overhead.py
  - id: openwiki-source-1a004caa6b307cffc12e8407
    resource: repo://tests/qemu/lastwrite_gate.py
  - id: openwiki-source-feff914f6379979646a51b32
    resource: repo://tests/qemu/runtimes_gate.py
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Gates, CI, and what recording costs

## Three kinds of test

| Kind | Where | Needs |
|---|---|---|
| unit tests | `tests/*.c`, `tests/*.py` | gcc, python3; no QEMU |
| self-test | inside the kernel, `make selftest` | QEMU |
| gates | `tests/qemu/` | QEMU, some also gdb, musl, or a language runtime |

The code that decides formats and matching has no hardware in it, so it is tested on the host. A gate
boots the real kernel and checks one promise from outside.

## Which to run

1. Always: the unit tests of the files you changed. `.github/workflows/laplace.yml` has the compile
   line of each.
2. After any kernel change: `make selftest`.
3. Then the gates that match the change. Every wiki page names its own at the end.
4. Before a release: `make test`, which is the self-test and every gate.

Each gate runs alone, such as `python3 tests/qemu/seed_gate.py`. The environment controls it:

| Variable | |
|---|---|
| `QEMU_ACCEL=kvm` | use KVM |
| `QEMU=FILE` | another QEMU; `tools/qemu-tcg-max` for programs that need AVX2 |
| `TIMES=N` | replays per program in `runtimes_gate.py` (default 100) |
| `UPX_REQUIRED=1`, `GO_REQUIRED=1` | fail instead of skipping when the tool is missing |

**A gate skips what is not installed, and says so.** Read the output before you call it passed.

## CI

| Job | What |
|---|---|
| `unit-tests` | everything on the host; the others wait for it |
| `headless-demos` | short demos without a booted machine |
| `qemu` | self-test and gates under TCG, some again under KVM, ISO, release tarball |
| `simulator` | in three parts under KVM: bundles, debugger, clusters |
| `qemu8` | the parts that depend on QEMU's emulator, on QEMU 8.2 |
| `bench` | on pushes only; keeps the overhead table as an artifact, never fails on a number |

GitHub's machines are not alike: some are half as fast, and some have the
[nested KVM fault](../architecture/record-and-replay.md#lost-breakpoints-under-nested-kvm). If a gate
fails once, look at the CPU in the log before you call it flaky.

## Writing a gate

- Show that the check can fail. `sabotage=` options and planted bugs in `user/linux/` exist for that.
- Compare with exact output. `epochs_diverged=0` alone does not show that the program did its work.
- Name what was skipped.

## What recording costs

Measured with `scripts/bench/overhead.py`. *Recorded* is the run time compared with the same kernel
without recording. *Replay* is compared with the recorded run.

| Workload | TCG recorded | TCG replay | KVM recorded | KVM replay |
|---|---|---|---|---|
| Lua script | 1.20x | 1.3x | 1.08x | 39x |
| SQLite, 20000 rows | 1.13x | 3.3x | 1.06x | 1.1x |
| two racing threads | 1.46x | 136x | 1.20x | 74x |
| pure computation | 1.19x | 289x | 1.04x | 1182x |
| 100000 allocations | 1.57x | 1.2x | 1.33x | 0.6x |

TCG: QEMU 8.2 on a 2.1 GHz Xeon. KVM: QEMU 10.2 on a GitHub runner (Xeon 6973P-C). Neither had a
performance counter. Both recorded to a RAM disk. These tables are not renewed with every change; CI's
`overhead` artifact is current.

- Recording is cheap. Rewinding to the oldest keyframe took 0.4 ms or less under KVM and up to 2.3 ms
  under TCG.
- Replaying a loop that makes no system calls is slow without a counter, because a breakpoint in it is
  checked at every iteration.

### With a branch counter

The same under KVM on a Xeon W-1370, whose counter the guest can use:

| Workload | Recorded | Replay |
|---|---|---|
| Lua script | 1.05x | 0.9x |
| SQLite | 1.05x | 0.9x |
| two racing threads | 1.14x | 0.5x |
| pure computation | 1.04x | 0.9x |
| 100000 allocations | 1.50x | 0.8x |

On that computer, `watch_last_write` found a store 4.7 million instructions into a segment in 0.08 s.
With `nopmu` it took 13 s and found the same instruction.

### Power-safe commits

On a real disk each keyframe waits for flushes, some 70 ms on a btrfs NVMe disk. A longer `interval=`
means fewer of them.

### Searching for a bug of several faults

`tests/qemu/multiverse_gate.py` compares two ways to find a planted bug that needs four faults in order
(KVM, Xeon W-1370, 30 s per search). [Branching from kept
states](../workflows/cluster-simulation.md#searching-deeper) found it in 40 of 40 searches. Random
schedules found it in 19 of 24, at 5.8 times the CPU time per find. The factor depends on the
comparison: against schedules of eight faults it was 2.6.

### Budgets

Explain a change that goes past one of these:

| | TCG | KVM |
|---|---|---|
| recording Lua and SQLite | 1.5x | 1.2x |
| recording the allocations | 2x | 1.5x |
| rewind to the oldest keyframe | 10 ms | 1 ms |
| replay of Lua, SQLite, allocations | 5x | none |
