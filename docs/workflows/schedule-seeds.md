---
type: workflow
title: Finding races with schedule seeds
description: Run a threaded program under many seeded schedules, find one that breaks it, and get the same failure every time.
tags: [concurrency, race, scheduling, determinism]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-195f6b6082538b18da41f801
    resource: repo://include/core/det.h
  - id: openwiki-source-39579f74aa8406c9c0c41833
    resource: repo://kernel/core/main.c
  - id: openwiki-source-02bed37b956f5b3c23229473
    resource: repo://tools/laplace-run
  - id: openwiki-source-e6d6e7391e69033f33696009
    resource: repo://tools/laplace-seeds
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Finding races with schedule seeds

A race fails once in a thousand runs because the timing differs each time. In a seeded run nothing is
left to chance: the thread switches, the clock, and random numbers are functions of one number. A seed
that fails, fails always, at the same instruction.

```sh
QEMU_ACCEL=kvm tools/laplace-seeds --run "musl_aba 300" --seeds 1-200
```

The search stops at the first seed that breaks the program, runs it a second time to confirm, and
prints the command that records it:

```sh
tools/laplace-run --kvm --schedule-seed 17 'run="musl_aba 300"'
```

From there it is ordinary [reverse debugging](reverse-debugging.md).

## Your own program

Put it into a seed image and pass that with `--seed-image FILE`. `tools/mkcpio.py` packs one.

## What counts as a failure

- The machine stops for any reason but the last process exiting: an abort, a fault, a fatal signal, a
  deadlock.
- The text of `--match` appears on the console.
- The run takes longer than `--timeout` seconds.

A wrong result that the program does not notice is no failure. Let it `abort()`, or print something
that `--match` finds.

## Useful options

| Option | |
|---|---|
| `--all` | go on after the first failure |
| `--jobs N` | machines at a time |
| `--quantum N` | the longest time between switches, in conditional branches (kernel default 20000) |
| `--json FILE` | the result of every seed |

A shorter quantum switches more often. That finds tighter races and runs more slowly.

## How it works

With `sched_seed=S` a thread runs for a seeded number of conditional branches and a few instructions
more, so a switch can fall on any instruction. With an exact branch counter most of that runs at full
speed. Without one, the kernel steps through it and counts branches itself. The schedule is the same.

`sim_seed=S` switches only at kernel entries and needs no counting. The
[cluster simulator](cluster-simulation.md) uses it.

The virtual clock moves by a fixed amount per entry and per branch. When every process waits, it jumps
to the next deadline, so sleeping costs no time.

The run is recorded like any other. Its replay does not use the seed.

## Limits

- Console input and the network card are not covered by the seed. `--schedule-seed` turns the network
  off.
- One CPU: bugs that need two cores at once, such as missing memory barriers, do not appear.
- A seed belongs to one build. After a rebuild the same number is another schedule.

## In the code

`kernel/core/det.c`, `include/core/det.h`, `tools/laplace-seeds`. `tests/qemu/seed_gate.py` finds an
ABA race in a lock-free stack (`user/linux/aba.c`).
