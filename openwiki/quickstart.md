---
type: quickstart
title: Laplace quickstart
description: What Laplace is, how to build it and debug a recorded run backward, and which page answers which question.
tags: [quickstart, overview, navigation]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:52:45.400Z
sources:
  - id: openwiki-source-521f654a4e07f7e044fb2d0b
    resource: repo://include/core/kio.h
  - id: openwiki-source-c37e9220de244def80414586
    resource: repo://include/core/machine.h
  - id: openwiki-source-2311cb9f121c5d46f35f1d23
    resource: repo://include/core/timetravel.h
  - id: openwiki-source-39579f74aa8406c9c0c41833
    resource: repo://kernel/core/main.c
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-82bbcafd25c7cdad80f2550b
    resource: repo://tools/laplace-session
generated: { by: "claude-code", at: "2026-12-23T23:52:45.400Z" }
---

# Laplace quickstart

Laplace is a small x86-64 kernel that records everything the programs on it do. Any past instruction
can be reached again, exactly as it was. You run a Linux program in it under QEMU, and when the program
fails, you debug backward from the failure to its cause.

## Build and run

You need `gcc`, `nasm`, `make`, `python3`, a musl compiler (`musl-gcc`), QEMU for x86-64, and `gdb`.

```sh
make                   # the kernel, the user programs, the seed image
make selftest          # record, replay, compare
make run               # the demo, with gdb on :1235 and MCP on :1236
```

`make run` starts a program with a rare bug and stops when it fails. Continue with
[reverse debugging](workflows/reverse-debugging.md).

To record your own program:

```sh
QEMU_ACCEL=kvm tools/laplace-session -- ./server
```

It records the program until it fails or exits, and prints where gdb can attach. See
[one program in its own machine](workflows/sessions.md).

## The idea in four sentences

1. Programs switch only at kernel entries, and every outside input goes through the kernel, which
   writes it to a journal.
2. From time to time the kernel saves a keyframe: the whole machine.
3. To go back, it restores a keyframe and runs the programs again with the journaled inputs.
4. Checksums taken while recording prove that the replay is byte-exact.

## Which page to read

| You want to | Read |
|---|---|
| find the store that corrupted a value | [Reverse debugging](workflows/reverse-debugging.md) |
| record a program of your computer, or check a repair | [Sessions](workflows/sessions.md) |
| let an agent debug | [MCP server](integrations/mcp-server.md) |
| send a recording to somebody | [Bundles](workflows/bundles.md) |
| find a race between threads | [Schedule seeds](workflows/schedule-seeds.md) |
| find crashes with generated inputs | [Fuzzing](workflows/fuzzing.md) |
| test a distributed program under faults | [Cluster simulation](workflows/cluster-simulation.md) |
| know why a replay is exact, or change that code | [Record and replay](architecture/record-and-replay.md) |
| change what is stored, or how | [Keyframes and storage](architecture/keyframes-and-storage.md) |
| add a system call, or know what is missing | [Linux programs](architecture/linux-programs.md) |
| pick a CPU, an accelerator, a disk, a kernel option | [Platforms](operations/platforms.md) |
| make a release, build the images, sweep every night | [Releases and sweeps](operations/releases-and-sweeps.md) |
| run the tests, or see what recording costs | [Gates and CI](testing/gates-and-ci.md) |

## Where things are

| Directory | |
|---|---|
| `kernel/core/` | the machine: entries, processes, memory, time travel, devices |
| `kernel/`, `include/` | parts without hardware in them, tested on the host |
| `user/` | demo and test programs |
| `tools/` | what you run on the host |
| `aether/` | the cluster simulator's host side |
| `tests/` | host tests (`*.c`, `*.py`) and booted gates (`qemu/`) |

## Before you change something

- Anything a program can observe must come from the machine's state or from the journal.
- New kernel state must be in the keyframe.
- Run `make selftest` after every kernel change. A replay that is not exact fails it.
