---
type: workflow
title: Reverse debugging with gdb
description: Attach stock gdb to a recorded Laplace machine and go backward from a failure to the instruction that caused it.
tags: [gdb, reverse-debugging, watchpoint, debugging]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:04:12.057Z
sources:
  - id: openwiki-source-c37e9220de244def80414586
    resource: repo://include/core/machine.h
  - id: openwiki-source-d3a21ac79546dd660cfe19bd
    resource: repo://include/gdbstub.h
  - id: openwiki-source-b23c5dc7d6b51ca3f1efacf6
    resource: repo://kernel/core/gdb_target.c
  - id: openwiki-source-aa878b2c703665c41bd16af8
    resource: repo://kernel/core/monitor.c
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-96ca1f2206b30cbd63078139
    resource: repo://tests/qemu/timetravel_e2e.py
  - id: openwiki-source-02bed37b956f5b3c23229473
    resource: repo://tools/laplace-run
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Reverse debugging with gdb

The Laplace kernel speaks gdb's remote protocol on its second serial port. Stock gdb attaches and
debugs the recording in both directions. This is not QEMU's own gdb server, which knows nothing of the
recording.

## A session

`make run` boots the demo, whose ring buffer has a bug, and puts gdb's port on `127.0.0.1:1235`. The
machine stops when the program's assertion fails.

```console
$ gdb build/user/heisenbug.elf
(gdb) set remotetimeout 120
(gdb) target remote :1235
(gdb) print g.batch_limit             # should be 48
$1 = 10724
(gdb) watch -l g.batch_limit
(gdb) reverse-continue
Old value = 10724
New value = 48
0x00000000400000ac in produce (...) at user/laplace/heisenbug.c:42
42          g.ring[slot] = payload;
(gdb) info registers rax              # slot 64 of a ring with 64
(gdb) monitor verify
byte-exact: 14 epochs re-executed from their keyframes
```

The general recipe: find the damaged value, watch it, and run backward. The watchpoint stops before the
store, with the old value still in memory. `tests/qemu/timetravel_e2e.py` runs this session in CI.

## What works

- `stepi`, `reverse-stepi`, `continue`, `reverse-continue`, and the source-level commands on top.
- Breakpoints and watchpoints are the CPU's debug registers, so there are four. They belong to the
  process selected when they were set, in all its threads. gdb takes some for itself when a program is
  dynamically linked.
- Every thread of every process is a gdb thread.
- gdb gets the program and its shared libraries from the machine, so `target remote :1235` needs no
  file argument.
- Registers include x87, SSE, AVX, `$fs_base`, and `$gs_base`.

`continue` at the end of the recording leaves history: the machine runs live and records on. Ctrl-C
stops it again.

## Monitor commands

| Command | What it does |
|---|---|
| `monitor where` | position, window, and why the machine stopped |
| `monitor window` | the retained recording |
| `monitor verify` | run every retained epoch again and compare checksums |
| `monitor stats` | recording and replay counters |
| `monitor goto E S [I]` | go to epoch E, step S, instruction I |

[Positions](../architecture/record-and-replay.md#steps-and-positions) are explained with the replay.

## Limits

- The past is read-only: writes to memory and registers are refused.
- `fork` and `exec` are not reported as gdb events. All threads appear in one inferior.
- A search over a preempted hot loop can take seconds or more without a branch counter. That is why
  the example raises `remotetimeout`.
- The port has no access control. It listens on loopback unless `GDB_HOST` says otherwise.

## Other ways in

To debug somebody else's recording, open a [bundle](bundles.md). An agent can do all this through the
[MCP server](../integrations/mcp-server.md).

## In the code

`kernel/gdbstub.c` parses packets and has no hardware in it, so `tests/test_gdbstub.c` runs on the
host. `kernel/core/gdb_target.c` connects it to the recording. `kernel/core/monitor.c` serves both
debug ports while the machine is stopped.
