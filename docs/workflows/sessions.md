---
type: workflow
title: One program in its own machine
description: Record a program of your computer without packing an image, let an agent do it in a workspace, and check whether a repair holds.
tags: [session, debugging, validation, receipt, sandbox]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:52:45.400Z
sources:
  - id: openwiki-source-0788b57aab255742ab83e257
    resource: repo://tools/laplace_mcp_host.py
  - id: openwiki-source-d86b889e84f3322a4e8af9ac
    resource: repo://tools/laplace_session.py
  - id: openwiki-source-99496ad40fe115daae1c0be5
    resource: repo://tools/laplace-check
  - id: openwiki-source-6f8286562a1b31cc1c51a955
    resource: repo://tools/laplace-mcp
  - id: openwiki-source-82bbcafd25c7cdad80f2550b
    resource: repo://tools/laplace-session
generated: { by: "claude-code", at: "2026-12-23T23:52:45.400Z" }
---

# One program in its own machine

`tools/laplace-session` takes an x86-64 Linux program of your computer, records it until it faults or
exits, and keeps the machine open for a debugger:

```console
$ export QEMU_ACCEL=kvm
$ tools/laplace-session --dir /tmp -- ./racy
{"schema": "laplace.session-v1", "stop": "signal: pid 1 got SIGABRT with no handler", "epoch": 1, "step": 75,
 "dir": "/tmp/laplace-session-x3k9", "mcp": "/tmp/laplace-session-x3k9/mcp.sock", "gdb": ".../gdb.sock", ...}
$ gdb -ex 'target remote /tmp/laplace-session-x3k9/gdb.sock'
$ claude mcp add racy -- tools/laplace-mcp --unix-socket /tmp/laplace-session-x3k9/mcp.sock
```

From there it is ordinary [reverse debugging](reverse-debugging.md).

- **Libraries** come from your computer. They are found in the program's ELF headers. The program is only
  read here, never started. `--file HERE:THERE` adds other files.
- **No ports.** gdb and MCP are Unix sockets, so any number of sessions run at once. The machine has no
  network card.
- **A program that never ends** needs `--stop-after N`: stop after N keyframes. Without it, the session
  gives up after `--timeout` seconds (default 300).
- `--schedule-seed S` makes the run a function of [a seed](schedule-seeds.md).
- Arguments cannot hold spaces, commas, or quotes.

SIGTERM or SIGINT ends the machine and removes the directory. If the session is killed, the machine ends
too, but the directory stays.

## For an agent that writes programs

`tools/laplace-mcp --workspace DIR` lets an agent build programs in `DIR` and record them with the tool
`open_program`:

```text
open_program {"path": "racy", "seeds": [1, 16]}
recorded racy with schedule seed 1: it failed (signal: pid 1 got SIGABRT with no handler)
```

With `seeds` it tries one schedule after another, at most 64, until one breaks the program. The other
tools then work on that recording. The next `open_program` replaces it.

The agent is not trusted with your computer. Paths lead only to files of `DIR`, links are not followed,
`load_bundle` opens only bundles in `DIR`, and the simulator's tools are off.

## Does the repair hold?

```sh
tools/laplace-check --seeds 1-4 -- ./racy; echo $?
```

This runs the program once per seed, replays each recording from a cold boot, and prints a receipt.

| Exit status | |
|---|---|
| 0 | every run is good |
| 1 | a run is not good: a fault, another exit status than 0, a deadlock, a timeout, or a replay that is not exact |
| 2 | the program could not be tried |

With `--stop-after N` a run is also good if the program still runs after N keyframes.

**A pass says that these schedules did not break the program, not that none does.** Include a seed that
broke it before the repair, and more. A repair changes the instructions, so the same seed switches
threads at other places.

## Receipts of a recording

The MCP tool `export_replay_receipt` replays every retained epoch and returns JSON for a validator: why
and where the machine stopped, a hash of the registers, and `epochs_checked` and `epochs_diverged`. If
anything diverged, the recording proves nothing. A receipt is not signed. Trust it as much as the
computer that made it.

## In the code

`tools/laplace_session.py` builds and runs the machine for all three. Tests: `tests/test_session.py`
without QEMU, `tests/qemu/session_gate.py` with it.
