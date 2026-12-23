# One program in a machine of its own (how-to, #265, #266)

`tools/laplace-session` takes an x86-64 Linux program of the host, records it
until it faults or exits, and keeps the machine open for a debugger:

```
$ tools/laplace-session --dir /tmp -- ./racy
{"schema": "laplace.session-v1", "stop": "signal: pid 1 got SIGABRT with no handler", "epoch": 1, "step": 75,
 "dir": "/tmp/laplace-session-x3k9", "mcp": "/tmp/laplace-session-x3k9/mcp.sock", "gdb": ".../gdb.sock", ...}
$ claude mcp add racy -- tools/laplace-mcp --unix-socket /tmp/laplace-session-x3k9/mcp.sock
$ gdb -ex 'target remote /tmp/laplace-session-x3k9/gdb.sock'
```

- The program's libraries come from the host. It is read, not started: what it
  needs is taken from its ELF headers, because `ldd` can run the program.
- `--file HERE:THERE` adds a file, `--schedule-seed S` makes the run a function
  of a seed ([schedule-seeds.md](schedule-seeds.md)), `--beside noise,noise`
  runs programs of Laplace's own at the same time, and `--stop-after N` ends the
  recording of a program that never ends after N keyframes.
- There are no ports, so any number of sessions run at once. The machine has no
  network card.
- SIGTERM, SIGINT, or SIGHUP ends the machine and removes the directory, within
  200 ms. If the session itself is killed, the machine ends too, but the
  directory stays.

## An agent's workspace

`tools/laplace-mcp --workspace DIR` is for an agent that builds programs in `DIR`:

```
open_program {"path": "racy", "seeds": [1, 16]}
recorded racy with schedule seed 1: it failed (signal: pid 1 got SIGABRT with no handler)
```

With `seeds` the program runs under one schedule after another until one breaks
it. The other tools then work on that recording, and the next `open_program`
replaces it. The agent is not trusted with this computer: paths lead only to
files of `DIR`, links are not followed, `load_bundle` opens only bundles in
`DIR`, and the simulator's tools are off.

## Receipts

The MCP tool `export_replay_receipt` replays every retained epoch and returns

| Field | |
|-------|-|
| `stop_reason`, `pid`, `epoch`, `step`, `insn`, `rip` | Why the machine stopped, and where it is; as `where` says it |
| `registers_hash` | SHA-256 of what `get_registers` says of that thread |
| `epochs_checked`, `epochs_diverged` | Of the replay. Anything but 0 diverged means the recording proves nothing |
| `disk_superblock_crc` | The checksum of the newest keyframe's superblock. `null` when the server does not have the disk (`laplace-mcp --disk`) |

A receipt is not signed. It is worth as much as the computer it was made on.

## Checking a repair

```
$ tools/laplace-check --seeds 1-4 -- ./racy; echo $?
```

runs the program once per seed, replays each recording from a cold boot, and
prints a `laplace.check-receipt-v1` with the runs. It exits with 0 when every
run is good, 1 when one is not, and 2 when the program could not be tried. A run
is good when the last process exits with status 0, or, with `--stop-after N`,
when the program is still running after N keyframes.

A pass says that these schedules did not break the program, not that none does.
For a race, choose a seed that broke it before the repair, and more of them.
Repairing the program changes its instructions, so the same seed switches
threads at other places in it.

Tests: `tests/test_session.py` without QEMU, `tests/qemu/session_gate.py` with.
