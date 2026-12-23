# Overhead: recording, keyframes, replay, rewind (#255)

How much recording costs, and how fast a recording can be navigated. The
numbers come from `scripts/bench/overhead.py`. CI runs it under TCG and KVM
on every push to main and keeps the tables as the `overhead` artifact. It is
not a gate.

## How it is measured

Each workload boots twice with the `bench` kernel option:

- once with `norecord`, which turns off keyframes, journals, and preemption
  points. Inputs are still read through the kernel and the user `rdtsc` trap
  stays, so this is Laplace without recording, not Linux.
- once recording, with the default cadence of a keyframe every 100 ms and 64
  keyframes retained, so the window holds the whole run.

After the run the kernel prints `bench:` lines. Times are the host's, from
the start of the first program, so boot is not counted. (The two tables of CI
and the TCG host are older: they used the guest's clock, which leaves out part of
what traps cost. SQLite's baseline reads about a third longer in host time.) Run times are
the fastest of three boots, because QEMU on a shared host is noisy. The
navigation columns come from one recording.

| Column | Meaning |
|--------|---------|
| run | the baseline run time, without recording |
| recorded | the run time while recording, and its ratio to the baseline |
| keyframes | keyframes taken, and keyframe page bytes written per second of the recorded run |
| other disk | everything else the store wrote: journals, input payloads, metadata |
| verify | re-executing every retained epoch and comparing it byte for byte |
| replay | re-executing every retained epoch without the comparisons, as a multiple of the recorded run |
| rewind | restoring the oldest keyframe (MCP `rewind_to`) |
| rstepi | `reverse-stepi` from the end of the recording: mean and worst of 10 |

The store is a RAM disk, so the disk columns measure what the recording
writes, not a disk's speed.

## Workloads

- **hello**: `musl_hello`, a static musl hello world.
- **lua**: Lua 5.4 running `rootfs/scripts/gate.lua` (floats, tables, the
  collector, file I/O).
- **sqlite**: the SQLite 3.44 shell creating, filling (20000 rows), indexing,
  and querying a database file.
- **threads**: two pthreads making 300000 racy increments (`musl_threads race`).
- **cpu**: `user/linux/benchcpu.c`, a sieve with no system calls, 4 rounds.
- **alloc**: `user/linux/benchalloc.c`, 100000 malloc/free of mixed sizes,
  large ones from mmap, each block written.

## TCG

QEMU 8.2 TCG, `-m 512M`, on a 2.1 GHz Xeon development host (not a CI runner):

| workload | run ms | recorded ms | keyframes | other disk | verify ms | replay ms | rewind ms | rstepi ms |
|---|---|---|---|---|---|---|---|---|
| hello: hello world (musl) | 5.8 | 15.2 (2.61x) | 1, 2.6 MiB/s | 6.5 MiB/s | 12.2 (1 epochs, 0 diverged) | 0.8 (0.1x) | 0.7 | 2.0 / 8.7 |
| lua: Lua 5.4: the gate script | 207 | 247 (1.20x) | 3, 6.1 MiB/s | 637 KiB/s | 342 (3 epochs, 0 diverged) | 314 (1.3x) | 1.1 | 25.9 / 44.7 |
| sqlite: SQLite shell: 20000 rows, an index, queries | 589 | 663 (1.13x) | 6, 10.2 MiB/s | 370 KiB/s | 2202 (7 epochs, 0 diverged) | 2157 (3.3x) | 1.3 | 45.4 / 78.4 |
| threads: pthreads: 2 threads, 300000 racy increments | 21.0 | 30.7 (1.46x) | 1, 1.5 MiB/s | 3.3 MiB/s | 4017 (1 epochs, 0 diverged) | 4168 (135.9x) | 1.2 | 4569 / 8136 |
| cpu: compute-bound: a sieve, 4 rounds | 128 | 153 (1.19x) | 2, 3.6 MiB/s | 837 KiB/s | 44077 (2 epochs, 0 diverged) | 44122 (288.7x) | 2.3 | 41.4 / 72.7 |
| alloc: allocation-heavy: 100000 malloc/free | 746 | 1172 (1.57x) | 7, 44.1 MiB/s | 374 KiB/s | 2927 (9 epochs, 0 diverged) | 1424 (1.2x) | 1.6 | 116 / 198 |

## KVM

QEMU 10.2 with `-enable-kvm -cpu host` on a GitHub-hosted runner (Intel Xeon
6973P-C, no PMU exposed), measured by CI at commit d9e64f7:

| workload | run ms | recorded ms | keyframes | other disk | verify ms | replay ms | rewind ms | rstepi ms |
|---|---|---|---|---|---|---|---|---|
| hello: hello world (musl) | 3.2 | 3.3 (1.04x) | 1, 11.7 MiB/s | 29.8 MiB/s | 0.3 (1 epochs, 0 diverged) | 0.2 (0.1x) | 0.0 | 5.9 / 20.0 |
| lua: Lua 5.4: the gate script | 41.2 | 44.5 (1.08x) | 6, 32.3 MiB/s | 5.2 MiB/s | 1770 (6 epochs, 0 diverged) | 1749 (39.3x) | 0.1 | 6.3 / 12.0 |
| sqlite: SQLite shell: 20000 rows, an index, queries | 71.6 | 76.2 (1.06x) | 7, 46.7 MiB/s | 3.5 MiB/s | 88.1 (7 epochs, 0 diverged) | 85.1 (1.1x) | 0.1 | 22.9 / 41.4 |
| threads: pthreads: 2 threads, 300000 racy increments | 43.3 | 51.8 (1.20x) | 6, 2.2 MiB/s | 8.5 MiB/s | 3890 (7 epochs, 0 diverged) | 3847 (74.2x) | 0.1 | 3142 / 5666 |
| cpu: compute-bound: a sieve, 4 rounds | 56.7 | 58.9 (1.04x) | 6, 10.7 MiB/s | 3.9 MiB/s | 69097 (7 epochs, 0 diverged) | 69588 (1182.0x) | 0.1 | 25.5 / 45.8 |
| alloc: allocation-heavy: 100000 malloc/free | 141 | 187 (1.33x) | 11, 229.8 MiB/s | 2.1 MiB/s | 138 (11 epochs, 0 diverged) | 103 (0.6x) | 0.4 | 6.9 / 12.6 |

Recording costs less under KVM than under TCG (1.04 to 1.33x), and rewinding
is under a millisecond. Replaying a preempted hot loop costs more: every
breakpoint check is a #DB that KVM intercepts (a VM exit), so the cpu and
threads rows replay 74 to 1182 times slower than they ran, and Lua, whose
interpreter loop is preempted too, 39 times.

### With a branch counter

The same under KVM on a computer whose CPU gives the guest a PMU (Xeon W-1370,
QEMU 10.2.2, fastest of 5):

| workload | run ms | recorded ms | replay, as a multiple of the recorded run | before (#283, #284) |
|---|---|---|---|---|
| lua | 9.5 | 10.0 (1.05x) | 0.9x | 0.8x |
| sqlite | 46.0 | 48.3 (1.05x) | 0.9x | 1.0x |
| threads | 3.0 | 3.4 (1.14x) | 0.5x | 228x |
| cpu | 20.0 | 20.8 (1.04x) | 0.9x | 32x |
| alloc | 157 | 235 (1.50x) | 0.8x | 0.7x |

The kernel before had a counter in its code but did not recognize this CPU's
event. Using it costs an exit per kernel entry: timed from outside, runs are
0 to 5% longer than with that kernel.

### Finding a write in a long segment (#284)

`user/linux/corrupt.c`, over ten million instructions without a system call, on
the same computer (KVM). The store is 4.7 million instructions into its segment:

| | `watch_last_write` | then `reverse_stepi` |
|---|---|---|
| with an instruction counter | 0.08 s | 0.05 s |
| without (`nopmu`) | 13 s | 12 s |

Both land on the same instruction. Without a counter the segment is stepped one
instruction at a time to say where in it the store is. GitHub's runners expose no
counter, so CI checks the positions there and not the time.

## What the numbers say

- **Recording is affordable.** Real programs (Lua, SQLite) run 1.1 to 1.2x
  slower while recording under TCG. hello world pays a fixed cost: its first
  keyframe is most of its 15 ms. The allocation-heavy run is 1.6x slower: it
  dirties about 40 MiB/s of pages, and each keyframe copies and checksums them.
- **Keyframe checksums were the bottleneck.** Before this issue, every
  keyframe page was checksummed one bit at a time, about 40 instructions a
  byte. The allocation-heavy run then recorded 4x slower than the baseline
  (5.7 s against 1.4 s). `include/crc32_ieee.h` gives the same CRC32 eight
  bytes at a time.
- **Rewind is cheap**: restoring the oldest keyframe takes 1 to 3 ms.
- **Replaying a hot loop that was preempted is slow.** Replay finds a
  preemption point without a branch counter (#245). It traps on the point's
  instruction every time that instruction runs, from the previous kernel entry
  until the registers and memory match. For a loop that makes no system calls,
  that is one trap per iteration. Replay is then 136x (threads) to 290x (cpu)
  slower than the recorded run, and a `reverse-stepi` that has to replay such
  an epoch takes seconds. Programs that make system calls (Lua, SQLite, alloc)
  replay at 1.2 to 3.3x.
  - Under TCG each such check costs two traps (RF, plus a single step,
    because TCG applies RF to a whole translated block). Elsewhere RF alone
    is used, one trap per check.
  - A branch counter removes the cost (above). No CI machine has one.

## Keyframes at scale (#244)

`tests/qemu/scale_gate.sh`, QEMU 8.2 TCG, `-m 1G`: `musl_bigmem resident
256 300` fills 256 MiB (65536 pages), then rewrites a 64-page working set for
300 rounds, with a keyframe every 5 ms and 8 keyframes retained.

| | |
|---|---|
| keyframes taken | 719 (8 retained: the base keyframe that wrote the fill is evicted) |
| pages written by all keyframes | 82836, of which about 65600 are the fill |
| pages written per keyframe after the fill | about 24 (of 65536 resident) |
| pages kept in their slot instead of written | 31818354 |
| the newest keyframe | holds 65552 pages, wrote 0 |
| verify of the 8 retained epochs | 0 diverged, 2.3 s |

A keyframe's writeback follows the pages its epoch dirtied, not the resident
size, and the retained keyframes restore and replay without the one that
wrote most of their pages.

## What a power-safe commit costs (#281)

The tables above record to a RAM disk. On a real one, each keyframe waits for the
disk to have written it, twice per superblock, or a power cut could keep the
superblock and lose what it names. `musl_benchcpu 60` records 8 keyframes in
about a second (KVM; btrfs on an NVMe disk; a computer busy with other work;
fastest of 6, timed from outside):

| | before #281, no flush | now |
|---|---|---|
| QEMU passes flushes on (`cache=writeback`, the default) | 947 ms | 1496 ms |
| QEMU ignores them (`cache=unsafe`) | 1085 ms | 1117 ms |

So the flushes cost some 70 ms a keyframe on that disk, and the rest of the change
nothing that shows. The simulator records with `cache=unsafe`: its disks are
thrown away if the computer goes down.

## Searching for a bug of several faults (#292)

`tests/qemu/multiverse_gate.py`, KVM, Xeon W-1370. The planted bug: three nodes
with a lease, where a promise is written without fsync. It breaks the rule only
when a leader's messages are late, it falls silent, the others elect a new one,
and a voter loses its power at the right moment. Seeds not used while the search
was written, on a computer busy with other work:

| | searches that found it in 30 s | runs | CPU seconds for each find |
|---|---|---|---|
| branching from kept states | 40 of 40 | 7422 | 2.1 |
| schedules of 4 random faults, each restarted from RAM | 19 of 24 | 17065 | 12.0 |

That is 5.8 times faster, and more in truth, since the searches that gave up count
only for the time they had. On the gate's own seeds and an idle computer it was
5.5 to 7.7 times. The factor depends on what it is compared with: schedules of 8
faults find this bug sooner than schedules of 4, and branching was then only 2.6
times faster. Restarting by booting instead costs about 0.27 CPU seconds a run,
some 35 times what a restart from RAM does.

## Budgets

The first numbers set these budgets. A regression past one should be
explained:

- Recording overhead for lua and sqlite: at most 1.5x under TCG, 1.2x under
  KVM.
- Recording overhead for alloc: at most 2x under TCG, 1.5x under KVM.
- Rewind to the oldest keyframe: at most 10 ms (TCG), 1 ms (KVM).
- Replay of programs that make system calls (lua, sqlite, alloc): at most 5x
  the recorded run under TCG. Under KVM a preempted interpreter loop makes
  Lua's replay 39x; it has no KVM budget yet, like the hot loops.
- Hot-loop replay (threads, cpu) has no budget until a branch counter exists.
  These rows are tracked so an improvement shows.

Reproduce:

```bash
python3 scripts/bench/overhead.py                 # TCG, every workload
QEMU_ACCEL=kvm python3 scripts/bench/overhead.py  # KVM
python3 scripts/bench/overhead.py cpu --repeat 1  # one workload
```
