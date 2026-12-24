# Laplace

> *"An intellect which at a certain moment would know all forces that set nature
> in motion, and all positions of all items of which nature is composed... for
> such an intellect nothing would be uncertain, and the future just like the
> past would be present before its eyes."*
> Pierre-Simon Laplace, *A Philosophical Essay on Probabilities* (1814)

**Laplace is a time-traveling debugger built as an operating system: the kernel journals every nondeterministic input as it runs, so any past moment of the whole machine (every process and the schedule between them) can be reconstructed exactly, on demand.** You drive it from stock gdb (`reverse-stepi`, `reverse-continue`, watchpoints) or from an AI agent over MCP (`watch_last_write`, `rewind_to`, `verify_replay`), both served by the kernel while the machine is stopped.

[![CI](https://github.com/KrasForge/Laplace/actions/workflows/laplace.yml/badge.svg)](https://github.com/KrasForge/Laplace/actions/workflows/laplace.yml)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Release](https://img.shields.io/badge/release-v0.1.0-informational)](#quick-start)
[![Arch](https://img.shields.io/badge/arch-x86__64-lightgrey)](docs/operations/platforms.md)

[See It](#see-it) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Verification](#capabilities--verification) · [Benchmarks](#benchmarks) · [Limits](#limits--non-goals) · [Docs](docs/quickstart.md)

---

## See It

A planted heisenbug (`user/laplace/heisenbug.c`): an off-by-one ring write that
fires only when preemption, the clock, and a random payload line up. Laplace
records the machine until the program's assertion stops it. Then an agent asks,
over MCP, who clobbered the value, and gets the exact instruction:

```text
[run ] break: pid 1 asserted (code bad) at epoch 14, step 1689
  mcp> read_memory(pid=1, addr=0x40001100, len=4)
       pid=1 addr=0x40001100 len=4 bytes=e4290000 u32=10724       # should be 48
  mcp> watch_last_write(pid=1, addr=0x40001100, len=4)
       last write at epoch=14 offset=1616 insn=26 pid=1 rip=0x400000b3
  mcp> get_registers(pid=1)
       pid=1 rax=0x40 ...                                            # slot 64 of a 64-slot ring
  mcp> reverse_stepi()
       now at epoch=14 offset=1616 insn=25 pid=1 rip=0x400000ac     # the store itself
  mcp> read_memory(pid=1, addr=0x40001100, len=4)
       pid=1 addr=0x40001100 len=4 bytes=30000000 u32=48
  mcp> verify_replay()
       byte-exact: epochs_checked=14 epochs_diverged=0
```

Stock gdb, attached to the same stopped machine:

```text
(gdb) watch -l g.batch_limit
(gdb) reverse-continue
Thread 1 hit Hardware watchpoint 1: -location g.batch_limit
Old value = 10724
New value = 48
0x00000000400000ac in produce (payload=payload@entry=10724, burst=burst@entry=1) at user/laplace/heisenbug.c:42
42	    g.ring[slot] = payload;
```

*Each past moment is rebuilt by restoring a keyframe from the disk and
re-executing the recorded processes; `verify_replay` re-executes every retained
epoch and compares checksums of all memory, registers, the process table, and
the scheduler against the live recording. The session is
[`tests/qemu/timetravel_e2e.py`](tests/qemu/timetravel_e2e.py), run by CI on
every push; `tools/record-cast` records it for asciinema.*

<details>
<summary>Contents</summary>

- [Why This Exists](#why-this-exists)
- [Quick Start](#quick-start)
- [Architecture](#architecture)
- [Capabilities & Verification](#capabilities--verification)
- [Benchmarks](#benchmarks)
- [Limits & Non-Goals](#limits--non-goals)
- [Testing](#testing)
- [Project Structure](#project-structure)
- [Roadmap](#roadmap)
- [Documentation, References & License](#documentation-references--license)

</details>

---

## Why This Exists

Heisenbugs die on the operating table: rerun the program and the schedule
shifts, the timer reads change, the entropy differs, and the crash is gone.
Existing record/replay debuggers either record one process tree from the
outside or a whole virtual machine from underneath. Laplace moves the recorder
inside the OS: time travel is a kernel service that owns its keyframes, its
input journal, its replay, and a divergence detector that checksums the whole
machine at every epoch boundary on both runs. The interleaving cannot escape,
because it is part of the recording. The trade-off: the programs must run on
Laplace's kernel (unmodified Linux x86-64 binaries do), on one CPU.

| Approach / Tool | Core Mechanism | Strength | Where Laplace Differs |
| :--- | :--- | :--- | :--- |
| **rr** | Records Linux processes from outside via ptrace and performance counters | Runs on a stock Linux host at low overhead | The unit of replay is the whole machine: every process, the scheduler, the filesystem, and the network frames, with byte-exact verification built in |
| **Emulator record/replay** (QEMU, Simics) | Records device and interrupt inputs beneath an unmodified guest | Any guest OS | Replay knows OS semantics: processes, threads, and system calls are first-class, and positions are `(epoch, step, instruction)`, not emulator ticks |
| **Laplace** | The kernel journals preemption, clock, entropy, console, and network inputs between whole-system keyframes | Reverse debugging from gdb or an MCP agent; recordings survive a reboot | Needs its own kernel; one CPU; QEMU (TCG/KVM) is the tested platform |

---

## Quick Start

### Prerequisites

- x86-64 Linux host with `qemu-system-x86_64` (QEMU 8+; TCG or KVM) and `gdb`
- To build from source: `gcc`, `make`, `nasm`, `musl-tools`, `python3`
- For `make iso`: `grub-pc-bin`, `xorriso`, `mtools`

```bash
# Ubuntu/Debian
sudo apt-get install -y gcc make nasm musl-tools qemu-system-x86 gdb python3
```

### Install / Run

From a [release](https://github.com/KrasForge/Laplace/releases) tarball (kernel,
GRUB ISO, a seed image with Lua, SQLite, and a dynamically linked program, the
user programs with symbols, and the tools; needs only QEMU and gdb):

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar xzf laplace-0.1.0-x86_64.tar.gz && cd laplace-0.1.0-x86_64
tools/laplace-run                                      # the heisenbug demo, recording to ./laplace-disk.img
gdb programs/heisenbug.elf -ex 'target remote :1235'   # once the machine stops
```

From source:

```bash
git clone https://github.com/KrasForge/Laplace.git && cd Laplace
make            # build/laplace.elf and build/user/*.elf
make selftest   # boot, record the heisenbug, verify the replay, exit
make run        # boot for real and attach gdb / MCP
```

### Primary Interfaces

`make run` boots QEMU with the console on stdio, gdb on `:1235` (COM2), MCP on
`:1236` (COM3), recording to `build/disk.img`, and guest port 8080 forwarded to
the host's `:8080`. When the machine stops (an assertion, a fault, the last
process exiting, or a debugger connecting) the kernel serves both ports:

```bash
# gdb, in both directions
gdb build/user/heisenbug.elf -ex 'set remotetimeout 120' -ex 'target remote :1235'
(gdb) reverse-stepi
(gdb) monitor where
(gdb) monitor verify

# MCP, for an agent
claude mcp add laplace -- /path/to/Laplace/tools/laplace-mcp --port 1236
```

`continue` (gdb) or `resume` (MCP) at the end of the recording runs the machine
live again, still recording. How-tos: [gdb reverse debugging](docs/workflows/reverse-debugging.md),
[driving time travel from MCP](docs/integrations/mcp-server.md).

Other workloads:

```bash
make run APPEND="run=musl_httpd"                                 # a web server on :8080
tools/laplace-run --disk lua.img 'run="/bin/lua /scripts/gate.lua"'
tools/laplace-run --disk test.img selftest exit                  # record, verify every epoch, exit 0 on success
```

<details>
<summary>All launcher flags, kernel options, and build targets</summary>

**`tools/laplace-run`** (`--help` for the full text)

| Option | Default | Description |
| :--- | :--- | :--- |
| `--disk FILE` | `laplace-disk.img` | the recording's disk (created, 1 GiB sparse, if missing) |
| `--seed FILE` | demo seed | the filesystem's seed image (`/bin/lua`, `/bin/sqlite3`, `/bin/hello_dyn`) |
| `--kvm` | off | run under KVM (`-enable-kvm -cpu host`) |
| `--cpu MODEL` | `max` | guest CPU under TCG; distribution builds for x86-64-v3 need BMI2 and AVX2 ([details](docs/operations/platforms.md#which-cpu-the-guest-needs)) |
| `--mem SIZE` | `512M` | guest memory |
| `--no-net` | off | no network card |
| `GDB_PORT` / `MCP_PORT` / `HTTP_PORT` | `1235` / `1236` / `8080` | host ports (environment variables) |

**Kernel command line** (`make run APPEND="..."`, or trailing arguments to `laplace-run`)

| Option | Default | Description |
| :--- | :--- | :--- |
| `run=a,b,c` | `heisenbug,noise,noise` | programs to start on a cold boot, with arguments: an embedded name (`heisenbug`, `noise`, `counter`, `hello`, `musl_hello`, ...) or a module path from `-initrd`, e.g. `run="/args.elf one two",noise` |
| `root=PATH` | first cpio module | the filesystem's seed image (`make run` passes `rootfs/`) |
| `env="A=1 B=2"` | — | environment of every Linux program |
| `interval=N` | `100` | keyframe cadence in timer ticks (1 ms each) |
| `keyframes=N` | `16` | retained keyframes: the rewind horizon |
| `dirty=N` | `8192` | also take a keyframe once an epoch dirties N pages |
| `pool=N` | `64` | without an IDE/AHCI disk: the RAM disk's page pool in MiB |
| `fresh` | off | ignore a recording on the disk and cold-boot |
| `stop_after=N` | — | stop for the debugger after N keyframes |
| `noaslr` | off | load programs at the same addresses every run |
| `bench` / `bench=run` | off | print run cost and verify/replay/rewind/reverse-stepi times ([benchmarks](docs/testing/gates-and-ci.md)) |
| `norecord` | off | run without recording (the benchmarks' baseline) |
| `sabotage=clock` / `sabotage=entropy` | off | test hook: perturb every replayed clock read or random payload; `selftest` must report divergence |
| `sabotage=drs` | off | test hook: now and then the breakpoint addresses are gone at once, so a replay passes one; it must notice and replay again |
| `sabotage=drs-check` | off | test hook: every breakpoint is lost while the self-test tries for the first time whether it notices a damaged replay; it must check again |
| `sabotage=dr6` | off | test hook: at every 97th debug trap DR6 is empty and the breakpoint addresses are gone, as KVM inside another hypervisor sometimes leaves them; positions and replays must stay right |

**Make targets**

| Target | Description |
| :--- | :--- |
| `make` | kernel, user programs, and the seed image |
| `make run` | boot in QEMU with gdb and MCP ports and a disk |
| `make selftest` | in-kernel verification; exits QEMU with the result |
| `make test` | `selftest` plus every in-QEMU end-to-end gate |
| `make iso` | GRUB rescue ISO for BIOS machines (`boot/laplace.iso` in a release) |
| `make dist` / `make dist-test` | build the release tarball / boot it unpacked elsewhere |

</details>

---

## Architecture

```mermaid
flowchart LR
    subgraph Machine["Laplace kernel (kernel/core/)"]
        P["Processes<br/>Laplace int 0x80 + Linux syscall ABI"] -->|kernel entry = one step| R["Recorder<br/>preemption · clock · entropy<br/>console · network frames"]
        R --> J[("Journal per keyframe<br/>CRC-protected")]
        CK["Checkpoint<br/>COW marking, incremental"] --> K[("Keyframe ring<br/>page pool on IDE/AHCI")]
        K --> RP["Replay engine<br/>restore + re-execute"]
        J --> RP
        RP --> D["Divergence detector<br/>whole-machine checksum per epoch"]
        RP --> N["Navigation<br/>rewind · reverse step · reverse break · watch_last_write"]
    end
    N --> G["gdbstub (COM2)"] --> GDB["stock gdb"]
    N --> M["MCP server (COM3)"] --> B["tools/laplace-mcp"] --> A["AI agent"]
```

* **Kernel as a deterministic step machine:** the kernel runs with interrupts
  disabled, so each kernel entry is an atomic, deterministic step. One CPU,
  round-robin scheduler, per-process 4-level page tables, ring-3 processes
  speaking either Laplace's `int 0x80` or the Linux `syscall` ABI.
* **Keyframes + journal, like film:** a whole-system keyframe every interval
  (100 ms by default) and, between keyframes, a journal of every input a program
  can observe. A timer interrupt in user code is journaled by the program's state
  at that instruction (registers, extended state, dirtied pages), and replay finds
  it again with a hardware breakpoint. User `rdtsc`/`rdtscp` are trapped and
  journaled; `cpuid` is answered from a recorded table where the CPU supports
  CPUID faulting.
* **Positions are `(epoch, step, instruction)`:** restore the nearest keyframe,
  re-execute with the journaled inputs, then single-step the last segment with
  the trap flag. Breakpoints and watchpoints use the CPU's debug registers during
  replay.
* **Verification is built in:** every epoch boundary is checksummed on the live
  run and on every replay (memory, registers, x87/SSE/AVX state, process table,
  scheduler). A divergence names the instruction that caused it.
* **Orthogonal persistence is the substrate:** a checkpoint marks every writable
  page copy-on-write; the first write preserves the pre-checkpoint image, and the
  keyframe is written at a later kernel entry. Keyframes are incremental
  (reference-counted page pool), double-buffered with a superblock flip as the
  commit point, CRC-checked, and the boot path resumes from the newest valid
  one. The same keyframes that make power cuts harmless are the ones time travel
  rewinds to.

A program does nothing special to be durable:

```c
/* user/laplace/counter.c: the entire persistence "logic" */
static uint64_t counter;
for (;;) { counter++; if (counter % 20000 == 0) print(counter); sys_yield(); }
```

`scripts/test/qemu_persistence_demo.sh` kills QEMU with SIGKILL four times; each
boot resumes from the newest durable keyframe and loses at most about one
keyframe interval of work.

Design notes: [record and replay](docs/architecture/record-and-replay.md),
[keyframes and storage](docs/architecture/keyframes-and-storage.md),
[platforms](docs/operations/platforms.md).

---

## Capabilities & Verification

Everything below runs in the booted kernel and is exercised in CI
([`.github/workflows/laplace.yml`](.github/workflows/laplace.yml)).

* **Real programs, backward:** hello world, Lua 5.4, the SQLite 3.44 shell, a
  config-decrypting beacon, and a pthreads race are each recorded to their end,
  verified byte-exact, caught when replay is sabotaged, and debugged backward
  over MCP and stock gdb.
* **Unmodified Linux binaries:** static musl, static-PIE, and dynamically linked
  programs (musl's `ld-musl` and a distribution's glibc `ld-linux`), Go programs,
  and UPX-packed executables, with files, processes, threads, signals, pipes,
  sockets, `ptrace`, `/proc`, a vDSO, and randomized addresses.
* **Whole-machine determinism:** preemption at any instruction, raw
  `rdtsc`/`rdtscp`/`cpuid`, x87/SSE/AVX state, console input, and received
  network frames all replay byte-exact; a perturbed replay is caught and the
  divergent instruction named.
* **Debugger front ends:** gdb with registers (x87, SSE, AVX, `fs_base`), memory,
  every thread of every process, shared libraries, hardware breakpoints and
  watchpoints in both directions; MCP with 13 tools of the kernel and 10 of the host, including
  `watch_last_write` across processes sharing memory.
* **Durable recordings:** keyframes and journals on an IDE or AHCI disk survive
  power cuts; 256 MiB resident records at about 24 pages per keyframe.
* **Anti-debug transparency:** programs that probe for a debugger by timing,
  `cpuid`, `ptrace`, or `/proc` see what they see on Linux without one.
* **Platforms:** QEMU TCG and KVM (`-enable-kvm -cpu host`).

<details>
<summary>Full verification matrix</summary>

| Capability | Verified By | Notes |
| :--- | :--- | :--- |
| Practical targets: hello world; Lua 5.4 running a script from the seed image; SQLite creating, filling, indexing, and querying a database; a program that decrypts a config, beacons over loopback, and zeroes it (traced from the zeros back to the decrypting store); a pthreads lost-update race | `tests/qemu/targets_gate.py`, `tests/qemu/threads_gate.sh` | Each is verified byte-exact, caught under `sabotage=clock` and `sabotage=entropy`, and debugged with `watch_last_write` and gdb `reverse-continue` |
| Multiboot boot (QEMU `-kernel`, GRUB ISO), long mode, paging, ring-3 processes, system calls | every QEMU job; `make iso` | |
| Recording: keyframes with deferred copy-on-write writeback, one journal per keyframe, on IDE or AHCI | `make selftest`, e2e, `LAPLACE_DISK=ahci qemu_persistence_demo.sh` | |
| KVM as under TCG: selftest, preemption, and e2e gates | CI KVM step | Boot log reports the PMU (none on hosted runners) |
| Replay to any `(epoch, step, instruction)` | e2e, `make selftest` | |
| Byte-exact verification of every retained epoch; perturbed replay caught | `make selftest`, `verify_replay`, `monitor verify` | |
| Raw `rdtsc`/`rdtscp`/`cpuid` replay exactly; divergence names the instruction | `tests/qemu/determinism_gate.sh` | |
| x87/SSE/AVX state survives preemption, is in every keyframe, and is verified | `tests/qemu/fpu_gate.sh`, `make selftest` | |
| Unmodified static Linux programs (musl); clock and random reads replay | `tests/qemu/linux_gate.sh` | |
| Dynamically linked programs: musl PIE via `ld-musl`; distribution `lua5.4` via glibc `ld-linux` with libc, libm, libreadline, libtinfo | `tests/qemu/dynamic_gate.py` | gdb lists shared libraries (`qXfer:libraries-svr4`, `qXfer:auxv`) and reverse-continues to `write` in libc |
| Programs loaded from Multiboot modules (static and static-PIE) with argv/envp; a recording refuses changed binaries | `tests/qemu/loader_gate.sh` | |
| malloc, `mmap`/`munmap`/`mprotect`/`mremap`, `brk`, demand-paged stack, at 512 MiB and 4 GiB | `tests/qemu/vm_gate.sh` | |
| Files: seed image plus a program's own files, in keyframes and checksums; a recording refuses another seed | `tests/qemu/files_gate.sh` | |
| Inputs of any size as one journaled record (10 MiB in one epoch); a replay whose input call differs stops and is reported | `tests/qemu/input_gate.sh` | |
| Processes: 50 children fork (COW), exec, exit, reaped; kill; rewinding between fork and exec shows both | `tests/qemu/proc_gate.sh` | |
| Anti-debug: timing `rdtsc`, `cpuid`, system calls, self-`ptrace`, `TracerPid`, hypervisor/CPU names; UPX-packed program via memfd, its wiped config traced to the decrypting code | `tests/qemu/antidebug_gate.py` | TCG and KVM |
| Loaders and protectors: self-exec from a deleted file and a memfd; shared memory and futexes; one process tracing another (`int3` nanomites, single steps, changed system calls); trap-flag and `int1` tricks; ASLR; vDSO; 38 checks that also hold on Linux | `tests/qemu/loaders_gate.py` | `watch_last_write` in one process lands on another's store |
| Go: goroutines, loopback connection, child process, wiped config, plain and UPX-packed | `tests/qemu/go_gate.py` | Config traced back to RC4's store |
| Threads: musl pthreads (mutexes, condvars, join); a racy counter loses the same updates on replay | `tests/qemu/threads_gate.sh` | `watch_last_write` traces the lost update to the other thread |
| Networking: HTTP server (epoll, accept4) on e1000 serving the host (sequential, 4 concurrent, 64 KiB); replays with the link down; loopback TCP/UDP | `tests/qemu/net_gate.py` | Received frames are journaled |
| Console input and pipes: Lua REPL typed on COM1 replays with nothing attached; 300000 bytes through a pipeline via read/poll/select; EOF, EAGAIN, timeouts, EPIPE | `tests/qemu/console_gate.py` | |
| Preemption at any instruction without a counter: syscall-free loops, memory-only loops, `rep movsb` | `tests/qemu/preempt_gate.sh` | |
| Signals: SIGALRM at journaled points with FPU state in the frame; SIGSEGV recovery; masks, sigsuspend, sigaltstack; unhandled faults stop the machine with gdb at the faulting line | `tests/qemu/signal_gate.sh` | |
| Blocking: timer wakes at journaled steps; a 10 s idle adds no steps and replays without waiting | `tests/qemu/sleep_gate.sh` | |
| Incremental keyframes: 256 MiB resident at about 24 pages per keyframe; replay without the evicted base keyframe | `tests/qemu/scale_gate.sh` | |
| gdb: registers (x87, SSE, AVX, `fs_base`), memory, every thread, stepi/reverse-stepi, continue/reverse-continue, hardware breakpoints and watchpoints | e2e, `tests/qemu/threads_gate.sh` | |
| MCP: handshake, tools, stdio bridge | e2e, `tests/test_mcp.c` | |
| Resume live after debugging; recording continues | e2e | |
| Power cut and resume from the disk | `scripts/test/qemu_persistence_demo.sh` | IDE and AHCI |
| Recordings as one file: packed only when byte-exact, checked before use, opened by an agent | `tests/qemu/bundle_gate.py` | |
| Power cut in the middle of a commit | `tests/test_torn_commit.c`, `tests/qemu/torn_gate.py` | The keyframe before it stays replayable |
| C++, Rust, CPython, and JVM programs with threads | `tests/qemu/runtimes_gate.py` | Replayed again and again, 0 diverged; KVM |
| Seeded schedules: an ABA race found by seed | `tests/qemu/seed_gate.py` | |
| `watch_last_write` and gdb land on the same store | `tests/qemu/lastwrite_gate.py` | Under a second over 10 million instructions with a PMU |
| A native C++ parser fuzzed to a crash, a receipt, and the guilty store | `tests/qemu/fuzz_native_gate.py` | |
| Simulated clusters: same log each time, planted bugs found, 200 schedules without a violation | `tests/qemu/sim_gate.py` | KVM |
| Fault transcripts: 10,000 faults shrunk, survive a rebuild, from Logos, over MCP | `tests/qemu/transcript_gate.py` | KVM |
| Branching from kept states | `tests/qemu/multiverse_gate.py` | KVM |
| Overhead per workload under TCG and KVM | `scripts/bench/overhead.py` | CI artifact, not a gate |

</details>

---

### Fuzzing

A target calls `fuzz_snapshot()` once it is warm and `fuzz_done()` after each
test case. Iterations reset in RAM from the pinned keyframe: no disk sector is
written until one crashes, times out, or is kept, and that one is a recording
that replays from the disk. Every reset is checked against the pinned machine
and fails closed (`snapshot_reset_divergence`). See
[`docs/workflows/fuzzing.md`](docs/workflows/fuzzing.md) (#267).

### Simulated clusters

`tools/laplace-sim` runs several real programs as nodes on a simulated network,
disk, and clock, and breaks things from a seed. An hour of three nodes keeping a
lease takes about two seconds under KVM. What breaks a rule is shrunk to the few
faults that matter and kept with a recording that replays. See
[`docs/workflows/cluster-simulation.md`](docs/workflows/cluster-simulation.md) (#288 to #293), and for
races inside one program, [`docs/workflows/schedule-seeds.md`](docs/workflows/schedule-seeds.md)
(#283).

---

## Benchmarks

Measured via `scripts/bench/overhead.py` (each workload booted with `bench`,
once with `norecord` and once recording; run times are the fastest of three
boots). Under KVM: QEMU 10.2, `-enable-kvm -cpu host`, GitHub-hosted runner
(Intel Xeon 6973P-C, no PMU). Under TCG: QEMU 8.2, `-m 512M`, 2.1 GHz Xeon
development host.

| Workload | Baseline run | Recorded (KVM) | Recorded (TCG) | Rewind (KVM / TCG) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| hello world (musl) | 3.2 ms / 5.8 ms | 1.04x | 2.61x | 0.0 / 0.7 ms | TCG cost is mostly the first keyframe |
| Lua 5.4 gate script | 41.2 ms / 207 ms | 1.08x | 1.20x | 0.1 / 1.1 ms | |
| SQLite: 20000 rows, index, queries | 71.6 ms / 589 ms | 1.06x | 1.13x | 0.1 / 1.3 ms | |
| 2 pthreads, 300000 racy increments | 43.3 ms / 21.0 ms | 1.20x | 1.46x | 0.1 / 1.2 ms | Replay 74x / 136x the recorded run |
| Compute-bound sieve (no syscalls) | 56.7 ms / 128 ms | 1.04x | 1.19x | 0.1 / 2.3 ms | Replay 1182x / 289x the recorded run |
| 100000 malloc/free | 141 ms / 746 ms | 1.33x | 1.57x | 0.4 / 1.6 ms | Dirties ~40 MiB/s of pages under TCG |

Recording costs 1.04–1.33x under KVM and 1.1–1.6x for real programs under TCG;
rewinding takes milliseconds. Replaying a **preempted hot loop** is the expensive
case: without a branch counter, replay traps on the preemption point's
instruction every iteration (a VM exit per check under KVM).

Full methodology, verify/replay/reverse-stepi columns, and keyframes at scale:
[`docs/testing/gates-and-ci.md`](docs/testing/gates-and-ci.md).

---

## Limits & Non-Goals

* **One CPU:** replay is deterministic only for a single CPU. SMP-safe replay is
  on the roadmap.
* **Slow replay of preempted hot loops without a PMU:** where no exact branch
  counter exists (QEMU TCG, GitHub-hosted KVM runners), a preempted loop with no
  system calls replays at one or two traps per iteration, 100–300x the recorded
  run under TCG. With one, the counter path (#245) skips all but the last
  `PM_BRANCH_SKID` branches, and replays take about as long as the run did
  ([measured](docs/testing/gates-and-ci.md#with-a-branch-counter)); no CI machine has one.
* **Journaled inputs are a fixed set:** preemption, clock, entropy, console bytes
  on COM1, and received network frames. `rdrand`, `rdseed`, and `rdpid` cannot be
  trapped; they are hidden from `cpuid`, and a program that runs them anyway
  diverges (`verify` names the instruction, #241).
* **Recorded history is read-only** from the debuggers; you cannot edit the past
  and fork a new timeline.
* **Platforms:** only QEMU TCG and KVM are tested. No real machine has been
  booted; the console and debug channels need COM ports, and the only disks are
  IDE and AHCI (no NVMe).
* **Non-goal: a general-purpose OS.** Laplace's kernel exists to be recorded. The
  general-purpose scaffold of its earlier life as IKOS (GUI, USB, audio, daemons)
  never compiled into the bootable kernel and was removed (#233); everything in
  the tree is built or tested.

<details>
<summary>Detailed Linux ABI, network, and platform caveats</summary>

- **Linux interface:** startup, TLS, stdio to the console, the clocks,
  `getrandom`; memory (`brk`, `mmap`, `munmap`, `mprotect`, `mremap`, `madvise`,
  pages mapped on first touch, #239); files (#247) in a filesystem inside the
  machine seeded from a read-only cpio image (`rootfs/`, passed with `-initrd`)
  and checkpointed with it: `openat`, `read`/`write` and their `p`/`v` forms,
  `lseek`, `stat`/`statx`, `getdents64`, `mkdir`, `unlink`, `rename`, links,
  `ftruncate`, `fcntl`, `dup`, `getcwd`/`chdir`, private and shared file `mmap`,
  `memfd_create`, `eventfd`, `/dev/null`, `/dev/zero`, `/dev/urandom`; processes
  (#248): `fork`, `vfork`, `execve`/`execveat` (scripts included), `wait4`,
  `waitid`, `kill`, `ptrace`, zombies and orphans; threads (#251): `clone` for
  pthreads, `futex`, `gettid`, `tgkill`; signals (#250); console input, a tty,
  pipes, `poll`, `select` (#249; ppoll's and pselect6's signal masks are not
  applied); sockets (#253): `socket`, `bind`, `listen`, `accept4`, `connect`,
  `send`/`recv` and their `to`/`from`/`msg` forms, `shutdown`,
  `get`/`setsockopt`, `getsockname`/`getpeername`, `epoll`. Unimplemented calls
  return ENOSYS and are logged once.
- **Address layout:** programs load at random addresses as on Linux, recorded as
  part of the session; `noaslr` (or `personality(ADDR_NO_RANDOMIZE)`) fixes them.
  A vDSO like Linux 6.1's is provided; its clocks are journaled system calls.
- **Network stack (#253):** IPv4 only (10.0.2.15 on QEMU's user-mode network), no
  fragments, in-order TCP with no retransmission timer (the virtual link does not
  lose frames), no TIME_WAIT, AF_INET only (no AF_UNIX, so no `socketpair`).
  `EPOLLET` reports a file again once it was not ready in between, not for every
  new arrival.
- **`ptrace`:** no debug registers (they read as 0), no `PTRACE_LISTEN` or
  `PTRACE_SYSEMU`. `SIGSTOP` stops only a traced process. `/proc` and `/sys`
  have what programs commonly read, not everything (`kernel/core/procfs.c`).
  `clone` with `CLONE_VM|CLONE_VFORK` (`posix_spawn`, Go) gives the child a copy
  of memory, not the parent's.
- **Detectability:** a program looking for a debugger or recorder finds neither
  by timing, `ptrace`, or `/proc`, and `uname` and `cpuid` name no hypervisor. It
  can still notice: under TCG `cpuid` runs natively (no CPUID faulting) and says
  what QEMU's `-cpu` says. `make run`, `tools/laplace-run`, and
  `tools/qemu-tcg-max` present an ordinary AMD CPU; a plain `qemu-system-x86_64`
  does not, and the kernel warns at boot. Short loop-free code is timed by a
  model, so cache-timing code sees every load hit; a program reading the counter
  65536 times in a row sees it jump by milliseconds every 4096 reads, as if
  preempted.
- **Memory:** keyframes are incremental (#244), limited by the page pool (the
  disk's size, or `pool=` for the RAM disk).
- **Vector state:** x87, SSE, and AVX are saved and verified (#237); AVX-512 is
  not enabled in XCR0.
- **Guest CPU:** release Linux programs are built for x86-64-v3, so under KVM or
  on hardware they need a Haswell-or-later CPU
  ([details](docs/operations/platforms.md#which-cpu-the-guest-needs)).

</details>

---

## Testing

```bash
make selftest                         # in-kernel: record, verify every epoch, catch a perturbed replay
make test                             # selftest + every booted gate under tests/qemu/ + power-cut demos
python3 tests/qemu/timetravel_e2e.py  # boot, record, debug backward over MCP and gdb
bash scripts/test/qemu_persistence_demo.sh   # pull the power, boot, resume
```

CI builds the kernel with `-Werror`, compiles and runs the host unit tests of
every time-travel and persistence module (`tests/test_*.c`), runs the headless
host harnesses (`scripts/test/*_demo.sh`), then boots QEMU for `make selftest`,
every gate under `tests/qemu/` (each including sabotage runs that must be
caught), the IDE and AHCI power-cut demos, and `make iso`. Under KVM it reruns
the self-test, preemption, and e2e gates. Pushes to main also produce the
overhead table.

---

## Project Structure

```text
Laplace/
├── kernel/core/      # the bootable kernel: boot, ISRs, mm, proc, scheduling and traps,
│                     #   timetravel (record/restore/replay/navigation), monitor, gdb target
├── kernel/*.c        # host-tested time-travel and persistence modules: checkpoint, keyframe
│                     #   and journal stores, replay, divergence, rewind/reverse/revbreak,
│                     #   gdbstub, MCP, memfs, page store, kernel-state format
├── include/          # headers (include/core/ for the kernel core)
├── user/laplace/     # Laplace-native recorded programs: heisenbug, noise, counter, hello
├── user/linux/       # unmodified Linux programs built with musl (probes, threads, HTTP, benchmarks)
├── rootfs/           # the machine filesystem's seed image (packed to build/rootfs.cpio)
├── tests/            # host unit tests; tests/qemu/ booted end-to-end gates; tests/release/
├── aether/           # the cluster simulator's host side: scenarios, oracles, shrinker, explorer
├── fuzz/             # libFuzzer-style C++ targets: harness, build script, an example
├── schemas/          # bundle, fuzz receipt, fault transcript
├── deploy/           # the nightly sweep
├── tools/            # laplace-run, -mcp, -gateway, -bundle, -seeds, -fuzz, -sim, qemu-tcg-max, record-cast, mkcpio
├── scripts/          # test/ harnesses and demos, build/ third-party gate programs, bench/ overhead
└── docs/         # the documentation: generated and updated with OpenWiki
```

---

## Roadmap

Running real programs unmodified is tracked in #235.

* [x] **Branch counter** (#245) — where the boot-time probe finds an exact one,
  recordings keep each preemption point's branch count and replays arm its
  breakpoint only near the point (`nopmu` turns it off). Still to do: a CI
  machine with a vPMU to measure it on.
* [ ] **Bare metal** (#236) — boot a physical machine, add NVMe and a debug
  channel that does not need COM ports.
* [ ] **SMP-safe deterministic replay** — record and replay more than one CPU.

Changes per version: [`CHANGELOG.md`](CHANGELOG.md).

---

## Documentation, References & License

* **Docs:** [`docs/quickstart.md`](docs/quickstart.md), a wiki kept with
  [OpenWiki](https://github.com/langchain-ai/openwiki): [record and replay](docs/architecture/record-and-replay.md),
  [keyframes and storage](docs/architecture/keyframes-and-storage.md),
  [platforms](docs/operations/platforms.md), [benchmarks](docs/testing/gates-and-ci.md),
  and how-tos for [gdb](docs/workflows/reverse-debugging.md) and
  [MCP](docs/integrations/mcp-server.md).
* **References / Lineage:** Laplace's demon (the namesake: a known state plus the
  forces acting on it determines every moment); record/replay debugging as in rr
  and QEMU/Simics; the orthogonal-persistence lineage of KeyKOS, EROS, Phantom OS,
  and IBM i's single-level store. Built with GCC, NASM, and QEMU.
* **License:** Licensed under the [MIT License](LICENSE).
