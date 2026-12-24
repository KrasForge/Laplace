# Changelog

## Unreleased

- `selftest` no longer reports `FAILED` when the hypervisor loses a breakpoint while
  a replay is damaged on purpose. Such a check is done again. Recordings and
  replays were right.

- Laplace as a Praxis remote worker (#272, `integrations/praxis/`): `laplace`
  (record), `laplace-fuzz` (budgeted campaigns, `worker.usage`) and
  `laplace-inspect` (a staged crash with MCP for a Techne subagent) executors
  behind Praxis's own worker node, with generation fencing, hard cancel, and
  crashes staged only after a cold-boot replay.

- Crash-consistency fuzzing of the machine's disk (#271): `tools/laplace-powercut`
  records the disk's writes and flushes through an NBD server, cuts the power at
  mutated points with the unflushed writes kept, lost, reordered, or torn, and
  boots each image with `check=PROG`, a checker that runs over the recovered
  machine's files while what it resumed is frozen. A violation is saved as a
  crash-consistency.v1 bundle with a standalone failing disk image.
  `sabotage=noflush` plants a missing barrier before a commit.

- Stock AFL++ and LibAFL fuzz targets inside Laplace over the fuzzing transport
  (#270): `tools/laplace-afl-proxy` (`make afl-proxy`), a fork-server proxy in
  the pattern of AFL++'s afl-proxy, and `tools/laplace-libafl`, a custom LibAFL
  executor with a structured fuzz-case.v1 mutator (payload, schedule, faults).
  Neither marks a crash verified: both save it to `raw_crashes/`, and a cold-boot
  replay (`tools/laplace-triage`) promotes it. New fixtures: a record parser
  (`musl_fuzztlv`) and a transfer race that needs bytes and a preemption together
  (`musl_fuzzrace`).
- A recording says whether its machine had a network card, and a replay keeps to
  that. A program that tried the network in a machine without one (every
  `laplace-session`) did not replay, and `laplace-check` failed it.
- `laplace-bundle open` and `verify` no longer give a bundle's kernel QEMU's
  default network: its card is connected to nothing. The MCP server's
  `load_bundle` does the same instead of leaving the card out, so recordings
  of programs that used the network open there too.
- gdb's `reverse-continue` to a breakpoint no longer fails, or stops at another
  hit than the last one, when the CPU's debug status still has what the trap
  before was for (a hypervisor's fault).
- A replay of a program that gets signals no longer diverges at times on some
  computers (6 in 100 runs of one test on AMD EPYC at GitHub). The signal frame
  held what the CPU said of its FPU registers being in use, which can change
  without a register changing. It now always says that all are.
- `watch_last_write`, and the searches of gdb's `continue` and
  `reverse-continue`, try again without the branch counter when a replay fails.
  On some computers (Xeon 6975P-C on GitHub) the counter does not lead a replay
  to the right place when a watchpoint is hit thousands of times, and the search
  ended with `watch failed`.

- `tools/laplace-session` records one program of the host in a machine of its
  own, with gdb and MCP on Unix sockets instead of ports, and leaves nothing
  behind (#265). `tools/laplace-mcp` takes `--unix-socket`.
- `tools/laplace-mcp --workspace DIR` lets an agent record the programs it
  builds in `DIR` (`open_program`).
- `export_replay_receipt` (MCP) gives the state of a recording as JSON (#266).
  `tools/laplace-check` runs a program under several schedule seeds and says
  whether it still fails.
- The stop text of a last process that ends with another status than 0 names it
  (`... and is exiting with status 3`).

- `tools/laplace-gateway` serves the machine's MCP port over HTTPS (Streamable
  HTTP, mutual TLS, bearer token) for agents on another machine; the serial
  port itself has no access control. `laplace-run` takes `GDB_HOST`.

- `tools/laplace-sim` simulates clusters (#288 to #293): real programs as nodes
  on a simulated network, disk, and virtual clock, with faults from a seed or a
  plan (`nodes`, `sim_seed=`). Sweeps judge what the nodes print by oracles;
  what breaks one is shrunk, tied to what the programs do, and kept as a
  `laplace.fault-transcript-v1` with a verified recording. `explore` branches from
  protocol states kept in RAM. Logos counterexamples run on the real programs.
  `nightly` sends findings to an S3 bucket and a webhook. Three MCP tools
  do the same for agents.
- `laplace.bundle-v1` (#281): a recording as one file, packed only when it
  replays byte-exact (`tools/laplace-bundle`). Superblocks have two copies, so a
  power cut inside a commit leaves the keyframe before it. **A disk recorded by
  an earlier version is not read.**
- Positions and replays stay right where a hypervisor sometimes brings back an
  older copy of the debug registers (KVM inside another one, seen on Xeon 8573C
  and 6973P-C): breakpoint addresses are put back, a
  replay that passed one runs again, and what a debug trap was for
  is worked out from the instruction when DR6 is empty. Before, steps went
  uncounted and a replay could run past a preemption point.
- `sched_seed=` makes a run a function of a seed, and `tools/laplace-seeds`
  searches for one that breaks a program (#283).
- Dynamically linked C++, Rust, CPython, and JVM programs record and replay
  (#282).
- `watch_last_write` and reverse execution use a counter of instructions where
  the CPU has one, and are much faster over long segments (#284).
- A replay after the debugger was idle for some seconds is no longer taken for
  one that left its recording (KVM delivers the timer ticks of that time in one
  burst). gdb reports a move that failed as an error, not as a plain stop.
- `laplace-mcp` and `laplace-gateway` open bundles, show call stacks and
  variables, and keep every result under 2 KiB (#285).
- `laplace-fuzz --program` fuzzes native C++ targets (`fuzz/build`), and writes a
  `laplace.fuzz-receipt-v1` for each verified crash (#286, #287).
- A replay keeps XSAVE's marks of which registers are in use. It marked them all,
  and a program that saves its registers with XSAVE (glibc binding a symbol, so
  Python on Ubuntu) saw a difference and its recording did not replay.
- `reverse-continue` under KVM no longer fails at a preemption point when gdb
  uses all four debug registers: the replay ran past the point.
- `reverse-continue` on a watchpoint finds a store that ended right at the
  current position, which is where `watch_last_write` lands. It skipped it.
- A replay that has left the recording (which `verify` is there to notice) could
  spin forever in a loop that waits for a signal. It now ends as a divergence,
  and the search for its cause takes 5 s at most.
- The RAM disk gives a page's memory back when no keyframe needs it. Short
  intervals used to run a small machine out of memory, and its last epochs could
  not be replayed.
- gdb 15 lists the libraries of a dynamically linked program again.
- A simulated run is limited by the time it computes, not by the time that
  passes: on a busy computer a good run could count as one that broke a rule.
- A bundle recorded under KVM is opened under KVM without `QEMU_ACCEL`. Where
  there is no KVM, `load_bundle` says so at once, not after five minutes.
- The MCP servers list the machine's tools before a bundle is open, for clients
  that ask once. A wrong or missing argument is answered with the right ones, and
  a search that finds nothing leaves the position as it was. `evaluate` takes
  C++ as it is in the source, `parts_[i]->alive`, with the standard library's
  containers and smart pointers.
- gdb and MCP answer faster: each of their packets waited 40 ms for TCP (a
  backtrace took 4 s, now 0.5 s). `nodelay` in the QEMU command.

- Coverage-guided fuzzing with nothing but gcc, python3, and qemu (#269): a
  coverage shim for `-fsanitize-coverage=trace-pc` / `trace-pc-guard` targets
  (`user/fuzzcov/`), kernel-entry edges for uninstrumented ones, and
  `tools/laplace-fuzz`, a reference driver with a corpus queue, byte, schedule,
  and entropy mutations, AFL-style novelty, and a crash minimizer. It finds the
  planted heisenbug from an empty test case, and writes a crash bundle only after
  its disk image replays byte-exact on a cold boot. The heisenbug is a fuzz
  target when the machine is fuzzing; otherwise it runs as before.

- A host fuzz driver talks to Laplace over a shared-memory region on stock QEMU
  (`ivshmem-plain`, #268): a control header with run/done sequence numbers, the
  test case as a **fuzz-case.v1** (payload plus clock, entropy, preemption, and
  system-call-fault overrides, all journaled), a 64 KiB coverage map, and crash
  metadata. Malformed runs fail closed without running. Crashes are kept on the
  disk and fuzzing goes on; `verify_replay()` promotes only crashes that replay
  byte-exact (`tools/laplace_fuzz_proto.py`). `fuzz` turns in-RAM fuzzing on
  without a host; otherwise `fuzz_snapshot` returns `ENOSYS`.

- In-RAM fuzzing iterations (#267): a program calls `fuzz_snapshot()` once it is
  warm, and the machine is pinned there (one keyframe, written once).
  `fuzz_done(FUZZ_OK)` puts the whole machine back in RAM (processes, registers
  with x87/SSE/AVX and FS/GS, pages from kept frames and pristine copies of the
  dirtied ones) and hands out the next test case, without writing a disk sector.
  A crash, a timeout, or `fuzz_done(FUZZ_KEEP)` writes that iteration's journal,
  so it replays from the disk. After every reset the dirtied pages and the
  machine's checksums are compared with the pinned ones; a difference halts
  with `snapshot_reset_divergence`, naming the frame or register bank. `inspect`
  boots a recording without running it, `inspect verify` checks it.

- Preemption points use the branch counter where the CPU has an exact one
  (#245): the record keeps the segment's branch count, and a replay arms the
  point's breakpoint only `PM_BRANCH_SKID` branches before it (an overflow NMI),
  so a preempted hot loop no longer traps once per iteration. Records made with
  and without a counter replay either way; `nopmu` turns it off. QEMU's TCG and
  GitHub's KVM runners have no PMU, so they keep finding points by state alone.

- `watch_last_write` lands on the latest change when the bytes changed more
  than once between two kernel entries. It landed on the first, so a page
  mapped and then filled was traced to the `mmap` or `brk`, not to the store.
  It uses hardware watchpoints, and also finds a store that puts back the value
  the bytes had at the last kernel entry. It no longer single-steps code that did
  not touch the bytes: three to five times faster in a race between threads.
- Watchpoints and `watch_last_write` follow shared memory into other processes.
- Timing no longer shows the recorder. What trapping `rdtsc` and `cpuid` and
  recording system calls cost is taken out of the counter and of every clock
  derived from it, and short code shows no more than such code takes, from the
  first reading on.
- Programs run files made in the machine: ones they wrote, deleted while they
  run, memfds (`/proc/self/fd/N`, `execveat`), and scripts. `/proc/PID/exe` leads
  to the program, with a name or without.
- `MAP_SHARED` is shared: between processes, between mappings, and with the file,
  named or not, or with no file. Futexes work in it.
- `ptrace`: one process traces another (see `include/core/ptrace.h`).
  `process_vm_readv`, `process_vm_writev`, `/proc/PID/mem`.
- A program's own trap flag and `int1` replay. A replay swallowed the trap, and a
  program preempted while its trap flag was set lost it. Under KVM on AMD CPUs
  `int1` trapped forever.
- Go programs run: `eventfd`, edge-triggered `epoll`, `epoll` entries that go
  with their file, `prctl`, `waitid`, `clone` as Go and `posix_spawn` call it,
  `SA_RESTART`, and calls that go on after a signal nobody handles.
- `/proc` has what programs commonly read about processes and the machine, and
  directories; `uname` and `cpuid` do not say the machine is Laplace or virtual.
- Programs load at random addresses, as on Linux: position-independent code, the
  dynamic loader, `mmap`, the heap, and the stack. The addresses are recorded.
  `noaslr` on the command line, or `personality(ADDR_NO_RANDOMIZE)`, fixes them.
- Under TCG, `make run` and `tools/laplace-run` give the guest a CPU that does not
  say it is QEMU, and that has no `rdrand`, `rdseed`, or `rdpid`, which could not
  be replayed.
- Programs have a vDSO, with Linux 6.1's functions. Its clocks are recorded system
  calls.
- The kernel warns at boot when programs can see by `cpuid` that the machine is
  virtual.
- `memfd_create` and `msync`: UPX-packed programs run.
- Fixed: a replay could miss a preemption point under TCG after an instruction
  that leaves flags undefined (`bt`, shifts), as QEMU computes them differently
  in a replay.
- Fixed: when every process waited and two deadlines passed close together, a
  replay could run the wrong process first.
- New practical targets in CI: a program that wipes its decrypted config before
  it exits, traced back to the decrypting store, in C and in Go.

## 0.1.0

The first release: Laplace records and debugs unmodified Linux programs
backward (#235).

### Runs

- Unmodified static Linux x86-64 programs (musl) through the `syscall` ABI with
  TLS (#238), loaded from outside the kernel with argv, envp, and auxv (#240),
  and dynamically linked ones through `ld-musl` or a distribution's glibc
  `ld-linux` (#254).
- Virtual memory for real programs: `brk`, `mmap`, `munmap`, `mprotect`,
  `mremap`, demand paging, up to 4 GiB of RAM (#239).
- Files in a filesystem inside the machine, seeded from a read-only cpio image
  and checkpointed with it (#247).
- Processes (`fork`, `execve`, `wait4`, `kill`, #248), signals (#250), threads
  and futexes for pthreads (#251), blocking calls, idle, and timers (#246).
- Console input, pipes, `poll` and `select` (#249); an e1000 network card with
  IPv4, UDP, TCP, sockets, and epoll (#253).
- Practical targets in CI: a musl hello world, Lua 5.4, the SQLite 3.44 shell,
  and a pthreads lost-update race (#256).

### Records and replays

- Every nondeterministic input is journaled: preemption, clock and entropy
  reads, raw `rdtsc`/`rdtscp`/`cpuid` in user code (#241), bytes typed on the
  console, and received network frames, as one record format with payloads of
  any size (#242).
- Preemption at any user instruction without a hardware counter: a replay
  finds each point again by the process's state (#245). A replay that cannot
  reach its point, because it loops through states it already had, is reported
  as diverged.
- Keyframes hold x87/SSE/AVX state (#237) and every kernel subsystem's state in
  one format that `verify` checksums and names when it differs (#243). They
  are incremental and write only the pages an epoch dirtied (#244).
- The store is an IDE disk (bus-master DMA when the controller has it), an
  AHCI (SATA) disk, or a RAM disk. It survives power cuts.

### Debugs

- Stock gdb with no file argument: the program and its shared libraries are
  read from the target. Every thread of every process, x87/SSE/AVX registers,
  `reverse-stepi`, `reverse-continue` to breakpoints and watchpoints (#252).
- MCP for agents: 13 tools, including `watch_last_write`, `rewind_to`,
  `reverse_stepi`, and `verify_replay`, through `tools/laplace-mcp`.

### Measured

- Recording costs 1.1 to 1.6x under TCG and 1.04 to 1.33x under KVM for the
  benchmark workloads; rewind takes milliseconds (#255,
  [`docs/testing/gates-and-ci.md`](docs/testing/gates-and-ci.md)).

### Platforms

- QEMU TCG: every gate. QEMU/KVM on GitHub-hosted runners: the self-test, the
  preemption gate, and the e2e gate (#236).
- The kernel is built for baseline x86-64. The release's Linux programs are
  built on Ubuntu 26.04, which targets x86-64-v3, so they need BMI2 and AVX2:
  `tools/laplace-run` gives a TCG guest QEMU's `max` CPU, and KVM or a
  physical machine needs a Haswell-or-later CPU
  ([`docs/operations/platforms.md`](docs/operations/platforms.md)).
- Not yet shown: a bare-metal machine, and the branch-counter path on a host
  whose PMU is exposed. No such machine has run Laplace yet
  ([`docs/operations/platforms.md`](docs/operations/platforms.md)).

### Removed

- The pre-Laplace subsystems that were outside the kernel build (#233).

### Limits

One CPU; a preempted hot loop replays 100 to 300x slower than it ran under TCG
(no branch counter yet); IPv4 only, with a minimal TCP; no AVX-512, no NVMe, no
UEFI image. The README lists them all.
