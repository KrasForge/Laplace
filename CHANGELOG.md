# Changelog

## Unreleased

- `tools/laplace-gateway` serves the machine's MCP port over HTTPS (Streamable
  HTTP, mutual TLS, bearer token) for agents on another machine; the serial
  port itself has no access control. `laplace-run` takes `GDB_HOST`.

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
  [`docs/benchmarks.md`](docs/benchmarks.md)).

### Platforms

- QEMU TCG: every gate. QEMU/KVM on GitHub-hosted runners: the self-test, the
  preemption gate, and the e2e gate (#236).
- The kernel is built for baseline x86-64. The release's Linux programs are
  built on Ubuntu 26.04, which targets x86-64-v3, so they need BMI2 and AVX2:
  `tools/laplace-run` gives a TCG guest QEMU's `max` CPU, and KVM or a
  physical machine needs a Haswell-or-later CPU
  ([`docs/architecture/hardware.md`](docs/architecture/hardware.md)).
- Not yet shown: a bare-metal machine, and the branch-counter path on a host
  whose PMU is exposed. No such machine has run Laplace yet
  ([`docs/architecture/hardware.md`](docs/architecture/hardware.md)).

### Removed

- The pre-Laplace subsystems that were outside the kernel build (#233).

### Limits

One CPU; a preempted hot loop replays 100 to 300x slower than it ran under TCG
(no branch counter yet); IPv4 only, with a minimal TCP; no AVX-512, no NVMe, no
UEFI image. The README lists them all.
