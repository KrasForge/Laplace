# Fuzzing inside Laplace (how-to)

Laplace can run a fuzz target the way it runs everything else: recorded. What it
adds is that an iteration that finds nothing costs no disk I/O at all, and an
iteration that finds something is already a recording you can debug backward.

## In-RAM iterations (#267)

A target warms up (config, tables, caches), then asks for test cases in a loop:

```c
#include "laplace/fuzz.h"        /* include/laplace/fuzz.h */

for (;;) {
    long n = syscall(LP_NR_FUZZ_SNAPSHOT, buf, sizeof buf);   /* pins the machine once */
    handle(buf, n);
    syscall(LP_NR_FUZZ_DONE, FUZZ_OK);                        /* never returns */
}
```

- **Pin.** The first `fuzz_snapshot` takes keyframe E at that call and writes it
  to the disk once. The kernel-state blob, every process's registers, and the
  divergence checksums of the whole machine stay in RAM.
- **Reset.** `fuzz_done(FUZZ_OK)` rebuilds the machine from the blob, loads the
  registers (with x87/SSE/AVX state and FS/GS bases), and maps the pages: the
  frames nothing wrote are kept, and the dirtied ones come back from pristine
  copies taken at their first write. The target then returns from
  `fuzz_snapshot` again, with the next test case. No disk sector is written.
- **Keep.** Every test case is a journaled input. A fault with no handler,
  `fuzz_done(FUZZ_CRASH)`, or a timeout (`fuzz_timeout=` ticks) stops the
  machine and writes that iteration's journal. `fuzz_done(FUZZ_KEEP)` writes it
  and goes on. The disk image then holds keyframe E and the iteration, and
  `inspect verify` replays it byte-exact on a cold boot.
- **Fail closed.** After every reset, each page in the iteration's dirty list
  (at most `fuzz_dirty=` pages, default 4096; past that, every page) is compared
  with the pinned image, and the machine's checksums with the pinned ones. A
  difference halts with `snapshot_reset_divergence` and names the physical frame
  (pid, page) or the register bank. `fuzz_audit=N` also compares every resident
  page every N resets. `fuzz_sabotage=K` makes reset K skip one dirty page, to
  check that this is caught.

Fuzzing is on with `fuzz` on the command line, or when a host transport is
attached (below); otherwise `fuzz_snapshot` returns `-ENOSYS` and a program runs
as itself. Without a host, the kernel makes the test cases: test case i is
`GET /item/<i> HTTP/1.0` with a few generated headers.

```sh
truncate -s 1G build/fuzz.img
qemu-system-x86_64 -m 256M -display none -kernel build/laplace.elf \
    -drive file=build/fuzz.img,format=raw,if=ide -serial stdio \
    -append "run=musl_fuzzhttp"
# ... fuzz: stopped: 1000 resets, 0 kept, median reset ... us, ..., 0 disk sectors written since the pin
qemu-system-x86_64 -m 256M -display none -kernel build/laplace.elf \
    -drive file=build/fuzz.img,format=raw,if=ide -serial stdio -serial tcp::1235,server,nowait,nodelay \
    -serial tcp::1236,server,nowait,nodelay -append "inspect verify"
# inspect: verify rc=0: 2 epochs replayed, 0 diverged; gdb and MCP at the crash
```

Gate: `tests/qemu/fuzz_gate.sh` (TCG and KVM). Reset latency:
`scripts/bench/overhead.py fuzz`.

## A host fuzz driver over shared memory (#268)

Any host fuzzer drives Laplace through one file-backed shared-memory region,
attached to stock QEMU:

```sh
truncate -s 2M /dev/shm/laplace.fuzz     # the host writes the header first
qemu-system-x86_64 ... \
    -object memory-backend-file,id=ivshmem,share=on,mem-path=/dev/shm/laplace.fuzz,size=2M \
    -device ivshmem-plain,memdev=ivshmem
```

The guest finds the ivshmem PCI device (1af4:1110), maps its BAR2, and uses four
fixed regions (`include/fuzz_proto.h`; Python: `tools/laplace_fuzz_proto.py`):

| offset | region | |
|---|---|---|
| `0x00000` | control header | magic, protocol version, `run_seq` (host to guest), `done_seq` (guest to host), `exit_reason` (ok, crash, assert, timeout, divergence, protocol_error), `flush_disk_flag`, execs, last reset time, pinned keyframe and its checksum |
| `0x01000` | input, up to 128 KiB | a **fuzz-case.v1**: payload bytes plus journal overrides: `preemption_countdowns[]` (switch processes after that many more kernel entries), `clock_deltas[]` (added to the 1st, 2nd, ... clock read), `entropy_overrides[]` (the 1st, 2nd, ... entropy read), `syscall_faults[]` (the nth call of a Linux system call returns `-errno`) |
| `0x21000` | coverage, 64 KiB | edge hits: cleared by the guest when it takes a test case, written while it runs, read by the host when `done_seq` moves |
| `0x31000` | crash metadata | pid, signal, rip, fault address, epoch/step/insn where the recording ends, the pinned keyframe's checksum |

One iteration: the host writes the case and `input_len`, then `run_seq =
done_seq + 1`. The guest checks the header and the case. A version mismatch, a
length out of bounds, a `run_seq` that is not the next one, or a case that does
not decode (CRC) is answered `protocol_error` without running anything
(`fuzz_shm_protocol_error`). Otherwise the case is a journaled input of the
iteration, and its overrides are applied while it runs and journaled too, so a
replay sees the same clock values, entropy, preemptions, and failed calls.

When the iteration ends, the guest fills in the result and resets in RAM. A
crash, an assertion, a timeout, or a kept iteration writes its journal first and
sets `flush_disk_flag`: copy the disk image before publishing the next run. With
a host, fuzzing goes on after a crash. `host_cmd = 1` stops the machine.

Coverage comes from kernel-entry edges (where each system call came from, and
which one it was), plus the target's own map when it passes one as
`fuzz_snapshot`'s third argument (64 KiB), added in when the iteration ends.

**The replay gate.** A candidate crash is a disk image. `verify_replay(image)`
boots it cold (`inspect verify`) and re-executes every epoch. Only one with
`epochs_diverged == 0` goes from `raw_crashes/` to `verified_crashes/`. Anything
else goes to `quarantine/` as `non_reproducible_fuzz_case` (`CrashStore` in
`tools/laplace_fuzz_proto.py`). Each bundle holds `case.fc1`, `disk.img`, and
`replay_receipt.json`.

Gate: `tests/qemu/fuzz_shm_gate.py`. Unit tests: `tests/test_fuzz_proto.c`,
`tests/test_fuzz_proto_py.py`.

## Coverage and the reference driver (#269)

**Guest coverage.** Build a target with `-fsanitize-coverage=trace-pc` (GCC or
Clang) or `-fsanitize-coverage=trace-pc-guard` (Clang), link
`user/fuzzcov/laplace_cov.c` (not instrumented itself), and pass
`laplace_cov_map()` as `fuzz_snapshot`'s third argument. Edges land in a 64 KiB
map in the target's own memory. It is zero at the pin, so every reset clears it,
and the kernel adds it into the shared map when an iteration ends. The Makefile
builds `heisenbug`, `musl_fuzzmaze`, and later fuzz fixtures this way.
Unmodified binaries still get the kernel's own edges, one per kernel entry (call
site and system call), which takes no instrumentation and no breakpoints.

**`tools/laplace-fuzz`** needs only python3 and qemu:

```sh
tools/laplace-fuzz --run heisenbug,noise,noise --mutate schedule,entropy --time 600 --stop-on-crash --out out/
tools/laplace-fuzz --run musl_fuzzmaze --mutate bytes --execs 4000 --out out/
```

- A queue of test cases that reached new coverage, with newer ones favoured.
  Novelty is AFL-style: a new coverage byte, or a byte in a hit-count bucket not
  seen before.
- Mutations: payload bytes (havoc: bit flips, interesting values, arithmetic,
  block delete, insert, clone, splice), the schedule (preemption countdowns and
  clock deltas), and entropy overrides. A test case also fixes the entropy
  beyond its overrides: a stream derived from the case, so the same case draws
  the same random bytes.
- Crashes are grouped by (exit reason, rip). When one is found, the disk image
  holding that iteration is copied at once. The case is then minimized while it
  still reproduces: payload chunks, then each override, then countdown values.
  The bundle is the minimized case with the recording of its own run when that
  run reproduces and verifies. Otherwise it is the case and recording of the run
  that found it: a race may not reproduce from its inputs alone, but its
  recording always replays.
- **Fail closed:** no bundle is written before a cold boot of its disk image
  passes `verify_replay()`. `OUT/verified_crashes/NAME/` holds `input.bin` (the
  minimized payload), `case.fc1` (with the schedule and entropy), `disk.img`,
  `NAME.laplace` (the recording as a [bundle](../bundle.md)), and `receipt.json`
  (`schemas/laplace.fuzz-receipt-v1.json`), which is written last and names the
  files by SHA-256. A crash that does not verify goes to `OUT/quarantine/`.
- A campaign needs a budget (`--execs` or `--time`). Otherwise the driver refuses
  to start (`unbounded_fuzz_spec`). `--stats-jsonl` writes one usage line a
  second (`execs_total`, `execs_per_sec`, `edges_covered`, `unique_crashes`,
  `wall_ms`).

Gate: `tests/qemu/fuzz_driver_gate.py`. It finds the heisenbug from an empty case
and verifies it, and checks that coverage grows on the maze.

### Native C++ targets (#286, #287)

Any `LLVMFuzzerTestOneInput` runs in Laplace. `fuzz/build` compiles it with
coverage, libstdc++'s bounds checks, and undefined-behaviour traps, and
`--program` puts it into the machine with the libraries it needs:

```sh
fuzz/build /tmp/plan fuzz/plan_parser.cpp
QEMU_ACCEL=kvm tools/laplace-fuzz --program /tmp/plan --time 60 --stop-on-crash --out out/
tools/laplace-bundle open out/verified_crashes/NAME/NAME.laplace
```

`tests/qemu/fuzz_native_gate.py` goes from an empty campaign to the crash, its
minimized input, and, through `watch_last_write`, the line that wrote past the
end. AddressSanitizer does not run in Laplace: its shadow needs terabytes of
address space. A heap overflow that no check stops is found when it breaks
something; the recording then leads back to the store.

## External fuzzers: AFL++ and LibAFL (#270)

Industrial fuzzers plug into the same transport (#268). QEMU stays stock, and
Laplace's kernel does not change.

**AFL++: `tools/laplace-afl-proxy`** (`make afl-proxy` builds
`build/laplace-afl-proxy`). This is a C proxy on the pattern of AFL++'s
`utils/afl_proxy/afl-proxy.c`. `__afl_map_shm()` attaches AFL++'s map, and
`__afl_start_forkserver()` answers the fork-server handshake.
`__afl_next_testcase()` / `__afl_end_testcase()` bracket each test case. Nothing
forks: the proxy boots one Laplace machine, which resets in RAM between test
cases. Each test case becomes a fuzz-case.v1 payload, and Laplace's coverage map
is copied into AFL++'s. A crash or an assertion is reported as its signal
(SIGABRT for an assertion). Its disk image and case go to `OUT/raw_crashes/`.
QEMU dies with the proxy (`PR_SET_PDEATHSIG`), and the work files are unlinked
once the machine is up, so a SIGKILL from afl-fuzz leaves nothing behind.

```sh
AFL_SKIP_BIN_CHECK=1 afl-fuzz -i tests/qemu/seeds/fuzztlv -o afl -t 30000 -- \
    build/laplace-afl-proxy --run musl_fuzztlv --out crashes
tools/laplace-triage crashes        # raw_crashes/ -> verified_crashes/ or quarantine/
```

**LibAFL: `tools/laplace-libafl`** (Rust, `cargo build --release`) is a custom
LibAFL `Executor` over the transport. Its coverage map lives in a
`StdShMemProvider` segment watched by a `HitcountsMapObserver`. It uses
`MaxMapFeedback`, `CrashFeedback`, `QueueScheduler`, and `StdFuzzer` with a
structured mutator over fuzz-case.v1 that changes payload bytes, preemption
countdowns, entropy and injected system call faults together.

```sh
tools/laplace-libafl/target/release/laplace-libafl --run musl_fuzzrace --out out --time 600 --stop-on-crash
```

**Fail closed.** Neither backend can mark a crash verified. Both write it to
`raw_crashes/` when Laplace raises `flush_disk_flag`, and a cold-boot
`verify_replay()` of its image (tools/laplace-triage, or the LibAFL tool at the
end of a campaign) promotes it to `verified_crashes/` or quarantines it.

Fixtures: `user/linux/fuzztlv.c`, a record parser with an unchecked name copy
one bit flip from its seed. `user/linux/fuzzrace.c` is a transfer whose debit
and credit straddle a kernel entry, with an auditor thread: it needs payload
bytes and a preemption together. Gate: `tests/qemu/fuzz_backends_gate.sh`.

### Limits

- A reset rebuilds the process table and remaps every resident page, so it costs
  O(resident pages) of page-table work plus O(dirtied pages) of copying. Only the
  copying depends on what the iteration did.
- An iteration's journal stays in RAM until it is kept. Input payloads over a page
  (4 KiB) in one iteration spill into the page pool, which is a disk write.
- File pages an iteration changed are read back from the page pool, not from RAM.
