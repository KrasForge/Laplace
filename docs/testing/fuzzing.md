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
    -drive file=build/fuzz.img,format=raw,if=ide -serial stdio -serial tcp::1235,server,nowait \
    -serial tcp::1236,server,nowait -append "inspect verify"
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

While a machine is pinned, the test case owns the schedule: the time slice no
longer preempts anyone. A switch to the next ready process happens when a
preemption countdown runs out, and once the countdowns are spent, any other
process hands the CPU on at its next kernel entry. The same test case then runs
the same way every time, and a race shows up only when a case asks for the
interleaving that causes it.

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

### Limits

- A reset rebuilds the process table and remaps every resident page, so it costs
  O(resident pages) of page-table work plus O(dirtied pages) of copying. Only the
  copying depends on what the iteration did.
- An iteration's journal stays in RAM until it is kept. Input payloads over a page
  (4 KiB) in one iteration spill into the page pool, which is a disk write.
- File pages an iteration changed are read back from the page pool, not from RAM.
