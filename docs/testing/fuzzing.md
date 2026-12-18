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

Until a host supplies test cases (#268), the kernel makes them itself: test case
i is `GET /item/<i> HTTP/1.0` with a few generated headers.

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

### Limits

- A reset rebuilds the process table and remaps every resident page, so it costs
  O(resident pages) of page-table work plus O(dirtied pages) of copying. Only the
  copying depends on what the iteration did.
- An iteration's journal stays in RAM until it is kept. Input payloads over a page
  (4 KiB) in one iteration spill into the page pool, which is a disk write.
- File pages an iteration changed are read back from the page pool, not from RAM.
