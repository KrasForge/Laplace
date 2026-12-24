---
type: workflow
title: Fuzzing
description: Fuzz a program from a warm state in RAM, and get each crash as a small input with a verified recording.
tags: [fuzzing, coverage, crash, snapshot]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-d21d673542022dfa2a23f582
    resource: repo://fuzz/build
  - id: openwiki-source-0f0e4548b541cf2994533bf5
    resource: repo://include/core/fuzz.h
  - id: openwiki-source-9a0f1f453e6f634718930efd
    resource: repo://include/fuzz_proto.h
  - id: openwiki-source-48cbd8b84848959a72e6202a
    resource: repo://include/laplace/fuzz.h
  - id: openwiki-source-fd4537a4b7e3ac92b3730989
    resource: repo://tools/laplace-fuzz
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Fuzzing

`tools/laplace-fuzz` runs a program over and over with generated inputs. Each run starts from the same
warm state, restored in RAM. A crash is not only an input: it comes with a recording that you can
debug backward.

## Fuzz a parser

Write the usual entry function, `LLVMFuzzerTestOneInput`, and build it:

```sh
fuzz/build parser parser.cc             # output, then the sources
QEMU_ACCEL=kvm tools/laplace-fuzz --program parser --out out/ --time 600
```

`--program` puts the binary and the libraries it needs into the machine. To fuzz a program that is in
the machine already, use `--run musl_fuzzhttp`.

A campaign needs a limit: `--execs N` or `--time S`.

## Results

| In `--out` | |
|---|---|
| `corpus/` | inputs that reached new code |
| `verified_crashes/` | crashes that replay exactly: `input.bin`, a [bundle](bundles.md), and `receipt.json` |
| `quarantine/` | crashes that did not replay |
| `stats.json` | the totals |

Crashes are grouped by reason and instruction address. Each new one is made smaller while it still
fails, recorded, and verified from a cold boot. The receipt is written last, so a directory with a
receipt is complete. Open the bundle to debug:

```sh
tools/laplace-bundle open out/verified_crashes/*/*.laplace
```

## More than bytes

`--mutate` chooses what is changed: `bytes`, `schedule` (when threads switch, how the clock moves), and
`entropy` (what random calls return). The default is all three. With `schedule` you can fuzz a program
that has no input at all:

```sh
tools/laplace-fuzz --run heisenbug,noise,noise --mutate schedule,entropy --time 600 --stop-on-crash
```

## Targets that call the kernel themselves

```c
for (;;) {
    long n = fuzz_snapshot(buf, sizeof buf);   /* the first call pins the machine here */
    run_one(buf, n);
    fuzz_done(FUZZ_OK);                        /* back to the pin; does not return */
}
```

Do slow initialization before the first `fuzz_snapshot`. It then runs once. See
`include/laplace/fuzz.h`. The largest input is 64 KiB.

## How a reset works

The first `fuzz_snapshot` takes a keyframe. An iteration's first write to a page keeps the old page.
A reset puts back those pages, the registers, and the kernel's state. An iteration that ends well
writes nothing to the disk.

After every reset the kernel compares the restored pages and its checksums with the pinned ones. A
difference halts fuzzing and names the page. A wrong reset would make every later result worthless.

The host and the kernel talk through a shared memory file (`include/fuzz_proto.h`): one test case in,
a coverage map and the exit reason out. A malformed request is refused, not run.

## External fuzzers: AFL++ and LibAFL

Both use the same shared memory transport. QEMU and Laplace's kernel stay as they are.

- **AFL++:** `make afl-proxy` builds `build/laplace-afl-proxy`, a proxy that speaks AFL++'s fork-server
  protocol. It never forks: it boots one Laplace machine, which resets between test cases.
- **LibAFL:** `tools/laplace-libafl` (Rust, `cargo build --release`) is a LibAFL executor. Its mutator changes
  payload bytes, preemption countdowns, entropy and injected system call faults together.

```sh
AFL_SKIP_BIN_CHECK=1 afl-fuzz -i tests/qemu/seeds/fuzztlv -o afl -t 30000 -- \
    build/laplace-afl-proxy --run musl_fuzztlv --out crashes
tools/laplace-triage crashes

tools/laplace-libafl/target/release/laplace-libafl --run musl_fuzzrace --out out --time 600 --stop-on-crash
```

Neither can mark a crash as verified. Both save it to `raw_crashes/`. A replay from a cold boot then moves it
to `verified_crashes/`, or to `quarantine/` if it diverges. `tools/laplace-triage` does this for AFL++, and the
LibAFL tool does it at the end of a campaign.

## Power cuts: crash-consistency fuzzing

Programs' files live in keyframes, so a file is as durable as the store's commit protocol.
`tools/laplace-powercut` fuzzes that protocol on the machine's own disk, where writes issued since the
last FLUSH CACHE may reach the medium in any order:

```sh
tools/laplace-powercut record --run musl_fsledger --out ledger.trace --keyframes 8 --interval 20
tools/laplace-powercut fuzz --trace ledger.trace --check "musl_fsledger check" --cuts 100 --out cuts/
tools/laplace-powercut boot cuts/violation-000/image.img --check "musl_fsledger check"
```

- `record` puts the disk behind a recording NBD server (`tools/laplace_nbd.py`) and keeps every write and
  flush, in order, with the data.
- `fuzz` cuts the power at write k. Everything a flush made durable before k is kept. Of the writes since,
  any subset is kept, in any order, each whole, lost, or torn at a sector. Half the cuts lose only one to
  three writes, which is where a missing barrier shows. Each image boots with `check=PROG`: the recovery
  resumes what it can, freezes it, and runs the checker over the machine's files.
- A violation is a keyframe that does not restore, an older keyframe resumed than one a flush made durable,
  or a checker that fails. Each is saved as a crash-consistency.v1 bundle: `bundle.json` (the kind, the cut
  write index, the writes kept and torn), `image.img` (a standalone disk that shows the corruption on a cold
  boot), and `pre-cut.trace`.

`sabotage=noflush` plants the classic bug, no barrier before a commit's write (`ab_store_barrier_before`):
page-pool data is not checksummed on the disk, so a keyframe can then commit over file pages that never got
there. `tests/qemu/powercut_gate.sh` requires that to be caught, and 100 cuts of the barriered store to show
nothing. This complements `tests/qemu/torn_gate.py` (cuts of the in-order write log) and the simulator's
POSIX disk for a node's `/data` (`workflows/cluster-simulation.md`).

## Limits

- Coverage needs the target compiled with it. `fuzz/build` does that.
- AddressSanitizer does not run in Laplace. `fuzz/build` turns on libstdc++'s bounds checks and traps
  on undefined behaviour instead.
- An iteration may dirty a bounded number of pages (`fuzz_dirty=`).

## In the code

`kernel/core/fuzz.c`, `kernel/core/fuzzshm.c`, `tools/laplace_fuzz_proto.py`. Gates:
`tests/qemu/fuzz_gate.sh`, `fuzz_shm_gate.py`, `fuzz_driver_gate.py`, `fuzz_native_gate.py`,
`fuzz_backends_gate.sh`.
