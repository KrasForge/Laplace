#!/usr/bin/env python3
"""In-QEMU gate for the fuzzing transport (#268).

A Laplace machine runs the warm musl HTTP handler (user/linux/fuzzhttp.c) with
an ivshmem-plain region attached; this script is the host fuzz driver.

  1. 100 deterministic iterations over the region: 50 test cases, then the
     same 50 again. Every pair gives the same coverage map, and the maps are
     not empty.
  2. The journal overrides a test case carries take effect (a clock delta, an
     entropy value, an injected EACCES), and an iteration with an injected
     fault replays byte-exact.
  3. Malformed runs fail closed without running (fuzz_shm_protocol_error): a
     protocol version mismatch, an input length past the region, a stale
     run_seq, a test case whose CRC fails. The iteration counter does not move.
  4. A crashing test case ("GET /item/1000") is reported with its crash
     metadata and flush_disk_flag; the disk image copied then passes
     verify_replay() on a cold boot and is promoted to verified_crashes/.
  5. Fuzzing goes on after the crash, and the host stops the machine.
"""

import os
import random
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools"))
import laplace_fuzz_proto as lfp  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
fails = 0


def check(cond, what):
    global fails
    print(("[ok] " if cond else "[FAIL] ") + what, flush=True)
    if not cond:
        fails += 1


def request(rng):
    n = rng.randrange(0, 999)
    hdrs = "".join(f"X-{rng.randrange(100)}: {rng.getrandbits(32)}\r\n" for _ in range(rng.randrange(4)))
    return f"GET /item/{n} HTTP/1.0\r\n{hdrs}\r\n".encode()


def main():
    import subprocess
    subprocess.run(["make", "-s"], cwd=ROOT, check=True)
    work = tempfile.mkdtemp(prefix="fuzz-shm-gate-")
    m = lfp.Machine("musl_fuzzhttp", workdir=work)
    try:
        m.wait_ready()
        print("==> 1. 100 deterministic iterations over ivshmem-plain")
        rng = random.Random(268)
        cases = [lfp.FuzzCase(request(rng)) for _ in range(50)]
        first = [m.run(c) for c in cases]
        second = [m.run(c) for c in cases]
        ok = all(r["exit_reason"] == lfp.EXIT_OK for r in first + second)
        check(ok, "100 iterations ran and ended ok")
        same = sum(a["coverage"] == b["coverage"] for a, b in zip(first, second))
        check(same == 50, f"identical test cases gave identical coverage maps ({same} of 50)")
        check(all(r["edges"] > 0 for r in first), "every map has edges")
        distinct = len({r["coverage"] for r in first})
        print(f"  {distinct} distinct maps over 50 cases; execs {second[-1]['execs']}; last reset "
              f"{second[-1]['reset_ns'] / 1000:.1f} us")

        print("==> 2. journal overrides: clock, entropy, system call faults")
        for path, kw, what in ((b"/clock", {"clock": [0, 10 ** 11]}, "a clock delta"),
                               (b"/rand", {"entropy": [0xDEADBEEFCAFEF00D]}, "an entropy override"),
                               (b"/open", {"faults": [(2, 1, 13), (257, 1, 13)]}, "an injected EACCES")):
            req = b"GET " + path + b" HTTP/1.0\r\n\r\n"
            plain = m.run(lfp.FuzzCase(req))
            over = m.run(lfp.FuzzCase(req, **kw))
            check(plain["exit_reason"] == lfp.EXIT_OK and over["exit_reason"] == lfp.EXIT_ASSERT
                  and over["flush_disk_flag"] == 1,
                  f"GET {path.decode()}: ok on its own, {what} makes it fail ({plain['exit']}, {over['exit']})")
            if path == b"/open":
                store = lfp.CrashStore(os.path.join(work, "crashes"))
                rec = store.submit("open-eacces", lfp.FuzzCase(req, **kw),
                                   m.snapshot_disk(os.path.join(work, "open.img")), over.get("crash", {}))
                check(rec["status"] == "verified",
                      f"... and the iteration with the injected fault replays byte-exact ({rec['status']})")

        print("==> 3. malformed runs fail closed without running")
        execs = m.shm.get("execs")
        good = lfp.FuzzCase(b"GET /item/5 HTTP/1.0\r\n\r\n").encode()
        r = m.run(good, version=2)
        check(r["exit_reason"] == lfp.EXIT_PROTOCOL and r["error"] == -2,
              f"a protocol version mismatch is refused ({r['exit']}, {lfp.ERR_NAMES.get(r['error'])})")
        r = m.run(good, input_len=lfp.FZ_INPUT_MAX + 8)
        check(r["exit_reason"] == lfp.EXIT_PROTOCOL and r["error"] == -4,
              f"an input length past the region is refused ({lfp.ERR_NAMES.get(r['error'])})")
        r = m.run(good, run_seq=m.shm.get("done_seq") + 3)
        check(r["exit_reason"] == lfp.EXIT_PROTOCOL and r["error"] == -3,
              f"a stale run_seq is refused ({lfp.ERR_NAMES.get(r['error'])})")
        bad = bytearray(good)
        bad[40] ^= 0x01
        r = m.run(bytes(bad))
        check(r["exit_reason"] == lfp.EXIT_PROTOCOL and r["error"] == -5,
              f"a test case that fails its CRC is refused ({lfp.ERR_NAMES.get(r['error'])})")
        check(m.shm.get("execs") == execs, "none of them ran an iteration")
        r = m.run(good)
        check(r["exit_reason"] == lfp.EXIT_OK, "the next good run is accepted")
        check(r["coverage"] == m.run(good)["coverage"], "... and is as deterministic as before")

        print("==> 4. a crash is kept on the disk and replays")
        crash_case = lfp.FuzzCase(b"GET /item/1000 HTTP/1.0\r\n\r\n")
        r = m.run(crash_case)
        cm = r.get("crash", {})
        check(r["exit_reason"] == lfp.EXIT_CRASH and r["flush_disk_flag"] == 1,
              f"the planted crash is reported with flush_disk_flag ({r['exit']})")
        check(cm.get("signal") == 11 and cm.get("addr") == 0x18 and cm.get("rip", 0) >= 0x400000,
              f"crash metadata: pid {cm.get('pid')} signal {cm.get('signal')} rip {cm.get('rip', 0):#x} "
              f"addr {cm.get('addr', 0):#x} epoch {cm.get('epoch')} step {cm.get('step')}")
        check(cm.get("base_checksum") == m.shm.get("base_checksum") and cm.get("base_checksum"),
              "it carries the pinned keyframe's checksum")
        disk = m.snapshot_disk(os.path.join(work, "crash.img"))
        store = lfp.CrashStore(os.path.join(work, "crashes"))
        receipt = store.submit("item-1000", crash_case, disk, cm)
        v = receipt["verify_replay"]
        check(receipt["status"] == "verified" and v["epochs_diverged"] == 0,
              f"verify_replay: {v['epochs']} epochs replayed, {v['epochs_diverged']} diverged -> {receipt['status']}")
        check(v["end"] and v["end"]["step"] == cm.get("step"), "the recording ends at the crash's step")
        check(os.path.exists(os.path.join(work, "crashes", "verified_crashes", "item-1000", "disk.img")),
              "the bundle is in verified_crashes/")

        print("==> 5. fuzzing goes on, and the host stops it")
        r = m.run(cases[0])
        check(r["exit_reason"] == lfp.EXIT_OK and r["coverage"] == first[0]["coverage"],
              "the next iteration runs from the pinned state, same map as before")
        rc = m.stop()
        check(rc == 1, f"the machine stops when the host says so (QEMU status {rc})")
        console = m.console()
        for line in console.splitlines():
            if line.startswith(("fuzz:", "monitor:")):
                print("  " + line)
        check("fuzz_shm_protocol_error" in console, "the guest logs the refused runs")
    finally:
        m.close()
        if fails == 0:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"(kept {work})")
    if fails:
        print("FAILED")
        sys.exit(1)
    print("PASSED: test cases run over ivshmem-plain deterministically, malformed runs fail closed, "
          "a crash is kept and replays")


if __name__ == "__main__":
    main()
