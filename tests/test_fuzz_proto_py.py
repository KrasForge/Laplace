#!/usr/bin/env python3
"""Host tests for tools/laplace_fuzz_proto.py (#268): fuzz-case.v1 in Python,
byte for byte the C encoder's (checked against tests/test_fuzz_proto.c's
encoder through a small C program), and the crash store's promotion rule:
a crash whose image does not replay is quarantined, never verified."""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import laplace_fuzz_proto as lfp  # noqa: E402

fails = 0


def check(cond, what):
    global fails
    print(("[ok] " if cond else "[FAIL] ") + what)
    fails += 0 if cond else 1


C_DUMP = r"""
#include <stdio.h>
#include "fuzz_proto.h"
int main(void) {
    static const uint8_t p[] = "GET /item/7 HTTP/1.0\r\n\r\n";
    static const uint32_t pre[] = { 3, 17, 4 };
    static const int64_t clk[] = { 250000, -7 };
    static const uint64_t ent[] = { 0x1122334455667788ULL };
    static const fz_fault_t flt[] = { { 2, 1, 13, 0 } };
    fz_case_t c = { p, sizeof(p) - 1, pre, 3, clk, 2, ent, 1, flt, 1 };
    static uint8_t out[4096] __attribute__((aligned(8)));
    uint32_t n = fz_case_encode(&c, out, sizeof(out));
    fwrite(out, 1, n, stdout);
    return 0;
}
"""


def main():
    case = lfp.FuzzCase(b"GET /item/7 HTTP/1.0\r\n\r\n", [3, 17, 4], [250000, -7], [0x1122334455667788],
                        [(2, 1, 13)])
    raw = case.encode()
    check(lfp.FuzzCase.decode(raw) == case, "a case survives encode/decode")
    check(len(raw) % 8 == 0, "a case is a multiple of 8 bytes")
    with tempfile.TemporaryDirectory() as d:
        src, exe = os.path.join(d, "dump.c"), os.path.join(d, "dump")
        with open(src, "w") as f:
            f.write(C_DUMP)
        subprocess.run(["gcc", "-iquote", os.path.join(ROOT, "include"), "-o", exe, src,
                        os.path.join(ROOT, "kernel", "fuzz_proto.c")], check=True)
        c_raw = subprocess.run([exe], stdout=subprocess.PIPE, check=True).stdout
    check(c_raw == raw, "the Python encoder writes the C encoder's bytes")
    bad = bytearray(raw)
    bad[33] ^= 1
    try:
        lfp.FuzzCase.decode(bytes(bad))
        check(False, "a corrupted case is rejected")
    except ValueError:
        check(True, "a corrupted case is rejected")

    with tempfile.TemporaryDirectory() as d:
        disk = os.path.join(d, "disk.img")
        with open(disk, "wb") as f:
            f.write(b"\0" * 4096)
        good = lfp.CrashStore(os.path.join(d, "a"), verify=lambda img: {"ok": True, "rc": 0, "epochs": 2,
                                                                       "epochs_diverged": 0, "end": None})
        r = good.submit("c1", case, disk, {"pid": 1})
        check(r["status"] == "verified" and os.path.isdir(os.path.join(d, "a", "verified_crashes", "c1")),
              "a crash that replays is promoted to verified_crashes/")
        bad_store = lfp.CrashStore(os.path.join(d, "b"), verify=lambda img: {"ok": False, "rc": 0, "epochs": 2,
                                                                            "epochs_diverged": 1, "end": None})
        r = bad_store.submit("c2", case, disk, {"pid": 1})
        check(r["status"] == "non_reproducible_fuzz_case"
              and os.path.isdir(os.path.join(d, "b", "quarantine", "c2"))
              and not os.path.exists(os.path.join(d, "b", "verified_crashes", "c2")),
              "a crash with epochs_diverged > 0 is quarantined as non_reproducible_fuzz_case")
        check(not os.listdir(os.path.join(d, "b", "raw_crashes")), "nothing is left in raw_crashes/")
    print("fuzz_proto (python):", "FAILED" if fails else "passed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
