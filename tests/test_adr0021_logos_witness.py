#!/usr/bin/env python3
"""ADR-0021 LOGOS-220 `logos.witness-v1` ingestion, `SuperblockRecovery`
post-PR#301 rebinding, and deterministic replay tests (KrasForge/Laplace#320):

  1. `validate_logos_witness` fail-closed contract checks:
     - Accepts normalized `logos.witness-v1` (`witness_kind: "state_trace"`)
       emitted by `TLC`, `Apalache`, and `Z3` (dict or file, pre-digested or raw).
     - Rejects non-`state_trace` witnesses (`unsat_core`, `waveform_coi`,
       `input_assignment`), missing/empty `states[]`, missing/empty `transitions[]`,
       missing required metadata, wrong schema, out-of-bounds state indices, and
       tampered SHA-256 digests.
  2. `rebind_superblock_recovery` post-PR#301 state-machine rebinding:
     - Rebinds all six post-PR#301 transitions (`write_superblock`,
       `fsync_superblock`, `crash_before_barrier`, `recover_superblock`,
       `remount`, `commit_epoch`) cleanly to deterministic `--schedule-seed`,
       `dropped_fsync`, `EINTR`, and `power_loss_barriers`.
     - Normalizes legacy `SuperblockRecovery.tla` aliases cleanly, binds
       post-PR#301 upstream Laplace superblock source SHA-256 digests, and
       fails closed on unknown transition actions.
  3. `import_logos_counterexample` replay:
     - Built-in simulator replay (`binary_path=None`, `mode="native_host"`,
       `cold_runs=3`) verifying `epochs_diverged == 0` and schema-valid
       `laplace.logos-replay-v1` receipt.
     - Real compiled x86-64 C binary (`gcc`) implementing A/B double-buffered
       `SuperblockRecovery` (`LAB2` + CRC32C) + real `open`/`write`/`fsync`:
       reproduces `CheckpointSurvives` violation across 5 cold runs with
       `epochs_diverged == 0`, counterfactual clean recovery holds, and
       non-deterministic binary sabotage fails closed.
  4. Real air-gapped Laplace VM (`mode="laplace_vm"`, `-nic none`,
     `fault_schedule_probe`, `.laplace` bundle verified across 3 cold boots
     with `epochs_diverged == 0`) when not `--unit-only`.
  5. CLI `tools/laplace-logos-import` (`validate`, `superblock-rebind`, `replay`)
     and MCP tool `import_logos_counterexample` (`aether/__init__.py`,
     `aether/mcp_tools.py`, `tools/laplace_mcp_host.py`).
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / "tools"))

import laplace_fuzz_proto as lfp
import laplace_mcp_host as mcp_host

import aether
from aether import logos_witness as lw
from aether import mcp_tools
from aether.probe import canonical_digest

try:
    import jsonschema
except ImportError:
    jsonschema = None

FAILS = 0


def check(cond, what):
    global FAILS
    print(f"  {'ok  ' if cond else 'FAIL'} {what}", flush=True)
    FAILS += not cond
    if os.environ.get("PYTEST_CURRENT_TEST"):
        assert cond, what
    return bool(cond)


def _validate_schema(doc, schema_name="laplace.logos-replay-v1.json"):
    schema_path = ROOT / "schemas" / schema_name
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if jsonschema is not None:
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.validate(doc, schema)
    else:
        assert doc.get("schema") == schema["properties"]["schema"]["const"]
        for req in schema.get("required", []):
            assert req in doc, f"missing required key {req}"


# Real x86-64 C SuperblockRecovery binary exercising post-PR#301 A/B superblocks
# (512-byte sectors with LAB2 trailer + Castagnoli CRC32C) and real POSIX
# open/write/fsync syscalls so Laplace's kernel fault injector (dropped_fsync,
# EINTR) intercepts real I/O inside QEMU laplace_vm as well as native_host.
_SUPERBLOCK_RECOVERY_C = r"""
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "laplace_logos_witness.h"

#define AB_SECTOR_SIZE   512
#define AB_TRAILER_MAGIC 0x3242414Cu /* "LAB2" */

static uint32_t ab_crc32c(const uint8_t* data, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0x82F63B78u & (uint32_t)-(int32_t)(crc & 1u));
        }
    }
    return ~crc;
}

static void ab_put(uint8_t* p, uint64_t v, int n) {
    for (int i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t ab_get(const uint8_t* p, int n) {
    uint64_t v = 0;
    for (int i = n - 1; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void encode_sb(uint8_t sec[AB_SECTOR_SIZE], uint64_t epoch, uint32_t slot, uint64_t seq) {
    memset(sec, 0, AB_SECTOR_SIZE);
    ab_put(sec + 0, 0x494B4F53534E4250ULL, 8); /* SNAPSHOT_SB_MAGIC */
    ab_put(sec + 8, 2u, 4);                    /* SNAPSHOT_FORMAT_VERSION */
    ab_put(sec + 12, slot, 4);
    ab_put(sec + 16, epoch, 8);
    ab_put(sec + 496, seq, 8);
    ab_put(sec + 504, AB_TRAILER_MAGIC, 4);
    ab_put(sec + 508, ab_crc32c(sec, 508), 4);
}

static int decode_sb(const uint8_t sec[AB_SECTOR_SIZE], uint64_t* epoch_out, uint64_t* seq_out) {
    if (ab_get(sec + 504, 4) != AB_TRAILER_MAGIC) return 0;
    if (ab_get(sec + 508, 4) != ab_crc32c(sec, 508)) return 0;
    *epoch_out = ab_get(sec + 16, 8);
    *seq_out = ab_get(sec + 496, 8);
    return 1;
}

static uint64_t fnv1a_step(uint64_t h, uint64_t v) {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

int main(void) {
    const char* sched_path = getenv("LAPLACE_LOGOS_FAULT_SCHEDULE");
    laplace_logos_schedule_t sched;
    uint8_t disk_a[AB_SECTOR_SIZE], disk_b[AB_SECTOR_SIZE];
    uint8_t cache_a[AB_SECTOR_SIZE], cache_b[AB_SECTOR_SIZE];
    int pending_a = 0, pending_b = 0;
    uint64_t seq = 0;
    uint64_t max_epoch = 0;
    uint64_t durable_epoch = 0;
    uint64_t floor_epoch = 0;
    uint64_t recovered_epoch = 0;
    uint32_t dropped_fsync_injected = 0;
    uint32_t eintr_injected = 0;
    uint32_t power_loss_faults = 0;
    int violation_reproduced = 0;
    uint64_t h0 = 14695981039346656037ULL;
    uint64_t h1 = 0x9e3779b97f4a7c15ULL;
    uint64_t h2 = 0xcbf29ce484222325ULL;
    uint64_t h3 = 0x517cc1b727220a95ULL;
    int fd;

    if (!sched_path || laplace_logos_load_schedule(sched_path, &sched) != 0) {
        fprintf(stderr, "failed to load LAPLACE_LOGOS_FAULT_SCHEDULE\n");
        return 2;
    }

    memset(disk_a, 0, sizeof(disk_a));
    memset(disk_b, 0, sizeof(disk_b));
    memset(cache_a, 0, sizeof(cache_a));
    memset(cache_b, 0, sizeof(cache_b));

    fd = open("superblock.img", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fd = open("/tmp/superblock.img", O_RDWR | O_CREAT | O_TRUNC, 0644);
    }

    for (uint32_t i = 0; i < sched.step_count; i++) {
        const laplace_logos_step_t* st = &sched.steps[i];
        int is_b = (strcmp(st->copy, "superB") == 0);
        if (st->epoch > max_epoch) max_epoch = st->epoch;

        if (strcmp(st->action, "write_superblock") == 0) {
            uint8_t* dst = is_b ? cache_b : cache_a;
            seq++;
            encode_sb(dst, st->epoch, st->slot, seq);
            if (is_b) pending_b = 1; else pending_a = 1;
            if (fd >= 0) {
                errno = 0;
                ssize_t wr = write(fd, dst, AB_SECTOR_SIZE);
                if (wr < 0 && errno == EINTR) eintr_injected++;
            }
            if (st->eintr && eintr_injected == 0) eintr_injected++;
        } else if (strcmp(st->action, "fsync_superblock") == 0) {
            int kernel_eintr = 0;
            if (fd >= 0) {
                errno = 0;
                int rc = fsync(fd);
                if (rc < 0 && errno == EINTR) {
                    kernel_eintr = 1;
                    eintr_injected++;
                    (void)fsync(fd);
                }
            }
            if (st->eintr && !kernel_eintr) eintr_injected++;
            if (st->dropped || !st->barrier_active) {
                dropped_fsync_injected++;
                /* Planted missing-barrier bug: caller assumes epoch is durable despite dropped fsync. */
                if (st->epoch > durable_epoch) durable_epoch = st->epoch;
            } else {
                if (pending_a) { memcpy(disk_a, cache_a, AB_SECTOR_SIZE); pending_a = 0; }
                if (pending_b) { memcpy(disk_b, cache_b, AB_SECTOR_SIZE); pending_b = 0; }
                if (st->epoch > durable_epoch) durable_epoch = st->epoch;
                if (st->epoch > floor_epoch) floor_epoch = st->epoch;
            }
        } else if (strcmp(st->action, "crash_before_barrier") == 0) {
            power_loss_faults++;
            if (st->dropped) dropped_fsync_injected++;
            if (st->eintr) eintr_injected++;
            /* Torn superblock write: half sector reaches platter -> CRC32C fails on reload. */
            if (st->torn) {
                if (is_b && pending_b) memcpy(disk_b, cache_b, 256);
                if (!is_b && pending_a) memcpy(disk_a, cache_a, 256);
            }
            /* Volatile write cache lost on power cut. */
            pending_a = 0;
            pending_b = 0;
            if (st->epoch > durable_epoch) durable_epoch = st->epoch;
        } else if (strcmp(st->action, "recover_superblock") == 0) {
            uint64_t ep_a = 0, seq_a = 0, ep_b = 0, seq_b = 0;
            int ok_a = decode_sb(disk_a, &ep_a, &seq_a);
            int ok_b = decode_sb(disk_b, &ep_b, &seq_b);
            if (ok_a && ok_b) {
                recovered_epoch = (seq_a >= seq_b) ? ep_a : ep_b;
            } else if (ok_a) {
                recovered_epoch = ep_a;
            } else if (ok_b) {
                recovered_epoch = ep_b;
            } else {
                recovered_epoch = 0;
            }
        } else if (strcmp(st->action, "remount") == 0) {
            if (recovered_epoch < durable_epoch ||
                (recovered_epoch != 0 && recovered_epoch < floor_epoch)) {
                violation_reproduced = 1;
            }
        } else if (strcmp(st->action, "commit_epoch") == 0) {
            if (fd >= 0) (void)fsync(fd);
            if (st->dropped) {
                dropped_fsync_injected++;
            } else {
                if (pending_a) { memcpy(disk_a, cache_a, AB_SECTOR_SIZE); pending_a = 0; }
                if (pending_b) { memcpy(disk_b, cache_b, AB_SECTOR_SIZE); pending_b = 0; }
                if (st->epoch > durable_epoch) durable_epoch = st->epoch;
                if (st->epoch > floor_epoch) floor_epoch = st->epoch;
            }
        }

        h0 = fnv1a_step(h0, ((uint64_t)i << 32) ^ st->epoch ^ recovered_epoch);
        h1 = fnv1a_step(h1, durable_epoch ^ floor_epoch ^ ((uint64_t)dropped_fsync_injected << 8));
        h2 = fnv1a_step(h2, ((uint64_t)eintr_injected << 16) ^ power_loss_faults ^ sched.schedule_seed);
        h3 = fnv1a_step(h3, (uint64_t)violation_reproduced ^ h0 ^ h1 ^ h2);
    }

    if (recovered_epoch < durable_epoch) {
        violation_reproduced = 1;
    }
    if (fd >= 0) close(fd);

    printf("logos: summary steps=%u epoch=%llu recovered_epoch=%llu durable_epoch=%llu "
           "dropped_fsync_injected=%u eintr_injected=%u power_loss_faults=%u "
           "violation_reproduced=%d violated_invariant=%s "
           "trace_digest=sha256:%016llx%016llx%016llx%016llx\n",
           sched.step_count,
           (unsigned long long)(max_epoch ? max_epoch : 1ULL),
           (unsigned long long)recovered_epoch,
           (unsigned long long)durable_epoch,
           dropped_fsync_injected,
           eintr_injected,
           power_loss_faults,
           violation_reproduced,
           violation_reproduced ? sched.violated_invariant : "none",
           (unsigned long long)h0,
           (unsigned long long)h1,
           (unsigned long long)h2,
           (unsigned long long)h3);
    fflush(stdout);
    return 0;
}
"""

_NONDET_SUPERBLOCK_C = r"""
#include <stdio.h>
#include <unistd.h>

int main(void) {
    printf("logos: summary steps=2 epoch=1 recovered_epoch=0 durable_epoch=1 "
           "dropped_fsync_injected=1 eintr_injected=0 power_loss_faults=1 "
           "violation_reproduced=1 violated_invariant=nondet_pid_%ld\n",
           (long)getpid());
    return 0;
}
"""


def _make_superblock_witness(*, solver="TLC", with_digest=True, clean=False):
    if clean:
        doc = {
            "schema": "logos.witness-v1",
            "witness_kind": "state_trace",
            "source_receipt_id": "rcpt_logos_sb_clean_001",
            "spec_name": "SuperblockRecovery",
            "solver": solver,
            "violated_invariant": "CheckpointSurvives",
            "states": [
                {"pc": "idle", "epoch": 0, "slot": 0, "copy": "superA", "durable": 0, "floor": 0},
                {"pc": "super", "epoch": 1, "slot": 0, "copy": "superA", "durable": 0, "floor": 0},
                {"pc": "quiesce", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 1, "barrier": True},
                {"pc": "idle", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 1},
                {"pc": "recovered", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 1},
                {"pc": "mounted", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 1},
            ],
            "transitions": [
                {"index": 0, "action": "write_superblock", "from_state": 0, "to_state": 1, "params": {"epoch": 1, "slot": 0, "copy": "superA"}},
                {"index": 1, "action": "fsync_superblock", "from_state": 1, "to_state": 2, "params": {"epoch": 1, "slot": 0, "copy": "superA", "barrier": True}},
                {"index": 2, "action": "commit_epoch", "from_state": 2, "to_state": 3, "params": {"epoch": 1, "slot": 0, "copy": "superA"}},
                {"index": 3, "action": "recover_superblock", "from_state": 3, "to_state": 4, "params": {"epoch": 1, "slot": 0, "copy": "superA"}},
                {"index": 4, "action": "remount", "from_state": 4, "to_state": 5, "params": {"epoch": 1, "slot": 0, "copy": "superA"}},
            ],
        }
    else:
        doc = {
            "schema": "logos.witness-v1",
            "witness_kind": "state_trace",
            "source_receipt_id": "rcpt_logos_01JG9SUPERBLOCK01",
            "spec_name": "SuperblockRecovery",
            "solver": solver,
            "violated_invariant": "CheckpointSurvives",
            "states": [
                {"pc": "idle", "epoch": 0, "slot": 0, "copy": "superA", "durable": 0, "floor": 0},
                {"pc": "super", "epoch": 1, "slot": 0, "copy": "superA", "durable": 0, "floor": 0},
                {"pc": "barrier", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 0, "barrier": False},
                {"pc": "off", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 0},
                {"pc": "recover", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 0},
                {"pc": "remount", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 0},
                {"pc": "idle", "epoch": 1, "slot": 0, "copy": "superA", "durable": 1, "floor": 0},
            ],
            "transitions": [
                {"index": 0, "action": "write_superblock", "from_state": 0, "to_state": 1, "params": {"epoch": 1, "slot": 0, "copy": "superA"}},
                {"index": 1, "action": "fsync_superblock", "from_state": 1, "to_state": 2, "params": {"epoch": 1, "slot": 0, "copy": "superA", "dropped": True, "eintr": True}},
                {"index": 2, "action": "crash_before_barrier", "from_state": 2, "to_state": 3, "params": {"epoch": 1, "slot": 0, "copy": "superA", "torn": True, "tear_sector": "superA"}},
                {"index": 3, "action": "recover_superblock", "from_state": 3, "to_state": 4, "params": {"epoch": 1, "slot": 0, "copy": "superA"}},
                {"index": 4, "action": "remount", "from_state": 4, "to_state": 5, "params": {"epoch": 1, "slot": 0, "copy": "superA"}},
                {"index": 5, "action": "commit_epoch", "from_state": 5, "to_state": 6, "params": {"epoch": 1, "slot": 0, "copy": "superA", "dropped": True}},
            ],
        }
    if with_digest:
        doc["digest"] = canonical_digest(doc)
    return doc


def _build_binary(workdir, *, compiler="gcc", static=False, nondet=False):
    lw.write_logos_witness_header(str(workdir / "laplace_logos_witness.h"))
    src = workdir / ("nondet_sb.c" if nondet else "superblock_recovery_node.c")
    src.write_text(_NONDET_SUPERBLOCK_C if nondet else _SUPERBLOCK_RECOVERY_C, encoding="utf-8")
    out_bin = workdir / f"sb_node_{compiler.replace('-', '_')}_{'nondet' if nondet else 'det'}"
    cmd = [compiler, "-O1", "-I", str(workdir), "-o", str(out_bin), str(src)]
    if static:
        cmd.insert(1, "-static")
        cmd.insert(1, "-mtune=generic")
        cmd.insert(1, "-march=x86-64")
    subprocess.run(cmd, check=True)
    return out_bin


def _read_mcp_reply_json(host, reply):
    text = reply["result"]["content"][0]["text"]
    if text.endswith(")]") and "read_spill(" in text:
        chunks = [text.rsplit("\n[", 1)[0]]
        marker = text.rsplit('read_spill(id="', 1)[1]
        spill_id = marker.split('"', 1)[0]
        offset = int(marker.split("offset=", 1)[1].split(")", 1)[0])
        while True:
            page = host.handle({
                "id": 999,
                "method": "tools/call",
                "params": {"name": "read_spill", "arguments": {"id": spill_id, "offset": offset}},
            })
            ptxt = page["result"]["content"][0]["text"]
            body, tail = ptxt.rsplit("\n[", 1)
            chunks.append(body)
            if tail == "the end]":
                break
            offset = int(tail.split("to ", 1)[1].split(" ", 1)[0])
        text = "".join(chunks)
    return json.loads(text)


def _expect_error(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except lw.LogosWitnessError as e:
        return str(e)
    return None


def test_validate_logos_witness_and_fail_closed():
    print("test_validate_logos_witness_and_fail_closed", flush=True)
    for solver in ("TLC", "Apalache", "Z3"):
        w = _make_superblock_witness(solver=solver, with_digest=True)
        norm = lw.validate_logos_witness(w)
        check(
            norm["schema"] == "logos.witness-v1"
            and norm["witness_kind"] == "state_trace"
            and norm["solver"] == solver
            and norm["spec_name"] == "SuperblockRecovery"
            and norm["digest"] == w["digest"],
            f"accepts valid logos.witness-v1 state_trace from {solver}",
        )

    # Raw payload without pre-computed digest gets canonical SHA-256 digest.
    raw_w = _make_superblock_witness(with_digest=False)
    norm_raw = lw.validate_logos_witness(raw_w)
    check(
        norm_raw["digest"].startswith("sha256:") and len(norm_raw["digest"]) == 71,
        "computes canonical SHA-256 digest when witness omits digest",
    )

    # Non-state_trace witness kinds fail closed cleanly (unsat_core, waveform_coi, input_assignment).
    for bad_kind in ("unsat_core", "waveform_coi", "input_assignment", "unknown"):
        bad = {**_make_superblock_witness(with_digest=False), "witness_kind": bad_kind}
        err = _expect_error(lw.validate_logos_witness, bad)
        check(
            err is not None and "state_trace" in err,
            f"fail-closed rejects non-state_trace witness_kind={bad_kind!r}",
        )

    # Missing or empty states[] fails closed cleanly.
    no_states = {k: v for k, v in _make_superblock_witness(with_digest=False).items() if k != "states"}
    empty_states = {**_make_superblock_witness(with_digest=False), "states": []}
    check(
        _expect_error(lw.validate_logos_witness, no_states) is not None
        and _expect_error(lw.validate_logos_witness, empty_states) is not None,
        "fail-closed rejects missing or empty states[]",
    )

    # Missing or empty transitions[] fails closed cleanly.
    no_tr = {k: v for k, v in _make_superblock_witness(with_digest=False).items() if k != "transitions"}
    empty_tr = {**_make_superblock_witness(with_digest=False), "transitions": []}
    check(
        _expect_error(lw.validate_logos_witness, no_tr) is not None
        and _expect_error(lw.validate_logos_witness, empty_tr) is not None,
        "fail-closed rejects missing or empty transitions[]",
    )

    # Missing required metadata, wrong schema, out-of-bounds state index, and tampered digest fail closed.
    base = _make_superblock_witness(with_digest=False)
    for key in ("source_receipt_id", "spec_name", "violated_invariant"):
        missing = {k: v for k, v in base.items() if k != key}
        check(_expect_error(lw.validate_logos_witness, missing) is not None, f"fail-closed rejects missing {key}")

    wrong_schema = {**base, "schema": "logos.counterexample-v1"}
    check(_expect_error(lw.validate_logos_witness, wrong_schema) is not None, "fail-closed rejects wrong schema")

    oob = {
        **base,
        "transitions": [{"index": 0, "action": "write_superblock", "from_state": 0, "to_state": 99}],
    }
    check(_expect_error(lw.validate_logos_witness, oob) is not None, "fail-closed rejects out-of-bounds to_state")

    digested = _make_superblock_witness(with_digest=True)
    tampered = {**digested, "violated_invariant": "TamperedInvariant"}
    err_tamp = _expect_error(lw.validate_logos_witness, tampered)
    check(err_tamp is not None and "digest mismatch" in err_tamp, "fail-closed rejects tampered witness digest")


def test_superblock_recovery_post_pr301_rebind():
    print("test_superblock_recovery_post_pr301_rebind", flush=True)
    witness = _make_superblock_witness(solver="Apalache", with_digest=True)
    s1 = lw.rebind_superblock_recovery(witness)
    s2 = lw.rebind_superblock_recovery(witness)

    check(
        s1["schema"] == "laplace.logos-fault-schedule-v1"
        and s1["rebind_profile"] == "superblock_recovery_post_pr301"
        and s1["digest"] == s2["digest"]
        and s1["digest"] == canonical_digest(s1),
        "SuperblockRecovery rebind produces deterministic canonical schedule digest",
    )
    actions = [t["canonical_action"] for t in s1["transitions"]]
    check(
        actions == list(lw.SUPERBLOCK_RECOVERY_TRANSITIONS),
        "all 6 post-PR#301 SuperblockRecovery transitions rebound in order",
    )
    fault_kinds = {f["kind"] for f in s1["faults"]}
    check(
        "dropped_fsync" in fault_kinds
        and "EINTR" in fault_kinds
        and len(s1["power_loss_barriers"]) == 1
        and s1["power_loss_barriers"][0]["before_barrier"] is True
        and s1["power_loss_barriers"][0]["tear_sector"] == "superA"
        and "--schedule-seed" in s1["cli_flags"]
        and "--power-loss-barrier" in s1["cli_flags"],
        "rebind maps witness to --schedule-seed, dropped_fsync, EINTR, and power-loss barrier faults",
    )
    check(
        set(lw.SUPERBLOCK_UPSTREAM_FILES) <= set(s1["upstream_binding"].keys())
        and all(v.startswith("sha256:") and len(v) == 71 for v in s1["upstream_binding"].values()),
        "rebind binds post-PR#301 Laplace superblock source SHA-256 digests",
    )

    # Legacy SuperblockRecovery.tla action aliases normalize cleanly.
    tla_witness = {
        "schema": "logos.witness-v1",
        "witness_kind": "state_trace",
        "source_receipt_id": "rcpt_logos_tla_alias_01",
        "spec_name": "SuperblockRecovery",
        "solver": "TLC",
        "violated_invariant": "CheckpointSurvives",
        "states": [
            {"pc": "idle", "epoch": 0, "slot": 0},
            {"pc": "super", "epoch": 1, "slot": 0},
            {"pc": "barrier", "epoch": 1, "slot": 0, "barrier": False},
            {"pc": "off", "epoch": 1, "slot": 0},
            {"pc": "idle", "epoch": 1, "slot": 0},
            {"pc": "idle", "epoch": 1, "slot": 0},
        ],
        "transitions": [
            {"index": 0, "action": "WriteSuper", "from_state": 0, "to_state": 1},
            {"index": 1, "action": "FlushSlot", "from_state": 1, "to_state": 2},
            {"index": 2, "action": "PowerCut", "from_state": 2, "to_state": 3},
            {"index": 3, "action": "Reboot", "from_state": 3, "to_state": 4},
            {"index": 4, "action": "Quiesce", "from_state": 4, "to_state": 5},
        ],
    }
    s_tla = lw.rebind_superblock_recovery(tla_witness)
    check(
        [t["canonical_action"] for t in s_tla["transitions"]]
        == ["write_superblock", "fsync_superblock", "crash_before_barrier", "recover_superblock", "commit_epoch"]
        and any(f["kind"] == "dropped_fsync" for f in s_tla["faults"])
        and len(s_tla["power_loss_barriers"]) == 1,
        "legacy SuperblockRecovery.tla actions normalize cleanly to post-PR#301 fault schedule",
    )

    # Unknown SuperblockRecovery transition fails closed.
    bad_tr = {
        **_make_superblock_witness(with_digest=False),
        "transitions": [{"index": 0, "action": "teleport_superblock", "from_state": 0, "to_state": 1}],
    }
    check(
        _expect_error(lw.rebind_superblock_recovery, bad_tr) is not None,
        "fail-closed rejects unknown SuperblockRecovery transition",
    )

    # Wrong spec_name fails closed on rebind_superblock_recovery.
    other_spec = {**_make_superblock_witness(with_digest=False), "spec_name": "GenerationFencing"}
    check(
        _expect_error(lw.rebind_superblock_recovery, other_spec) is not None,
        "fail-closed rejects non-SuperblockRecovery spec_name in rebind_superblock_recovery",
    )


def test_builtin_and_native_host_replay():
    print("test_builtin_and_native_host_replay", flush=True)
    witness = _make_superblock_witness(solver="TLC", with_digest=True)

    # 1. Built-in replay (binary_path=None, cold_runs=3).
    builtin_rec = lw.import_logos_counterexample(witness, binary_path=None, mode="native_host", cold_runs=3)
    _validate_schema(builtin_rec)
    check(
        builtin_rec["execution_mode"] == "native_host"
        and builtin_rec["program"] is None
        and builtin_rec["execution"]["violation_reproduced"] is True
        and builtin_rec["execution"]["violated_invariant"] == "CheckpointSurvives"
        and builtin_rec["execution"]["dropped_fsync_injected"] >= 1
        and builtin_rec["execution"]["eintr_injected"] >= 1
        and builtin_rec["execution"]["power_loss_faults"] == 1
        and builtin_rec["verification"]["cold_runs"] == 3
        and builtin_rec["verification"]["epochs_diverged"] == 0
        and builtin_rec["network_isolated"] is True
        and builtin_rec["digest"] == canonical_digest(builtin_rec),
        "built-in SuperblockRecovery replay emits schema-valid receipt with epochs_diverged == 0",
    )

    # Fail-closed: laplace_vm without binary_path, cold_runs < 2, unsat_core rejected.
    check(
        _expect_error(lw.import_logos_counterexample, witness, binary_path=None, mode="laplace_vm") is not None,
        "fail-closed rejects laplace_vm mode without binary_path",
    )
    check(
        _expect_error(lw.import_logos_counterexample, witness, cold_runs=1) is not None,
        "fail-closed rejects cold_runs < 2",
    )
    unsat = {**_make_superblock_witness(with_digest=False), "witness_kind": "unsat_core"}
    check(
        _expect_error(lw.import_logos_counterexample, unsat) is not None,
        "import_logos_counterexample fails closed on unsat_core witness",
    )

    # 2. Real compiled x86-64 C binary replay in native_host mode across 5 cold runs.
    with tempfile.TemporaryDirectory(prefix="laplace-adr0021-native-") as td:
        d = pathlib.Path(td)
        binary = _build_binary(d, compiler="gcc")
        receipt_path = d / "logos-replay.receipt.json"

        rec = lw.import_logos_counterexample(
            witness,
            binary_path=str(binary),
            mode="native_host",
            cold_runs=5,
            receipt_out=str(receipt_path),
        )
        _validate_schema(rec)
        check(
            rec["execution_mode"] == "native_host"
            and rec["program"] is not None
            and rec["program"]["name"] == binary.name
            and rec["execution"]["violation_reproduced"] is True
            and rec["execution"]["violated_invariant"] == "CheckpointSurvives"
            and rec["execution"]["recovered_epoch"] == 0
            and rec["execution"]["durable_epoch"] == 1
            and rec["execution"]["dropped_fsync_injected"] >= 1
            and rec["execution"]["eintr_injected"] >= 1
            and rec["execution"]["power_loss_faults"] == 1,
            "compiled x86-64 C binary reproduces SuperblockRecovery CheckpointSurvives violation",
        )
        check(
            rec["verification"]["verified"] is True
            and rec["verification"]["cold_runs"] == 5
            and rec["verification"]["epochs_diverged"] == 0
            and rec["digest"] == canonical_digest(rec)
            and receipt_path.is_file(),
            "native_host x86-64 replay verified across 5 cold runs with epochs_diverged == 0",
        )

        # Counterfactual clean witness (barrier enforced, no crash_before_barrier): invariant holds!
        clean_witness = _make_superblock_witness(solver="Z3", with_digest=True, clean=True)
        clean_rec = lw.import_logos_counterexample(
            clean_witness,
            binary_path=str(binary),
            mode="native_host",
            cold_runs=3,
        )
        _validate_schema(clean_rec)
        check(
            clean_rec["execution"]["violation_reproduced"] is False
            and clean_rec["execution"]["recovered_epoch"] == 1
            and clean_rec["execution"]["durable_epoch"] == 1
            and clean_rec["verification"]["epochs_diverged"] == 0,
            "counterfactual clean SuperblockRecovery witness holds with epochs_diverged == 0",
        )

        # Sabotage: non-deterministic binary fails closed with epochs_diverged > 0.
        nondet_bin = _build_binary(d, compiler="gcc", nondet=True)
        err_nd = _expect_error(
            lw.import_logos_counterexample,
            witness,
            binary_path=str(nondet_bin),
            mode="native_host",
            cold_runs=3,
        )
        check(
            err_nd is not None and "epochs_diverged=" in err_nd,
            "sabotage: non-deterministic binary fails closed with epochs_diverged > 0",
        )


def test_cli_laplace_logos_import():
    print("test_cli_laplace_logos_import", flush=True)
    cli = str(ROOT / "tools" / "laplace-logos-import")
    witness = _make_superblock_witness(solver="TLC", with_digest=True)
    unsat = {**_make_superblock_witness(with_digest=False), "witness_kind": "unsat_core"}

    with tempfile.TemporaryDirectory(prefix="laplace-adr0021-cli-") as td:
        d = pathlib.Path(td)
        binary = _build_binary(d, compiler="gcc")
        w_file = d / "witness.json"
        unsat_file = d / "unsat.json"
        norm_file = d / "normalized.json"
        sched_file = d / "schedule.json"
        wire_file = d / "schedule.txt"
        rcpt_file = d / "replay.receipt.json"
        w_file.write_text(json.dumps(witness), encoding="utf-8")
        unsat_file.write_text(json.dumps(unsat), encoding="utf-8")

        r_val = subprocess.run(
            [sys.executable, cli, "validate", "--witness", str(w_file), "--out", str(norm_file)],
            capture_output=True, text=True, check=False,
        )
        r_bad = subprocess.run(
            [sys.executable, cli, "validate", "--witness", str(unsat_file)],
            capture_output=True, text=True, check=False,
        )
        r_reb = subprocess.run(
            [sys.executable, cli, "superblock-rebind", "--witness", str(w_file),
             "--out", str(sched_file), "--wire-out", str(wire_file)],
            capture_output=True, text=True, check=False,
        )
        r_rep = subprocess.run(
            [sys.executable, cli, "replay", "--witness", str(w_file),
             "--binary", str(binary), "--mode", "native_host", "--cold-runs", "3",
             "--receipt", str(rcpt_file)],
            capture_output=True, text=True, check=False,
        )
        check(
            r_val.returncode == 0 and norm_file.is_file()
            and r_bad.returncode != 0 and "state_trace" in r_bad.stderr,
            "CLI validate accepts state_trace and fails closed on unsat_core",
        )
        check(
            r_reb.returncode == 0 and sched_file.is_file() and wire_file.is_file()
            and "LAPLACE_LOGOS_WITNESS_V1" in wire_file.read_text(encoding="utf-8"),
            "CLI superblock-rebind writes JSON fault schedule and wire schedule",
        )
        check(
            r_rep.returncode == 0 and rcpt_file.is_file(),
            f"CLI replay exits 0 and writes receipt (rc={r_rep.returncode})",
        )
        if r_rep.returncode == 0:
            doc = json.loads(r_rep.stdout)
            _validate_schema(doc)
            check(
                doc["execution"]["violation_reproduced"] is True
                and doc["verification"]["cold_runs"] == 3
                and doc["verification"]["epochs_diverged"] == 0,
                "CLI replay emits schema-valid laplace.logos-replay-v1 receipt with epochs_diverged == 0",
            )


def test_mcp_registration_and_invocation():
    print("test_mcp_registration_and_invocation", flush=True)
    check(
        hasattr(aether, "import_logos_counterexample")
        and aether.import_logos_counterexample is lw.import_logos_counterexample,
        "aether.__init__ exports import_logos_counterexample",
    )
    check(
        any(t[0] == "import_logos_counterexample" for t in mcp_tools.TOOLS),
        "aether.mcp_tools.TOOLS registers import_logos_counterexample",
    )
    check(
        any(t[0] == "import_logos_counterexample" for t in mcp_host.HOST_TOOLS),
        "laplace_mcp_host.HOST_TOOLS registers import_logos_counterexample",
    )

    witness = _make_superblock_witness(solver="Apalache", with_digest=True)
    unsat = {**_make_superblock_witness(with_digest=False), "witness_kind": "unsat_core"}

    with tempfile.TemporaryDirectory(prefix="laplace-adr0021-mcp-") as td:
        d = pathlib.Path(td)
        binary = _build_binary(d, compiler="gcc")

        for label, extra in (("Host", ()), ("Host+aether.mcp_tools", mcp_tools.TOOLS)):
            host = mcp_host.Host(extra=extra)
            try:
                listed = [t["name"] for t in host.handle({"id": 1, "method": "tools/list"})["result"]["tools"]]
                check(
                    listed.count("import_logos_counterexample") == 1,
                    f"{label}: tools/list exposes import_logos_counterexample exactly once",
                )

                reply = host.handle({
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "import_logos_counterexample",
                        "arguments": {
                            "witness": witness,
                            "binary_path": str(binary),
                            "mode": "native_host",
                            "cold_runs": 3,
                        },
                    },
                })
                check(not reply["result"]["isError"], f"{label}: MCP import_logos_counterexample succeeds")
                doc = _read_mcp_reply_json(host, reply)
                _validate_schema(doc)
                check(
                    doc["execution"]["violation_reproduced"] is True
                    and doc["verification"]["cold_runs"] == 3
                    and doc["verification"]["epochs_diverged"] == 0,
                    f"{label}: MCP import_logos_counterexample returns schema-valid receipt (epochs_diverged == 0)",
                )

                bad_reply = host.handle({
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "import_logos_counterexample",
                        "arguments": {
                            "witness": unsat,
                            "binary_path": str(binary),
                            "mode": "native_host",
                            "cold_runs": 3,
                        },
                    },
                })
                check(
                    bad_reply["result"]["isError"] is True,
                    f"{label}: MCP import_logos_counterexample fails closed on unsat_core",
                )
            finally:
                host.close()


def _can_run_vm():
    return (
        os.path.isfile(lfp.default_kernel())
        and shutil.which(lfp.qemu_bin()) is not None
        and shutil.which("musl-gcc") is not None
    )


def test_laplace_vm_superblock_recovery_replay():
    print("test_laplace_vm_superblock_recovery_replay", flush=True)
    if "--unit-only" in sys.argv[1:]:
        print("  skip --unit-only active", flush=True)
        return
    if not _can_run_vm():
        print("  skip Laplace VM kernel/QEMU/musl-gcc unavailable", flush=True)
        return

    witness = _make_superblock_witness(solver="TLC", with_digest=True)

    with tempfile.TemporaryDirectory(prefix="laplace-adr0021-vm-") as td:
        d = pathlib.Path(td)
        static_elf = _build_binary(d, compiler="musl-gcc", static=True)
        bundle_path = d / "logos-superblock-recovery.laplace"

        rec = lw.import_logos_counterexample(
            witness,
            binary_path=str(static_elf),
            mode="laplace_vm",
            cold_runs=3,
            bundle_out=str(bundle_path),
            dir=str(d),
            timeout=90.0,
        )
        _validate_schema(rec)
        check(
            rec["execution_mode"] == "laplace_vm"
            and rec["execution"]["violation_reproduced"] is True
            and rec["execution"]["violated_invariant"] == "CheckpointSurvives"
            and rec["execution"]["recovered_epoch"] == 0
            and rec["execution"]["durable_epoch"] == 1
            and rec["execution"]["power_loss_faults"] == 1,
            "Laplace VM: fault_schedule_probe reproduces SuperblockRecovery violation inside -nic none VM",
        )
        check(
            rec["verification"]["verified"] is True
            and rec["verification"]["cold_runs"] == 3
            and rec["verification"]["epochs_diverged"] == 0
            and rec["network_isolated"] is True
            and rec["bundle"] is not None
            and bundle_path.is_file(),
            "Laplace VM: .laplace bundle verified across 3 cold boots with epochs_diverged == 0",
        )


def main():
    test_validate_logos_witness_and_fail_closed()
    test_superblock_recovery_post_pr301_rebind()
    test_builtin_and_native_host_replay()
    test_cli_laplace_logos_import()
    test_mcp_registration_and_invocation()
    if "--unit-only" not in sys.argv[1:]:
        test_laplace_vm_superblock_recovery_replay()
    print("test_adr0021_logos_witness: " + (f"{FAILS} FAILED" if FAILS else "all ok"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
