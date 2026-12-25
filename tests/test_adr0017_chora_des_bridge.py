#!/usr/bin/env python3
"""ADR-0017 LAPLACE-310 Macro-to-Micro Chora DES <-> Laplace bridge tests (KrasForge/Laplace#318):

  1. Latency-histogram exporter (`export_latency_histogram_to_chora_model`):
     - Quantiles (`p50/p95/p99`), monotonic empirical bucket CDF, SHA-256
       measurement digest stability & mutation sensitivity.
     - Provenance tagging (`metron_attested`, `ast_extracted`) and `CHORA-INV-03`
       rejection of disallowed `caller_assumed`.
  2. Chora `des_calendar` race searcher (`search_des_race_witness`):
     - Fail-closed pre-flight gates: `unbound` -> `needs_parameters` (`trajectories_executed == 0`);
       disallowed `caller_assumed` -> `provenance_rejected` (`trajectories_executed == 0`).
     - Injectable `:8200 /v2/model/sweep` HTTP transport + W3C `traceparent` propagation.
     - Deterministic local priority-heap DES calendar fallback with bit-identical
       `output_sha256` & `witness["digest"]` across repeated runs.
     - Safe regime (`verified_envelope`, `witness is None`) vs. tight-lease regime
       (`invariant_violated`, minimal `chora.witness-v1` split-brain schedule).
  3. Witness-to-`fault_schedule_probe` translator (`translate_witness_to_fault_schedule`):
     - Exact `--schedule-seed`, `sched_quantum`, `EINTR` / `dropped_fsync` `FaultSpec`s,
       and tamper detection on witness digest.
  4. End-to-end replay on a real compiled x86-64 C binary (`replay_chora_witness_on_binary`):
     - Deterministically reproduces the seeded lease-expiry vs. `fsync`-stall split-brain
       bug across 5 repeated cold runs with `epochs_diverged == 0`, schema-valid
       `laplace.chora-des-replay-v1` receipt, counterfactual clean baseline, and
       non-determinism sabotage rejection.
  5. Real Laplace VM (`mode="laplace_vm"`, `fault_schedule_probe`, `-nic none`, `.laplace`
     bundle verified across cold boots with `epochs_diverged == 0`) when not `--unit-only`.
  6. CLI `tools/laplace-chora-bridge` (`export-histogram`, `search-race`, `replay-witness`)
     and MCP tool `replay_chora_des_witness` (`aether/__init__.py`, `aether/mcp_tools.py`,
     `tools/laplace_mcp_host.py`).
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
from aether import chora_des_bridge as cdb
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


def _validate_schema(doc, schema_name="laplace.chora-des-replay-v1.json"):
    schema_path = ROOT / "schemas" / schema_name
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if jsonschema is not None:
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.validate(doc, schema)
    else:
        assert doc.get("schema") == schema["properties"]["schema"]["const"]
        for req in schema.get("required", []):
            assert req in doc, f"missing required key {req}"


# Real x86-64 C storage node implementing a lease-protected WAL fsync path with a
# seeded stale-epoch write bug:
#   - Primary acquires lease epoch 1 (valid for lease_ttl_ms) and holds mutex for lock_hold_ms.
#   - Primary writes a WAL record and invokes real fsync(fd).
#   - Under Chora witness fault schedule (EINTR + fsync tail stall), primary's total stall
#     exceeds lease_ttl_ms; coordinator expires epoch 1 and grants epoch 2 to secondary.
#   - Seeded bug: primary wakes from fsync and commits under stale epoch 1 without
#     re-checking the active lease epoch -> deterministic split-brain!
_LEASE_FSYNC_NODE_C = r"""
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "laplace_chora_des_bridge.h"

static uint64_t fnv1a_step(uint64_t h, uint64_t v) {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

int main(void) {
    const char* sched_path = getenv("LAPLACE_CHORA_FAULT_SCHEDULE");
    laplace_chora_schedule_t sched;
    uint64_t steps = 0;
    uint64_t t_us = 0;
    uint64_t lease_ttl_us = 0;
    uint64_t lock_hold_us = 0;
    uint64_t fsync_stall_us = 0;
    uint64_t eintr_backoff_us = 0;
    uint32_t eintr_injected = 0;
    uint32_t primary_epoch = 1;
    uint32_t active_lease_epoch = 1;
    uint32_t secondary_epoch = 0;
    int split_brain = 0;
    int fd;
    const char wal_rec[] = "EPOCH1_WAL_COMMIT_FRAME\n";
    uint64_t h0 = 14695981039346656037ULL;
    uint64_t h1 = 0x9e3779b97f4a7c15ULL;
    uint64_t h2 = 0xcbf29ce484222325ULL;
    uint64_t h3 = 0x517cc1b727220a95ULL;

    if (!sched_path || laplace_chora_load_schedule(sched_path, &sched) != 0) {
        fprintf(stderr, "failed to load LAPLACE_CHORA_FAULT_SCHEDULE\n");
        return 2;
    }

    lease_ttl_us = (uint64_t)(sched.lease_ttl_ms * 1000.0 + 0.5);
    lock_hold_us = (uint64_t)(sched.lock_hold_ms * 1000.0 + 0.5);
    fsync_stall_us = (uint64_t)(sched.fsync_stall_ms * 1000.0 + 0.5);
    eintr_backoff_us = (uint64_t)(sched.eintr_backoff_ms * 1000.0 + 0.5);

    /* Step 1: Primary acquires lease epoch=1 and mutex lock. */
    steps++;
    t_us += lock_hold_us;
    h0 = fnv1a_step(h0, (steps << 32) ^ t_us ^ primary_epoch);

    /* Step 2: Primary writes WAL record and invokes real fsync(). */
    fd = open("wal.dat", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fd = open("/tmp/wal.dat", O_RDWR | O_CREAT | O_TRUNC, 0644);
    }
    if (fd >= 0) {
        ssize_t wr = write(fd, wal_rec, sizeof(wal_rec) - 1);
        (void)wr;
        errno = 0;
        int rc = fsync(fd);
        if (rc < 0 && errno == EINTR) {
            eintr_injected++;
            (void)fsync(fd);
        }
        close(fd);
    }

    /* Apply deterministic Chora witness EINTR + fsync stall timing. */
    if (sched.eintr_count > 0) {
        if (eintr_injected < sched.eintr_count) {
            eintr_injected = sched.eintr_count;
        }
        steps++;
        t_us += eintr_backoff_us;
    }
    steps++;
    t_us += fsync_stall_us;
    h1 = fnv1a_step(h1, t_us ^ ((uint64_t)eintr_injected << 16) ^ sched.schedule_seed);

    /* Step 3: Coordinator lease expiry check while primary was stalled in fsync. */
    steps++;
    if (t_us > lease_ttl_us) {
        active_lease_epoch = 2;
        secondary_epoch = 2;
    }
    h2 = fnv1a_step(h2, ((uint64_t)active_lease_epoch << 8) ^ secondary_epoch ^ sched.trajectory_id);

    /* Step 4: Seeded bug - primary commits with stale primary_epoch without re-validating lease. */
    steps++;
    if (primary_epoch != active_lease_epoch) {
        split_brain = 1;
    }
    h3 = fnv1a_step(h3, (uint64_t)split_brain ^ (uint64_t)sched.sched_quantum ^ h0 ^ h1 ^ h2);

    printf("des: summary steps=%llu primary_epoch=%u secondary_epoch=%u "
           "lease_ttl_ms=%.6f fsync_stall_ms=%.6f eintr_injected=%u "
           "bug_reproduced=%d split_brain=%d violation=%s violation_kind=%s "
           "trace_digest=sha256:%016llx%016llx%016llx%016llx\n",
           (unsigned long long)steps,
           primary_epoch,
           secondary_epoch,
           sched.lease_ttl_ms,
           sched.fsync_stall_ms,
           eintr_injected,
           split_brain,
           split_brain,
           split_brain ? "stale_primary_epoch1_commit_while_secondary_holds_epoch2" : "none",
           split_brain ? "split_brain" : "none",
           (unsigned long long)h0,
           (unsigned long long)h1,
           (unsigned long long)h2,
           (unsigned long long)h3);
    fflush(stdout);
    return 0;
}
"""

_NONDET_NODE_C = r"""
#include <stdio.h>
#include <unistd.h>

int main(void) {
    printf("des: summary steps=2 primary_epoch=1 secondary_epoch=2 bug_reproduced=1 "
           "split_brain=1 violation=nondet_pid_%ld violation_kind=split_brain\n",
           (long)getpid());
    return 0;
}
"""

# Measured Laplace syscall / fsync / lock-hold latency corpus (ms):
# Heavy-tailed fsync histogram (p50 ~ 3ms, p95 ~ 48ms, p99 ~ 85ms) vs tight 40ms lease TTL.
_SAMPLE_HISTOGRAMS = {
    "fsync": [
        1.2, 1.5, 1.8, 2.0, 2.1, 2.3, 2.5, 2.8, 3.0, 3.2,
        3.5, 4.0, 4.5, 5.2, 6.0, 7.5, 9.0, 12.0, 48.0, 85.0,
    ],
    "lock_hold": [
        0.4, 0.5, 0.6, 0.7, 0.8, 1.0, 1.1, 1.2, 1.5, 1.8,
        2.0, 2.4, 2.8, 3.2, 3.6, 4.0, 4.5, 5.0, 6.2, 8.0,
    ],
    "syscall": [
        0.1, 0.2, 0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1.0, 1.4,
    ],
}


def _build_binary(workdir, *, compiler="gcc", static=False, nondet=False):
    cdb.write_chora_des_bridge_header(str(workdir / "laplace_chora_des_bridge.h"))
    src = workdir / ("nondet_node.c" if nondet else "lease_fsync_node.c")
    src.write_text(_NONDET_NODE_C if nondet else _LEASE_FSYNC_NODE_C, encoding="utf-8")
    out_bin = workdir / f"lease_node_{compiler.replace('-', '_')}_{'nondet' if nondet else 'det'}"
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


def test_latency_histogram_export_and_provenance():
    print("test_latency_histogram_export_and_provenance", flush=True)
    model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        model_id="wal_lease_fsync_race",
        source_kind="metron_attested",
        source_ref="metron://laplace/fsync_hist_2026",
        lease_ttl_ms=40.0,
        master_seed=20261225,
        trajectories=400,
    )
    check(model["schema"] == "chora.model-v1" and model["mode"] == "des_calendar",
          "exported model has chora.model-v1 schema and mode=des_calendar")
    check(model["measurement_digest"].startswith("sha256:") and len(model["measurement_digest"]) == 71,
          "exported model carries canonical SHA-256 measurement_digest")
    check(model["model_sha256"].startswith("sha256:") and len(model["model_sha256"]) == 71,
          "exported model carries canonical SHA-256 model_sha256")

    fsync_h = model["histograms"]["fsync"]
    check(fsync_h["p50_ms"] < fsync_h["p95_ms"] < fsync_h["p99_ms"] <= fsync_h["max_ms"],
          "fsync histogram quantiles are strictly ordered (p50 < p95 < p99 <= max)")
    cdfs = [b["cdf"] for b in fsync_h["buckets"]]
    check(all(0.0 <= cdfs[i] <= cdfs[i + 1] <= 1.0 for i in range(len(cdfs) - 1)) and cdfs[-1] == 1.0,
          "empirical bucket CDF is monotonically non-decreasing and ends at 1.0")
    check(
        all(p["source_kind"] == "metron_attested" and p["source_digest"] == model["measurement_digest"]
            for p in model["parameters"].values()),
        "every exported parameter is provenance-tagged with source_kind and measurement_digest",
    )

    # ast_extracted source_kind also supported; mutating 1 latency sample changes measurement_digest.
    mutated = {** _SAMPLE_HISTOGRAMS, "fsync": [*_SAMPLE_HISTOGRAMS["fsync"][:-1], 86.0]}
    model_ast = cdb.export_latency_histogram_to_chora_model(
        mutated,
        model_id="wal_lease_fsync_race",
        source_kind="ast_extracted",
        source_ref="repo://Laplace/kernel/fsync.c#L42",
        lease_ttl_ms=40.0,
        master_seed=20261225,
        trajectories=400,
    )
    check(
        model_ast["measurement_digest"] != model["measurement_digest"]
        and model_ast["model_sha256"] != model["model_sha256"]
        and model_ast["parameters"]["lease_ttl_ms"]["source_kind"] == "ast_extracted",
        "ast_extracted supported and mutating 1 sample invalidates measurement_digest & model_sha256",
    )

    # Event-list input format (syscall trace events in ns/ms) works seamlessly.
    events_model = cdb.export_latency_histogram_to_chora_model(
        [
            {"syscall": "fsync", "latency_ns": 2_500_000},
            {"syscall": "fsync", "latency_ms": 62.0},
            {"syscall": "futex", "latency_us": 3500},
        ],
        source_kind="metron_attested",
        lease_ttl_ms=30.0,
    )
    check(
        events_model["histograms"]["fsync"]["count"] == 2
        and events_model["parameters"]["lock_hold_p50_ms"]["value"] == 3.5,
        "syscall event-list latency input normalizes ns/us/ms into fsync & lock_hold histograms",
    )

    # CHORA-INV-03: caller_assumed rejected when allow_caller_assumed=False.
    rejected = False
    try:
        cdb.export_latency_histogram_to_chora_model(
            _SAMPLE_HISTOGRAMS,
            source_kind="caller_assumed",
            allow_caller_assumed=False,
        )
    except cdb.ChoraDesBridgeError:
        rejected = True
    check(rejected, "CHORA-INV-03: caller_assumed fails closed when allow_caller_assumed=False")


def test_chora_des_searcher_gates_transport_and_determinism():
    print("test_chora_des_searcher_gates_transport_and_determinism", flush=True)
    # 1. CHORA-INV-03 unbound parameter halts before trajectory 0 -> needs_parameters.
    unbound_model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        source_kind="metron_attested",
        lease_ttl_ms="unbound",
        trajectories=500,
    )
    res_unbound = cdb.search_des_race_witness(unbound_model, endpoint=None)
    check(
        res_unbound["receipt"]["status"] == "needs_parameters"
        and res_unbound["receipt"]["trajectories_executed"] == 0
        and res_unbound["receipt"]["missing_parameters"] == ["lease_ttl_ms"]
        and res_unbound["witness"] is None,
        "CHORA-INV-03: unbound parameter halts before trajectory 0 with status=needs_parameters",
    )

    # 2. CHORA-INV-03 disallowed caller_assumed halts before trajectory 0 -> provenance_rejected.
    bad_prov_model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        source_kind="metron_attested",
        lease_ttl_ms=40.0,
        extra_parameters={
            "guessed_jitter_ms": {"type": "f64", "value": 12.0, "source_kind": "caller_assumed"},
        },
    )
    res_prov = cdb.search_des_race_witness(bad_prov_model, endpoint=None)
    check(
        res_prov["receipt"]["status"] == "provenance_rejected"
        and res_prov["receipt"]["trajectories_executed"] == 0
        and res_prov["receipt"]["rejected_parameters"] == ["guessed_jitter_ms"]
        and res_prov["witness"] is None,
        "CHORA-INV-03: disallowed caller_assumed halts before trajectory 0 with status=provenance_rejected",
    )

    # 3. Safe counterfactual regime (lease_ttl_ms >> max fsync + max lock_hold + backoff) -> verified_envelope.
    safe_model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        source_kind="metron_attested",
        lease_ttl_ms=500.0,
        master_seed=20261225,
        trajectories=400,
    )
    res_safe = cdb.search_des_race_witness(safe_model, endpoint=None)
    check(
        res_safe["receipt"]["status"] == "verified_envelope"
        and res_safe["receipt"]["violations_found"] == 0
        and res_safe["receipt"]["quantiles"]["margin_ms_min"] > 0.0
        and res_safe["witness"] is None,
        "safe lease TTL regime returns status=verified_envelope with zero violations",
    )

    # 4. Violating tight-lease regime isolates minimal chora.witness-v1 deterministically.
    race_model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        model_id="wal_lease_fsync_race",
        source_kind="metron_attested",
        lease_ttl_ms=40.0,
        eintr_rate=0.35,
        eintr_retry_backoff_ms=6.0,
        master_seed=20261225,
        trajectories=600,
    )
    run1 = cdb.search_des_race_witness(race_model, endpoint=None)
    run2 = cdb.search_des_race_witness(race_model, endpoint=None)
    w1 = run1["witness"]
    check(
        run1["receipt"]["status"] == "invariant_violated"
        and w1 is not None
        and w1["schema"] == "chora.witness-v1"
        and w1["violation_kind"] == "split_brain"
        and w1["invariant_margin_ms"] < 0.0
        and len(w1["ordered_events"]) >= 5,
        "tight lease TTL regime isolates minimal violating chora.witness-v1 split-brain schedule",
    )
    check(
        run1["receipt"]["output_sha256"] == run2["receipt"]["output_sha256"]
        and w1["digest"] == run2["witness"]["digest"]
        and w1["trajectory_id"] == run2["witness"]["trajectory_id"],
        "CHORA-INV-04: local DES calendar priority-heap sweep is bit-identical across runs",
    )

    # 5. Injectable :8200 /v2/model/sweep transport + W3C traceparent propagation.
    seen = {}

    def mock_chora_transport(endpoint, payload, headers, timeout):
        seen["endpoint"] = endpoint
        seen["schema"] = payload["schema"]
        seen["mode"] = payload["mode"]
        seen["traceparent"] = headers.get("traceparent")
        seen["meta_tp"] = (payload.get("_meta") or {}).get("traceparent")
        return {
            "receipt": {
                **run1["receipt"],
                "search_backend": "chora_http",
            },
            "witness": w1,
        }

    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    remote_res = cdb.search_des_race_witness(
        race_model,
        endpoint="http://127.0.0.1:8200/v2/model/sweep",
        transport=mock_chora_transport,
        fallback_local=False,
        traceparent=tp,
    )
    check(
        seen["endpoint"] == "http://127.0.0.1:8200/v2/model/sweep"
        and seen["schema"] == "chora.model-v1"
        and seen["mode"] == "des_calendar"
        and seen["traceparent"] == tp
        and seen["meta_tp"] == tp
        and remote_res["receipt"]["search_backend"] == "chora_http"
        and remote_res["witness"]["digest"] == w1["digest"],
        "injectable :8200 /v2/model/sweep transport propagates chora.model-v1 + traceparent and decodes witness",
    )

    # 6. Transport failure falls back cleanly to local DES calendar when fallback_local=True,
    #    and fails closed when fallback_local=False.
    def broken_transport(_ep, _payload, _headers, _timeout):
        raise ConnectionRefusedError("chora :8200 offline")

    fb_res = cdb.search_des_race_witness(
        race_model,
        transport=broken_transport,
        fallback_local=True,
    )
    check(
        fb_res["receipt"]["search_backend"] == "local_des_calendar"
        and "chora :8200 offline" in fb_res["receipt"].get("fallback_reason", "")
        and fb_res["witness"]["digest"] == w1["digest"],
        "unreachable :8200 falls back cleanly to deterministic local DES calendar searcher",
    )

    fail_closed = False
    try:
        cdb.search_des_race_witness(race_model, transport=broken_transport, fallback_local=False)
    except cdb.ChoraDesBridgeError:
        fail_closed = True
    check(fail_closed, "unreachable :8200 fails closed when fallback_local=False")


def test_translate_and_replay_real_x86_64_binary():
    print("test_translate_and_replay_real_x86_64_binary", flush=True)
    race_model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        model_id="wal_lease_fsync_race",
        source_kind="metron_attested",
        lease_ttl_ms=40.0,
        eintr_rate=1.0,
        eintr_retry_backoff_ms=6.0,
        master_seed=20261225,
        trajectories=400,
    )
    sweep = cdb.search_des_race_witness(race_model, endpoint=None)
    witness = sweep["witness"]
    sched = cdb.translate_witness_to_fault_schedule(witness)

    check(
        sched["schema"] == "laplace.chora-fault-schedule-v1"
        and "--schedule-seed" in sched["cli_flags"]
        and any(f["kind"] == "EINTR" for f in sched["faults"])
        and any(f["kind"] == "dropped_fsync" for f in sched["faults"])
        and sched["digest"] == canonical_digest(sched),
        "witness translates into deterministic fault_schedule_probe --schedule-seed + EINTR/fsync schedule",
    )

    # Tampered witness digest fails closed.
    tampered_rejected = False
    try:
        cdb.translate_witness_to_fault_schedule({**witness, "trajectory_id": witness["trajectory_id"] + 1})
    except cdb.ChoraDesBridgeError:
        tampered_rejected = True
    check(tampered_rejected, "tampered chora.witness-v1 digest fails closed")

    with tempfile.TemporaryDirectory(prefix="laplace-adr0017-") as td:
        d = pathlib.Path(td)
        binary = _build_binary(d, compiler="gcc")

        # 1. Replay violating Chora witness on the compiled x86-64 binary across 5 cold runs!
        receipt_path = d / "chora-des-replay.receipt.json"
        rec = cdb.replay_chora_witness_on_binary(
            str(binary),
            witness,
            verify_runs=5,
            mode="native_host",
            receipt_out=str(receipt_path),
        )
        _validate_schema(rec)
        check(
            rec["execution"]["bug_reproduced"] is True
            and rec["execution"]["violation_kind"] == "split_brain"
            and rec["execution"]["primary_epoch"] == 1
            and rec["execution"]["secondary_epoch"] == 2
            and rec["execution"]["eintr_injected"] >= 1,
            "compiled x86-64 binary deterministically reproduces lease-vs-fsync split-brain bug",
        )
        check(
            rec["verification"]["verified"] is True
            and rec["verification"]["cold_runs"] == 5
            and rec["verification"]["epochs_diverged"] == 0
            and rec["network_isolated"] is True
            and rec["digest"] == canonical_digest(rec)
            and receipt_path.is_file(),
            "replay verified across 5 cold runs with epochs_diverged == 0 and schema-valid canonical receipt",
        )

        # 2. Counterfactual clean schedule (lease_ttl_ms > total stall): zero split-brain!
        clean_witness = {
            **witness,
            "invariant_margin_ms": 400.0,
            "parameter_point": {
                **witness["parameter_point"],
                "lease_ttl_ms": 500.0,
                "fsync_stall_ms": 3.0,
                "lock_hold_ms": 1.0,
                "eintr_count": 0,
                "eintr_backoff_ms": 0.0,
            },
        }
        clean_witness["digest"] = canonical_digest(clean_witness)
        clean_rec = cdb.replay_chora_witness_on_binary(
            str(binary),
            clean_witness,
            verify_runs=2,
            mode="native_host",
        )
        _validate_schema(clean_rec)
        check(
            clean_rec["execution"]["bug_reproduced"] is False
            and clean_rec["execution"]["secondary_epoch"] == 0
            and clean_rec["verification"]["epochs_diverged"] == 0,
            "counterfactual clean schedule produces bug_reproduced=False with epochs_diverged == 0",
        )

        # 3. Sabotage: non-deterministic binary fails closed with epochs_diverged > 0.
        nondet_bin = _build_binary(d, compiler="gcc", nondet=True)
        nondet_rejected = False
        try:
            cdb.replay_chora_witness_on_binary(str(nondet_bin), witness, verify_runs=3, mode="native_host")
        except cdb.ChoraDesBridgeError as e:
            nondet_rejected = "epochs_diverged=" in str(e)
        check(nondet_rejected, "sabotage: non-deterministic binary fails closed with epochs_diverged > 0")

        # 4. End-to-end CLI pipeline: export-histogram -> search-race -> replay-witness.
        hist_file = d / "hist.json"
        model_file = d / "model.json"
        witness_file = d / "witness.json"
        cli_receipt_file = d / "cli_replay.json"
        hist_file.write_text(json.dumps(_SAMPLE_HISTOGRAMS), encoding="utf-8")

        cli = str(ROOT / "tools" / "laplace-chora-bridge")
        r_exp = subprocess.run(
            [
                sys.executable, cli, "export-histogram",
                "--input", str(hist_file),
                "--source-kind", "metron_attested",
                "--lease-ttl-ms", "40.0",
                "--eintr-rate", "1.0",
                "--trajectories", "400",
                "--out", str(model_file),
            ],
            capture_output=True, text=True, check=False,
        )
        r_srch = subprocess.run(
            [
                sys.executable, cli, "search-race",
                "--model", str(model_file),
                "--no-http",
                "--witness-out", str(witness_file),
            ],
            capture_output=True, text=True, check=False,
        )
        r_rep = subprocess.run(
            [
                sys.executable, cli, "replay-witness",
                "--witness", str(witness_file),
                "--verify-runs", "3",
                "--mode", "native_host",
                "--receipt", str(cli_receipt_file),
                str(binary),
            ],
            capture_output=True, text=True, check=False,
        )
        check(
            r_exp.returncode == 0 and r_srch.returncode == 0 and r_rep.returncode == 0
            and model_file.is_file() and witness_file.is_file() and cli_receipt_file.is_file(),
            f"CLI pipeline export-histogram -> search-race -> replay-witness exits 0 "
            f"(rc={r_exp.returncode},{r_srch.returncode},{r_rep.returncode})",
        )
        if r_rep.returncode == 0:
            cli_doc = json.loads(r_rep.stdout)
            _validate_schema(cli_doc)
            check(
                cli_doc["execution"]["bug_reproduced"] is True
                and cli_doc["verification"]["cold_runs"] == 3
                and cli_doc["verification"]["epochs_diverged"] == 0,
                "CLI replay-witness emits schema-valid receipt reproducing split-brain with epochs_diverged == 0",
            )


def test_mcp_registration_and_invocation():
    print("test_mcp_registration_and_invocation", flush=True)
    check(
        hasattr(aether, "export_latency_histogram_to_chora_model")
        and hasattr(aether, "search_des_race_witness")
        and hasattr(aether, "translate_witness_to_fault_schedule")
        and hasattr(aether, "replay_chora_witness_on_binary")
        and aether.replay_chora_witness_on_binary is cdb.replay_chora_witness_on_binary,
        "aether.__init__ exports all ADR-0017 Chora DES bridge entrypoints",
    )
    check(any(t[0] == "replay_chora_des_witness" for t in mcp_tools.TOOLS),
          "aether.mcp_tools.TOOLS registers replay_chora_des_witness")
    check(any(t[0] == "replay_chora_des_witness" for t in mcp_host.HOST_TOOLS),
          "laplace_mcp_host.HOST_TOOLS registers replay_chora_des_witness")

    race_model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        source_kind="metron_attested",
        lease_ttl_ms=40.0,
        eintr_rate=1.0,
        trajectories=300,
    )
    witness = cdb.search_des_race_witness(race_model, endpoint=None)["witness"]

    with tempfile.TemporaryDirectory(prefix="laplace-adr0017-mcp-") as td:
        d = pathlib.Path(td)
        binary = _build_binary(d, compiler="gcc")

        for label, extra in (("Host", ()), ("Host+aether.mcp_tools", mcp_tools.TOOLS)):
            host = mcp_host.Host(extra=extra)
            try:
                listed = [t["name"] for t in host.handle({"id": 1, "method": "tools/list"})["result"]["tools"]]
                check(listed.count("replay_chora_des_witness") == 1,
                      f"{label}: tools/list exposes replay_chora_des_witness exactly once")

                reply = host.handle({
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "replay_chora_des_witness",
                        "arguments": {
                            "program": str(binary),
                            "witness": witness,
                            "verify_runs": 3,
                            "mode": "native_host",
                        },
                    },
                })
                check(not reply["result"]["isError"], f"{label}: MCP replay_chora_des_witness succeeds")
                doc = _read_mcp_reply_json(host, reply)
                _validate_schema(doc)
                check(
                    doc["execution"]["bug_reproduced"] is True
                    and doc["verification"]["epochs_diverged"] == 0
                    and doc["verification"]["cold_runs"] == 3,
                    f"{label}: MCP replay_chora_des_witness returns schema-valid split-brain replay receipt",
                )

                bad_reply = host.handle({
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "replay_chora_des_witness",
                        "arguments": {
                            "program": str(binary),
                            "witness": {**witness, "trajectory_id": 999999},
                            "verify_runs": 2,
                            "mode": "native_host",
                        },
                    },
                })
                check(bad_reply["result"]["isError"] is True,
                      f"{label}: MCP replay_chora_des_witness rejects tampered witness digest")
            finally:
                host.close()


def _can_run_vm():
    return (
        os.path.isfile(lfp.default_kernel())
        and shutil.which(lfp.qemu_bin()) is not None
        and shutil.which("musl-gcc") is not None
    )


def test_laplace_vm_fault_schedule_probe_replay():
    print("test_laplace_vm_fault_schedule_probe_replay", flush=True)
    if "--unit-only" in sys.argv[1:]:
        print("  skip --unit-only active", flush=True)
        return
    if not _can_run_vm():
        print("  skip Laplace VM kernel/QEMU/musl-gcc unavailable", flush=True)
        return

    race_model = cdb.export_latency_histogram_to_chora_model(
        _SAMPLE_HISTOGRAMS,
        source_kind="metron_attested",
        lease_ttl_ms=40.0,
        eintr_rate=1.0,
        eintr_retry_backoff_ms=6.0,
        master_seed=20261225,
        trajectories=300,
    )
    witness = cdb.search_des_race_witness(race_model, endpoint=None)["witness"]

    with tempfile.TemporaryDirectory(prefix="laplace-adr0017-vm-") as td:
        d = pathlib.Path(td)
        static_elf = _build_binary(d, compiler="musl-gcc", static=True)
        bundle_path = d / "chora-split-brain.laplace"

        rec = cdb.replay_chora_witness_on_binary(
            str(static_elf),
            witness,
            verify_runs=2,
            mode="laplace_vm",
            bundle_out=str(bundle_path),
            dir=str(d),
            timeout=90.0,
        )
        _validate_schema(rec)
        check(
            rec["execution_mode"] == "laplace_vm"
            and rec["execution"]["bug_reproduced"] is True
            and rec["execution"]["violation_kind"] == "split_brain"
            and rec["execution"]["primary_epoch"] == 1
            and rec["execution"]["secondary_epoch"] == 2,
            "Laplace VM: fault_schedule_probe reproduces lease-vs-fsync split-brain inside -nic none VM",
        )
        check(
            rec["verification"]["verified"] is True
            and rec["verification"]["cold_runs"] == 2
            and rec["verification"]["epochs_diverged"] == 0
            and rec["bundle"] is not None
            and bundle_path.is_file(),
            "Laplace VM: .laplace proof bundle verified across cold boots with epochs_diverged == 0",
        )


def main():
    test_latency_histogram_export_and_provenance()
    test_chora_des_searcher_gates_transport_and_determinism()
    test_translate_and_replay_real_x86_64_binary()
    test_mcp_registration_and_invocation()
    if "--unit-only" not in sys.argv[1:]:
        test_laplace_vm_fault_schedule_probe_replay()
    print("test_adr0017_chora_des_bridge: " + (f"{FAILS} FAILED" if FAILS else "all ok"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
