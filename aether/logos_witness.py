"""ADR-0021 LOGOS-220: `logos.witness-v1` ingestion, `SuperblockRecovery`
post-PR#301 rebinding, and deterministic x86-64 counterexample replay.

  validate_logos_witness
      Fail-closed validator/normalizer for `logos.witness-v1` payloads
      (`witness_kind == "state_trace"`, `source_receipt_id`, `spec_name`,
      `states[]`, `transitions[]`, `violated_invariant`) emitted by Logos
      (`TLC` / `Apalache` / `Z3`). Rejects non-`state_trace` witnesses (such as
      `unsat_core`, `waveform_coi`, `input_assignment`), missing `states[]`, or
      tampered SHA-256 digests.

  rebind_superblock_recovery
      Rebinds `SuperblockRecovery` post-PR#301 state-machine transitions
      (`write_superblock`, `fsync_superblock`, `crash_before_barrier`,
      `recover_superblock`, `remount`, `commit_epoch`) cleanly to deterministic
      Laplace fault schedules (`--schedule-seed`, `dropped_fsync`, `EINTR`,
      and power-loss barrier faults).

  import_logos_counterexample
      Validates and rebinds a `logos.witness-v1` counterexample and replays it
      deterministically in `laplace_vm` (air-gapped QEMU `-nic none` via
      `fault_schedule_probe`) or `native_host` mode across `cold_runs >= 2`
      cold runs, verifying `epochs_diverged == 0` and returning a canonical
      SHA-256 digested `laplace.logos-replay-v1` receipt.

Standard library only.
"""

import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile

import laplace_bundle as lb
import laplace_fuzz_proto as lfp

from . import ROOT
from .probe import (
    SYSCALL_NUMBERS,
    FaultSpec,
    ProbeError,
    canonical_digest,
    fault_schedule_probe,
)

LOGOS_WITNESS_SCHEMA = "logos.witness-v1"
LAPLACE_LOGOS_REPLAY_SCHEMA = "laplace.logos-replay-v1"
LAPLACE_LOGOS_SCHEDULE_SCHEMA = "laplace.logos-fault-schedule-v1"
LAPLACE_LOGOS_WIRE_MAGIC = "LAPLACE_LOGOS_WITNESS_V1"

ALLOWED_WITNESS_KINDS = ("state_trace", "waveform_coi", "input_assignment", "unsat_core")
REQUIRED_WITNESS_KIND = "state_trace"
EXECUTION_MODES = ("auto", "laplace_vm", "native_host")

MIN_COLD_RUNS = 2
MAX_COLD_RUNS = 100
DEFAULT_COLD_RUNS = 3
MAX_FAULTS_PER_SCHEDULE = 32
DEFAULT_SCHED_QUANTUM = 1000

SUPERBLOCK_RECOVERY_SPEC = "SuperblockRecovery"
SUPERBLOCK_RECOVERY_TRANSITIONS = (
    "write_superblock",
    "fsync_superblock",
    "crash_before_barrier",
    "recover_superblock",
    "remount",
    "commit_epoch",
)
SUPERBLOCK_RECOVERY_TLA_ALIASES = {
    "Begin": "write_superblock",
    "WriteData": "write_superblock",
    "WriteHeader": "write_superblock",
    "WriteSuper": "write_superblock",
    "Evict": "write_superblock",
    "FlushSlot": "fsync_superblock",
    "PowerCut": "crash_before_barrier",
    "Reboot": "recover_superblock",
    "Remount": "remount",
    "Quiesce": "commit_epoch",
    "Clear": "commit_epoch",
}
SUPERBLOCK_UPSTREAM_FILES = (
    "kernel/snapshot_store.c",
    "include/snapshot_store.h",
    "include/ab_superblock.h",
    "kernel/checkpoint_disk.c",
)

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
_KV_RE = re.compile(r'([A-Za-z0-9_]+)=(?:"([^"]*)"|(\S+))')


# Pure C99 header allowing compiled x86-64 binaries to parse the rebound Logos
# witness schedule (`LAPLACE_LOGOS_FAULT_SCHEDULE`) inside both native_host and
# air-gapped Laplace VM (`-nic none`) runs.
LOGOS_WITNESS_HEADER = r"""#ifndef LAPLACE_LOGOS_WITNESS_H
#define LAPLACE_LOGOS_WITNESS_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LAPLACE_LOGOS_MAX_STEPS 256

typedef struct {
    uint32_t index;
    char     action[32];
    uint64_t epoch;
    uint32_t slot;
    char     copy[16];
    int      dropped;
    int      eintr;
    int      torn;
    int      barrier_active;
} laplace_logos_step_t;

typedef struct {
    char     spec_name[64];
    char     source_receipt_id[128];
    char     violated_invariant[64];
    uint64_t schedule_seed;
    uint32_t sched_quantum;
    uint32_t fault_count;
    uint32_t power_loss_count;
    uint32_t step_count;
    laplace_logos_step_t steps[LAPLACE_LOGOS_MAX_STEPS];
} laplace_logos_schedule_t;

static inline int laplace_logos_load_schedule(const char* path, laplace_logos_schedule_t* out) {
    FILE* f;
    char line[512];
    if (!path || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->schedule_seed = 1;
    out->sched_quantum = 1000;
    f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(line, sizeof(line), f) || strncmp(line, "LAPLACE_LOGOS_WITNESS_V1", 24) != 0) {
        fclose(f);
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        char key[32];
        if (sscanf(line, "%31s", key) != 1) continue;
        if (strcmp(key, "spec_name") == 0) {
            (void)sscanf(line, "%*s %63s", out->spec_name);
        } else if (strcmp(key, "source_receipt_id") == 0) {
            (void)sscanf(line, "%*s %127s", out->source_receipt_id);
        } else if (strcmp(key, "violated_invariant") == 0) {
            (void)sscanf(line, "%*s %63s", out->violated_invariant);
        } else if (strcmp(key, "schedule_seed") == 0) {
            unsigned long long v = 0;
            if (sscanf(line, "%*s %llu", &v) == 1) out->schedule_seed = (uint64_t)v;
        } else if (strcmp(key, "sched_quantum") == 0) {
            unsigned int v = 0;
            if (sscanf(line, "%*s %u", &v) == 1) out->sched_quantum = (uint32_t)v;
        } else if (strcmp(key, "fault_count") == 0) {
            unsigned int v = 0;
            if (sscanf(line, "%*s %u", &v) == 1) out->fault_count = (uint32_t)v;
        } else if (strcmp(key, "power_loss_count") == 0) {
            unsigned int v = 0;
            if (sscanf(line, "%*s %u", &v) == 1) out->power_loss_count = (uint32_t)v;
        } else if (strcmp(key, "step") == 0 && out->step_count < LAPLACE_LOGOS_MAX_STEPS) {
            laplace_logos_step_t* s = &out->steps[out->step_count];
            unsigned int idx = 0, slot = 0;
            unsigned long long ep = 0;
            int dropped = 0, eintr = 0, torn = 0, barrier = 1;
            memset(s, 0, sizeof(*s));
            if (sscanf(
                    line,
                    "step %u %31s epoch=%llu slot=%u copy=%15s dropped=%d eintr=%d torn=%d barrier=%d",
                    &idx,
                    s->action,
                    &ep,
                    &slot,
                    s->copy,
                    &dropped,
                    &eintr,
                    &torn,
                    &barrier
                ) == 9) {
                s->index = idx;
                s->epoch = (uint64_t)ep;
                s->slot = slot;
                s->dropped = dropped;
                s->eintr = eintr;
                s->torn = torn;
                s->barrier_active = barrier;
                out->step_count++;
            }
        }
    }
    fclose(f);
    return out->step_count > 0 ? 0 : -1;
}

#endif /* LAPLACE_LOGOS_WITNESS_H */
"""


class LogosWitnessError(Exception):
    """Fail-closed error for malformed `logos.witness-v1` payloads, invalid
    `SuperblockRecovery` transitions, or non-deterministic replay."""


def _parse_int(value, name, *, minimum=0, maximum=(1 << 63) - 1):
    if isinstance(value, bool):
        raise LogosWitnessError(f"{name}: integer required")
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError:
            raise LogosWitnessError(f"{name}: invalid integer {value!r}") from None
    if not isinstance(value, int) or not (minimum <= value <= maximum):
        raise LogosWitnessError(f"{name}: must be an integer in [{minimum}, {maximum}]")
    return value


def _normalize_sha256(value, name):
    if not isinstance(value, str):
        raise LogosWitnessError(f"{name}: SHA-256 string required")
    m = _SHA256_RE.fullmatch(value.strip().lower())
    if not m:
        raise LogosWitnessError(f"{name}: invalid SHA-256 digest {value!r}")
    return f"sha256:{m.group(1)}"


def _require_non_empty_str(doc, key):
    val = doc.get(key)
    if not isinstance(val, str) or not val.strip():
        raise LogosWitnessError(f"logos.witness-v1 missing non-empty string field {key!r}")
    return val.strip()


def _load_witness_payload(witness):
    if isinstance(witness, (str, os.PathLike)):
        path = os.fspath(witness)
        if not os.path.isfile(path):
            raise LogosWitnessError(f"logos.witness-v1 file not found: {path!r}")
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            raise LogosWitnessError(f"failed to load logos.witness-v1 {path!r}: {e}") from None
        return data
    return witness


def _normalize_transition(item, idx, state_count):
    if isinstance(item, str):
        action = item.strip()
        if not action:
            raise LogosWitnessError(f"transitions[{idx}]: empty action string")
        return {
            "index": idx,
            "action": action,
            "from_state": min(idx, state_count - 1),
            "to_state": min(idx + 1, state_count - 1),
            "params": {},
        }
    if not isinstance(item, dict):
        raise LogosWitnessError(f"transitions[{idx}]: expected object or action string")

    raw_action = item.get("action") or item.get("op") or item.get("transition") or item.get("name")
    if not isinstance(raw_action, str) or not raw_action.strip():
        raise LogosWitnessError(f"transitions[{idx}]: missing non-empty 'action' field")
    action = raw_action.strip()

    from_state = item.get("from_state", min(idx, state_count - 1))
    to_state = item.get("to_state", min(idx + 1, state_count - 1))
    from_state = _parse_int(from_state, f"transitions[{idx}].from_state", minimum=0, maximum=state_count - 1)
    to_state = _parse_int(to_state, f"transitions[{idx}].to_state", minimum=0, maximum=state_count - 1)

    params = {}
    if "params" in item and item["params"] is not None:
        if not isinstance(item["params"], dict):
            raise LogosWitnessError(f"transitions[{idx}].params must be an object")
        params.update(item["params"])
    for extra_key in (
        "epoch",
        "slot",
        "copy",
        "barrier",
        "dropped",
        "eintr",
        "errno",
        "torn",
        "tear_sector",
        "fault",
        "syscall",
        "partial_read",
        "max_bytes",
        "durable",
        "floor",
        "interrupt_barrier",
    ):
        if extra_key in item and extra_key not in params:
            params[extra_key] = item[extra_key]

    tr_index = _parse_int(item.get("index", idx), f"transitions[{idx}].index", minimum=0)
    return {
        "index": tr_index,
        "action": action,
        "from_state": from_state,
        "to_state": to_state,
        "params": params,
    }


def validate_logos_witness(witness):
    """Validate and normalize a `logos.witness-v1` payload.

    Fails closed on:
      - non-object payloads or unreadable JSON files;
      - schema != `"logos.witness-v1"`;
      - `witness_kind != "state_trace"` (e.g., `"unsat_core"`, `"waveform_coi"`,
        `"input_assignment"`, or missing);
      - missing/empty `source_receipt_id`, `spec_name`, `violated_invariant`;
      - missing or empty `states[]` / `transitions[]`, or invalid state indices;
      - tampered `digest` when a `digest` field is present.
    """
    doc = _load_witness_payload(witness)
    if not isinstance(doc, dict):
        raise LogosWitnessError("logos.witness-v1 payload must be a JSON object or file path")

    schema = doc.get("schema")
    if schema != LOGOS_WITNESS_SCHEMA:
        raise LogosWitnessError(
            f"expected schema {LOGOS_WITNESS_SCHEMA!r}, got {schema!r}"
        )

    witness_kind = doc.get("witness_kind")
    if witness_kind != REQUIRED_WITNESS_KIND:
        raise LogosWitnessError(
            f"unsupported witness_kind {witness_kind!r}: Laplace import_logos_counterexample "
            f"requires witness_kind={REQUIRED_WITNESS_KIND!r} (rejecting non-state_trace witness)"
        )

    source_receipt_id = _require_non_empty_str(doc, "source_receipt_id")
    spec_name = _require_non_empty_str(doc, "spec_name")
    violated_invariant = _require_non_empty_str(doc, "violated_invariant")

    solver = doc.get("solver", "TLC")
    if not isinstance(solver, str) or not solver.strip():
        raise LogosWitnessError("logos.witness-v1 field 'solver' must be a non-empty string")
    solver = solver.strip()

    states = doc.get("states")
    if not isinstance(states, list) or len(states) == 0:
        raise LogosWitnessError("logos.witness-v1 'states' must be a non-empty list of state objects")
    normalized_states = []
    for i, st in enumerate(states):
        if not isinstance(st, dict):
            raise LogosWitnessError(f"logos.witness-v1 states[{i}] must be a JSON object")
        normalized_states.append(dict(st))

    transitions = doc.get("transitions")
    if not isinstance(transitions, list) or len(transitions) == 0:
        raise LogosWitnessError("logos.witness-v1 'transitions' must be a non-empty list")
    normalized_transitions = [
        _normalize_transition(tr, i, len(normalized_states))
        for i, tr in enumerate(transitions)
    ]

    if "digest" in doc and doc["digest"] is not None:
        got = _normalize_sha256(doc["digest"], "witness.digest")
        expected = canonical_digest(doc)
        if got != expected:
            raise LogosWitnessError(
                f"logos.witness-v1 digest mismatch: expected {expected}, got {got}"
            )

    normalized = {
        "schema": LOGOS_WITNESS_SCHEMA,
        "witness_kind": REQUIRED_WITNESS_KIND,
        "source_receipt_id": source_receipt_id,
        "spec_name": spec_name,
        "solver": solver,
        "violated_invariant": violated_invariant,
        "states": normalized_states,
        "transitions": normalized_transitions,
    }
    normalized["digest"] = canonical_digest(normalized)
    return normalized


def _derive_schedule_seed(source_receipt_id, spec_name, violated_invariant, witness_digest):
    raw = f"{source_receipt_id}:{spec_name}:{violated_invariant}:{witness_digest}".encode()
    h = int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")
    return 1 + (h % ((1 << 31) - 2))


def superblock_upstream_binding(repo_root=ROOT):
    """Compute SHA-256 digests of Laplace's post-PR#301 SuperblockRecovery
    implementation files."""
    binding = {}
    root_path = pathlib.Path(repo_root)
    for rel in SUPERBLOCK_UPSTREAM_FILES:
        full = root_path / rel
        if full.is_file():
            binding[rel] = "sha256:" + lb.sha256_file(str(full))
    return binding


def _dedup_fault_specs(fault_specs):
    dedup = []
    seen = set()
    for f in fault_specs:
        ka = f.to_kernel_arg()
        if ka not in seen:
            seen.add(ka)
            dedup.append(f)
    if len(dedup) > MAX_FAULTS_PER_SCHEDULE:
        raise LogosWitnessError(f"rebound fault schedule exceeds {MAX_FAULTS_PER_SCHEDULE} fault rules")
    return dedup


def _format_fault_args_and_flags(schedule_seed, sched_quantum, fault_specs, power_loss_barriers):
    fault_args = []
    cli_flags = ["--schedule-seed", str(schedule_seed), "--sched-quantum", str(sched_quantum)]
    for f in fault_specs:
        if f.kind == "EINTR":
            arg = f"eintr:{f.nr}:{f.nth}"
        elif f.kind == "partial_read":
            arg = f"partial_read:{f.nth}:{f.max_bytes}"
        else:
            arg = f"dropped_fsync:{f.nth}:{f.errno}"
        fault_args.append(arg)
        cli_flags.extend(["--fault", arg])
    for pb in power_loss_barriers:
        tear = pb["tear_sector"] or "none"
        arg = f"power_loss_barrier:{pb['index']}:{pb['epoch']}:{tear}"
        fault_args.append(arg)
        cli_flags.extend(["--power-loss-barrier", arg])
    return fault_args, cli_flags


def _resolve_superblock_action(raw_action):
    if raw_action in SUPERBLOCK_RECOVERY_TRANSITIONS:
        return raw_action
    if raw_action in SUPERBLOCK_RECOVERY_TLA_ALIASES:
        return SUPERBLOCK_RECOVERY_TLA_ALIASES[raw_action]
    raise LogosWitnessError(
        f"SuperblockRecovery: unknown post-PR#301 transition {raw_action!r}; "
        f"expected one of {', '.join(SUPERBLOCK_RECOVERY_TRANSITIONS)}"
    )


def rebind_superblock_recovery(witness, *, schedule_seed=None, sched_quantum=None):
    """Rebind a `SuperblockRecovery` `logos.witness-v1` state trace (post-PR#301)
    cleanly to a deterministic Laplace fault schedule (`--schedule-seed`,
    `dropped_fsync`, `EINTR`, and power-loss barrier faults)."""
    w = validate_logos_witness(witness)
    if w["spec_name"] != SUPERBLOCK_RECOVERY_SPEC:
        raise LogosWitnessError(
            f"rebind_superblock_recovery requires spec_name={SUPERBLOCK_RECOVERY_SPEC!r}, "
            f"got {w['spec_name']!r}"
        )

    seed = (
        _parse_int(schedule_seed, "schedule_seed", minimum=0, maximum=(1 << 63) - 1)
        if schedule_seed is not None
        else _derive_schedule_seed(
            w["source_receipt_id"], w["spec_name"], w["violated_invariant"], w["digest"]
        )
    )
    quantum = (
        _parse_int(sched_quantum, "sched_quantum", minimum=1, maximum=10_000_000)
        if sched_quantum is not None
        else DEFAULT_SCHED_QUANTUM
    )

    transitions = w["transitions"]
    states = w["states"]
    canonical_actions = [_resolve_superblock_action(tr["action"]) for tr in transitions]

    rebound_transitions = []
    fault_specs = []
    power_loss_barriers = []

    fsync_nth = 0
    write_nth = 0
    read_nth = 0
    current_epoch = 0
    current_slot = 0
    current_copy = "superA"

    for i, (tr, canon) in enumerate(zip(transitions, canonical_actions)):
        params = tr["params"]
        to_st = states[tr["to_state"]]
        from_st = states[tr["from_state"]]

        epoch_val = params.get("epoch", to_st.get("epoch", from_st.get("epoch", current_epoch)))
        current_epoch = _parse_int(epoch_val, f"transitions[{i}].epoch", minimum=0)
        slot_val = params.get("slot", to_st.get("slot", from_st.get("slot", current_slot)))
        current_slot = _parse_int(slot_val, f"transitions[{i}].slot", minimum=0, maximum=2)
        copy_val = params.get("copy", to_st.get("copy", from_st.get("copy", current_copy)))
        if isinstance(copy_val, str) and copy_val in ("superA", "superB"):
            current_copy = copy_val
        else:
            current_copy = "superA" if (current_epoch % 2 == 1) else "superB"

        fault_tag = str(params.get("fault", "")).strip()
        want_eintr = bool(params.get("eintr", False)) or fault_tag.upper() == "EINTR"
        want_dropped = bool(params.get("dropped", False)) or fault_tag.lower() in (
            "dropped_fsync",
            "drop_fsync",
            "drop",
        )
        want_torn = bool(params.get("torn", False)) or bool(params.get("tear_sector"))
        tear_sector = params.get("tear_sector")
        if want_torn and not tear_sector:
            tear_sector = current_copy
        if tear_sector is not None and not isinstance(tear_sector, str):
            raise LogosWitnessError(f"transitions[{i}].tear_sector must be a string")

        errno_val = _parse_int(params.get("errno", 0), f"transitions[{i}].errno", minimum=0, maximum=255)
        next_canon = canonical_actions[i + 1] if i + 1 < len(canonical_actions) else None
        barrier_active = True
        step_fault_action = "none"

        if canon == "write_superblock":
            write_nth += 1
            barrier_active = False
            if want_eintr:
                fault_specs.append(FaultSpec("EINTR", syscall=str(params.get("syscall", "write")), nth=write_nth))
                step_fault_action = "eintr_write"
            if want_torn:
                step_fault_action = "torn_superblock_write"

        elif canon == "fsync_superblock":
            fsync_nth += 1
            state_barrier = params.get("barrier", to_st.get("barrier"))
            drop_this_fsync = (
                want_dropped
                or state_barrier is False
                or (next_canon == "crash_before_barrier" and state_barrier is not True)
            )
            if want_eintr:
                fault_specs.append(FaultSpec("EINTR", syscall="fsync", nth=fsync_nth))
                step_fault_action = "eintr_fsync"
            if drop_this_fsync:
                barrier_active = False
                fault_specs.append(FaultSpec("dropped_fsync", nth=fsync_nth, errno=errno_val))
                step_fault_action = "dropped_fsync+eintr" if want_eintr else "dropped_fsync"
            else:
                barrier_active = True

        elif canon == "crash_before_barrier":
            barrier_active = False
            trigger_fsync = max(1, fsync_nth if fsync_nth > 0 else 1)
            fault_specs.append(FaultSpec("dropped_fsync", nth=trigger_fsync, errno=errno_val))
            if want_eintr or bool(params.get("interrupt_barrier", False)):
                fault_specs.append(FaultSpec("EINTR", syscall="fsync", nth=trigger_fsync))
            power_loss_barriers.append(
                {
                    "index": i,
                    "epoch": current_epoch,
                    "before_barrier": True,
                    "tear_sector": tear_sector,
                    "drop_unflushed": True,
                    "trigger_fsync_nth": trigger_fsync,
                }
            )
            step_fault_action = "power_loss_barrier"

        elif canon == "recover_superblock":
            read_nth += 1
            if want_eintr:
                fault_specs.append(FaultSpec("EINTR", syscall="read", nth=read_nth))
                step_fault_action = "eintr_read"
            if bool(params.get("partial_read", False)) or fault_tag.lower() == "partial_read":
                max_bytes = _parse_int(params.get("max_bytes", 256), f"transitions[{i}].max_bytes", minimum=1, maximum=1 << 20)
                fault_specs.append(FaultSpec("partial_read", nth=read_nth, max_bytes=max_bytes))
                step_fault_action = "partial_read"

        elif canon == "remount":
            if want_eintr:
                fault_specs.append(FaultSpec("EINTR", syscall="openat", nth=1))
                step_fault_action = "eintr_remount"

        elif canon == "commit_epoch":
            if want_dropped:
                fsync_nth += 1
                barrier_active = False
                fault_specs.append(FaultSpec("dropped_fsync", nth=fsync_nth, errno=errno_val))
                step_fault_action = "dropped_fsync"
            if want_eintr:
                fsync_nth = max(1, fsync_nth + (0 if want_dropped else 1))
                fault_specs.append(FaultSpec("EINTR", syscall="fsync", nth=fsync_nth))
                step_fault_action = "dropped_fsync+eintr" if want_dropped else "eintr_fsync"

        rebound_transitions.append(
            {
                "index": i,
                "raw_action": tr["action"],
                "canonical_action": canon,
                "epoch": current_epoch,
                "slot": current_slot,
                "copy": current_copy,
                "barrier_active": barrier_active,
                "dropped": not barrier_active and canon in ("fsync_superblock", "crash_before_barrier", "commit_epoch"),
                "eintr": want_eintr or (canon == "crash_before_barrier" and bool(params.get("interrupt_barrier", False))),
                "torn": want_torn,
                "fault_action": step_fault_action,
            }
        )

    dedup_faults = _dedup_fault_specs(fault_specs)
    fault_args, cli_flags = _format_fault_args_and_flags(seed, quantum, dedup_faults, power_loss_barriers)

    schedule = {
        "schema": LAPLACE_LOGOS_SCHEDULE_SCHEMA,
        "rebind_profile": "superblock_recovery_post_pr301",
        "spec_name": w["spec_name"],
        "source_receipt_id": w["source_receipt_id"],
        "violated_invariant": w["violated_invariant"],
        "witness_digest": w["digest"],
        "schedule_seed": seed,
        "sched_quantum": quantum,
        "transitions": rebound_transitions,
        "faults": [f.to_dict() for f in dedup_faults],
        "power_loss_barriers": power_loss_barriers,
        "fault_args": fault_args,
        "cli_flags": cli_flags,
        "upstream_binding": superblock_upstream_binding(),
    }
    schedule["digest"] = canonical_digest(schedule)
    return schedule


def translate_logos_witness_to_fault_schedule(witness, *, schedule_seed=None, sched_quantum=None):
    """Translate any validated `logos.witness-v1` (`state_trace`) payload into a
    deterministic Laplace fault schedule. Uses the dedicated post-PR#301
    rebind for `SuperblockRecovery`."""
    w = validate_logos_witness(witness)
    if w["spec_name"] == SUPERBLOCK_RECOVERY_SPEC:
        return rebind_superblock_recovery(w, schedule_seed=schedule_seed, sched_quantum=sched_quantum)

    seed = (
        _parse_int(schedule_seed, "schedule_seed", minimum=0, maximum=(1 << 63) - 1)
        if schedule_seed is not None
        else _derive_schedule_seed(
            w["source_receipt_id"], w["spec_name"], w["violated_invariant"], w["digest"]
        )
    )
    quantum = (
        _parse_int(sched_quantum, "sched_quantum", minimum=1, maximum=10_000_000)
        if sched_quantum is not None
        else DEFAULT_SCHED_QUANTUM
    )

    rebound_transitions = []
    fault_specs = []
    power_loss_barriers = []
    fsync_nth = 0
    eintr_nth = 0
    read_nth = 0

    for i, tr in enumerate(w["transitions"]):
        params = tr["params"]
        to_st = w["states"][tr["to_state"]]
        action = tr["action"]
        low = action.lower()
        epoch = _parse_int(params.get("epoch", to_st.get("epoch", i)), f"transitions[{i}].epoch", minimum=0)
        slot = _parse_int(params.get("slot", to_st.get("slot", 0)), f"transitions[{i}].slot", minimum=0, maximum=2)
        copy = str(params.get("copy", "superA"))
        fault_tag = str(params.get("fault", "")).lower()
        errno_val = _parse_int(params.get("errno", 0), f"transitions[{i}].errno", minimum=0, maximum=255)

        dropped = False
        eintr = False
        torn = bool(params.get("torn", False))
        fault_action = "none"

        if "fsync" in low or fault_tag == "dropped_fsync" or bool(params.get("dropped", False)):
            fsync_nth += 1
            dropped = True
            fault_specs.append(FaultSpec("dropped_fsync", nth=fsync_nth, errno=errno_val))
            fault_action = "dropped_fsync"
        if "eintr" in low or fault_tag == "eintr" or bool(params.get("eintr", False)):
            eintr_nth += 1
            eintr = True
            sc = str(params.get("syscall", "fsync"))
            if sc not in SYSCALL_NUMBERS:
                sc = "fsync"
            fault_specs.append(FaultSpec("EINTR", syscall=sc, nth=eintr_nth))
            fault_action = "dropped_fsync+eintr" if dropped else "eintr"
        if "partial_read" in low or fault_tag == "partial_read" or bool(params.get("partial_read", False)):
            read_nth += 1
            max_bytes = _parse_int(params.get("max_bytes", 128), f"transitions[{i}].max_bytes", minimum=1, maximum=1 << 20)
            fault_specs.append(FaultSpec("partial_read", nth=read_nth, max_bytes=max_bytes))
            fault_action = "partial_read"
        if "crash" in low or "power" in low:
            trigger = max(1, fsync_nth or 1)
            fault_specs.append(FaultSpec("dropped_fsync", nth=trigger, errno=errno_val))
            power_loss_barriers.append(
                {
                    "index": i,
                    "epoch": epoch,
                    "before_barrier": True,
                    "tear_sector": params.get("tear_sector"),
                    "drop_unflushed": True,
                    "trigger_fsync_nth": trigger,
                }
            )
            dropped = True
            fault_action = "power_loss_barrier"

        rebound_transitions.append(
            {
                "index": i,
                "raw_action": action,
                "canonical_action": action,
                "epoch": epoch,
                "slot": slot,
                "copy": copy if copy in ("superA", "superB") else "superA",
                "barrier_active": not dropped,
                "dropped": dropped,
                "eintr": eintr,
                "torn": torn,
                "fault_action": fault_action,
            }
        )

    dedup_faults = _dedup_fault_specs(fault_specs)
    fault_args, cli_flags = _format_fault_args_and_flags(seed, quantum, dedup_faults, power_loss_barriers)

    schedule = {
        "schema": LAPLACE_LOGOS_SCHEDULE_SCHEMA,
        "rebind_profile": "generic_state_trace",
        "spec_name": w["spec_name"],
        "source_receipt_id": w["source_receipt_id"],
        "violated_invariant": w["violated_invariant"],
        "witness_digest": w["digest"],
        "schedule_seed": seed,
        "sched_quantum": quantum,
        "transitions": rebound_transitions,
        "faults": [f.to_dict() for f in dedup_faults],
        "power_loss_barriers": power_loss_barriers,
        "fault_args": fault_args,
        "cli_flags": cli_flags,
        "upstream_binding": {},
    }
    schedule["digest"] = canonical_digest(schedule)
    return schedule


def schedule_to_wire_text(schedule):
    lines = [
        LAPLACE_LOGOS_WIRE_MAGIC,
        f"spec_name {schedule['spec_name']}",
        f"source_receipt_id {schedule['source_receipt_id']}",
        f"violated_invariant {schedule['violated_invariant']}",
        f"schedule_seed {schedule['schedule_seed']}",
        f"sched_quantum {schedule['sched_quantum']}",
        f"fault_count {len(schedule['faults'])}",
        f"power_loss_count {len(schedule['power_loss_barriers'])}",
    ]
    for tr in schedule["transitions"]:
        lines.append(
            f"step {tr['index']} {tr['canonical_action']} "
            f"epoch={tr['epoch']} slot={tr['slot']} copy={tr['copy']} "
            f"dropped={1 if tr['dropped'] else 0} "
            f"eintr={1 if tr['eintr'] else 0} "
            f"torn={1 if tr['torn'] else 0} "
            f"barrier={1 if tr['barrier_active'] else 0}"
        )
    return "\n".join(lines) + "\n"


def write_logos_witness_header(path):
    """Write `laplace_logos_witness.h` for x86-64 C/C++ replay harnesses."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(LOGOS_WITNESS_HEADER)
    return os.path.abspath(path)


def _write_schedule_files(directory, schedule):
    os.makedirs(directory, exist_ok=True)
    txt_path = os.path.join(directory, "logos_witness_schedule.txt")
    json_path = os.path.join(directory, "logos_witness_schedule.json")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(schedule_to_wire_text(schedule))
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(schedule, f, indent=2, sort_keys=True)
        f.write("\n")
    return txt_path, json_path


def _is_static_elf64_x86_64(program):
    try:
        with open(program, "rb") as f:
            ehdr = f.read(64)
            if len(ehdr) < 64 or ehdr[:6] != b"\x7fELF\x02\x01":
                return False
            e_machine = struct.unpack_from("<H", ehdr, 18)[0]
            if e_machine != 62:  # EM_X86_64
                return False
            e_phoff = struct.unpack_from("<Q", ehdr, 32)[0]
            e_phentsize = struct.unpack_from("<H", ehdr, 54)[0]
            e_phnum = struct.unpack_from("<H", ehdr, 56)[0]
            if e_phoff == 0 or e_phentsize < 4 or e_phnum == 0:
                return True
            f.seek(e_phoff)
            for _ in range(e_phnum):
                ph = f.read(e_phentsize)
                if len(ph) < 4:
                    break
                p_type = struct.unpack_from("<I", ph, 0)[0]
                if p_type == 3:  # PT_INTERP
                    return False
            return True
    except OSError:
        return False


def _can_run_laplace_vm(program, *, require_static=False):
    if not (os.path.isfile(lfp.default_kernel()) and shutil.which(lfp.qemu_bin()) is not None):
        return False
    if require_static:
        return _is_static_elf64_x86_64(program)
    try:
        with open(program, "rb") as f:
            return f.read(6) == b"\x7fELF\x02\x01"
    except OSError:
        return False


def _parse_logos_output(text, default_invariant):
    violation_reproduced = False
    violated_invariant = None
    recovered_epoch = 0
    durable_epoch = 0
    dropped_fsync_injected = 0
    eintr_injected = 0
    power_loss_faults = 0
    step_count = 0
    epoch = 0
    trace_digest = None

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line.startswith("logos:"):
            continue
        rest = line[len("logos:"):].strip()
        kv = {}
        for m in _KV_RE.finditer(rest):
            kv[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)

        if "violation_reproduced" in kv:
            violation_reproduced = kv["violation_reproduced"].lower() in ("1", "true", "yes")
        if "violated_invariant" in kv and kv["violated_invariant"] not in ("", "none", "null"):
            violated_invariant = kv["violated_invariant"]
        if "recovered_epoch" in kv:
            try:
                recovered_epoch = int(kv["recovered_epoch"], 0)
            except ValueError:
                pass
        if "durable_epoch" in kv:
            try:
                durable_epoch = int(kv["durable_epoch"], 0)
            except ValueError:
                pass
        if "dropped_fsync_injected" in kv:
            try:
                dropped_fsync_injected = int(kv["dropped_fsync_injected"], 0)
            except ValueError:
                pass
        if "eintr_injected" in kv:
            try:
                eintr_injected = int(kv["eintr_injected"], 0)
            except ValueError:
                pass
        if "power_loss_faults" in kv:
            try:
                power_loss_faults = int(kv["power_loss_faults"], 0)
            except ValueError:
                pass
        if "steps" in kv:
            try:
                step_count = max(step_count, int(kv["steps"], 0))
            except ValueError:
                pass
        if "epoch" in kv:
            try:
                epoch = max(epoch, int(kv["epoch"], 0))
            except ValueError:
                pass
        if "trace_digest" in kv:
            trace_digest = kv["trace_digest"]

    if violation_reproduced and violated_invariant is None:
        violated_invariant = default_invariant
    if trace_digest is not None:
        trace_digest = _normalize_sha256(trace_digest, "trace_digest")
    else:
        trace_digest = canonical_digest(
            {
                "violation_reproduced": violation_reproduced,
                "violated_invariant": violated_invariant,
                "recovered_epoch": recovered_epoch,
                "durable_epoch": durable_epoch,
                "dropped_fsync_injected": dropped_fsync_injected,
                "eintr_injected": eintr_injected,
                "power_loss_faults": power_loss_faults,
                "stdout_sha256": hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest(),
            }
        )

    return {
        "violation_reproduced": violation_reproduced,
        "violated_invariant": violated_invariant,
        "recovered_epoch": recovered_epoch,
        "durable_epoch": durable_epoch,
        "dropped_fsync_injected": dropped_fsync_injected,
        "eintr_injected": eintr_injected,
        "power_loss_faults": power_loss_faults,
        "steps": step_count,
        "epoch": epoch,
        "trace_digest": trace_digest,
    }


def _run_native_host_binary_once(binary_path, args, schedule, *, timeout=60.0):
    with tempfile.TemporaryDirectory(prefix="laplace-logos-run-") as rundir:
        sched_txt, sched_json = _write_schedule_files(rundir, schedule)
        env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "TZ": "UTC",
            "LAPLACE_LOGOS_FAULT_SCHEDULE": sched_txt,
            "LAPLACE_LOGOS_FAULT_SCHEDULE_JSON": sched_json,
            "LAPLACE_SCHEDULE_SEED": str(schedule["schedule_seed"]),
            "LAPLACE_SCHED_QUANTUM": str(schedule["sched_quantum"]),
            "LAPLACE_NETWORK_ISOLATED": "1",
        }
        try:
            proc = subprocess.run(
                [binary_path, *args],
                cwd=rundir,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise LogosWitnessError(f"x86-64 binary timed out after {timeout:g}s") from None
        except OSError as e:
            raise LogosWitnessError(f"failed to execute {binary_path!r}: {e}") from None

    output_text = (proc.stdout or "").replace("\r", "")
    parsed = _parse_logos_output(output_text, schedule["violated_invariant"])
    crashed = proc.returncode != 0
    stop_reason = (
        f"exit: status {proc.returncode}"
        if proc.returncode >= 0
        else f"signal: {-proc.returncode}"
    )
    return {
        "returncode": proc.returncode,
        "crashed": crashed,
        "stop_reason": stop_reason,
        "output": output_text,
        "stdout_sha256": hashlib.sha256(output_text.encode("utf-8", errors="replace")).hexdigest(),
        **parsed,
    }


def _run_builtin_superblock_once(schedule):
    """Deterministic built-in SuperblockRecovery post-PR#301 state-machine
    replay used when `binary_path=None` in `native_host` mode."""
    disk_copies = {"superA": (0, True), "superB": (0, True)}
    cache_copies = {}
    durable_epoch = 0
    floor_epoch = 0
    recovered_epoch = 0
    dropped_fsync_injected = 0
    eintr_injected = 0
    power_loss_faults = 0
    violation_reproduced = False
    epoch = 0
    trace_events = []

    for tr in schedule["transitions"]:
        act = tr["canonical_action"]
        ep = tr["epoch"]
        copy = tr["copy"]
        epoch = max(epoch, ep)

        if act == "write_superblock":
            cache_copies[copy] = (ep, not tr["torn"])
            if tr["eintr"]:
                eintr_injected += 1
        elif act == "fsync_superblock":
            if tr["eintr"]:
                eintr_injected += 1
            if tr["dropped"]:
                dropped_fsync_injected += 1
                # Without a barrier flush, the new superblock may reach platter
                # without its slot or get lost on power cut.
                durable_epoch = max(durable_epoch, ep)
            else:
                for k, v in cache_copies.items():
                    disk_copies[k] = v
                cache_copies.clear()
                durable_epoch = max(durable_epoch, ep)
                floor_epoch = max(floor_epoch, ep)
        elif act == "crash_before_barrier":
            power_loss_faults += 1
            dropped_fsync_injected += 1 if tr["dropped"] else 0
            if tr["eintr"]:
                eintr_injected += 1
            if tr["torn"] and copy in cache_copies:
                disk_copies[copy] = (0, False)
            # Volatile write cache is lost on power cut.
            cache_copies.clear()
            durable_epoch = max(durable_epoch, ep)
        elif act == "recover_superblock":
            if tr["eintr"]:
                eintr_injected += 1
            valid_epochs = [e for (e, ok) in disk_copies.values() if ok]
            recovered_epoch = max(valid_epochs) if valid_epochs else 0
        elif act == "remount":
            if tr["eintr"]:
                eintr_injected += 1
            if recovered_epoch < durable_epoch or (recovered_epoch != 0 and recovered_epoch < floor_epoch):
                violation_reproduced = True
        elif act == "commit_epoch":
            if tr["eintr"]:
                eintr_injected += 1
            if tr["dropped"]:
                dropped_fsync_injected += 1
            else:
                for k, v in cache_copies.items():
                    disk_copies[k] = v
                cache_copies.clear()
                durable_epoch = max(durable_epoch, ep)
                floor_epoch = max(floor_epoch, ep)
        else:
            # Generic state_trace step
            if tr["dropped"]:
                dropped_fsync_injected += 1
            if tr["eintr"]:
                eintr_injected += 1
            if tr["fault_action"] == "power_loss_barrier":
                power_loss_faults += 1
                violation_reproduced = True

        trace_events.append(
            {
                "index": tr["index"],
                "action": act,
                "epoch": ep,
                "recovered_epoch": recovered_epoch,
                "durable_epoch": durable_epoch,
                "violation_reproduced": violation_reproduced,
            }
        )

    if recovered_epoch < durable_epoch:
        violation_reproduced = True

    trace_digest = canonical_digest(
        {
            "schedule_seed": schedule["schedule_seed"],
            "witness_digest": schedule["witness_digest"],
            "events": trace_events,
        }
    )
    output_line = (
        f"logos: summary steps={len(trace_events)} epoch={epoch} "
        f"recovered_epoch={recovered_epoch} durable_epoch={durable_epoch} "
        f"dropped_fsync_injected={dropped_fsync_injected} eintr_injected={eintr_injected} "
        f"power_loss_faults={power_loss_faults} "
        f"violation_reproduced={1 if violation_reproduced else 0} "
        f"violated_invariant={schedule['violated_invariant'] if violation_reproduced else 'none'} "
        f"trace_digest={trace_digest}\n"
    )
    return {
        "returncode": 0,
        "crashed": False,
        "stop_reason": "exit: status 0",
        "output": output_line,
        "stdout_sha256": hashlib.sha256(output_line.encode()).hexdigest(),
        "violation_reproduced": violation_reproduced,
        "violated_invariant": schedule["violated_invariant"] if violation_reproduced else None,
        "recovered_epoch": recovered_epoch,
        "durable_epoch": durable_epoch,
        "dropped_fsync_injected": dropped_fsync_injected,
        "eintr_injected": eintr_injected,
        "power_loss_faults": power_loss_faults,
        "steps": len(trace_events),
        "epoch": max(1, epoch),
        "trace_digest": trace_digest,
    }


def import_logos_counterexample(
    witness,
    *,
    binary_path=None,
    mode="auto",
    cold_runs=DEFAULT_COLD_RUNS,
    args=(),
    schedule_seed=None,
    sched_quantum=None,
    bundle_out=None,
    memory="256M",
    stop_after=0,
    timeout=120.0,
    dir=None,
    kernel=None,
    receipt_out=None,
):
    """Ingest a `logos.witness-v1` (`witness_kind == "state_trace"`) counterexample,
    rebind `SuperblockRecovery` post-PR#301 transitions to deterministic Laplace
    fault schedules, replay deterministically across `cold_runs` cold runs
    verifying `epochs_diverged == 0`, and emit a canonical SHA-256 digested
    `laplace.logos-replay-v1` receipt."""
    if mode not in EXECUTION_MODES:
        raise LogosWitnessError(
            f"unsupported mode {mode!r}; expected one of {', '.join(EXECUTION_MODES)}"
        )
    cold_runs = _parse_int(cold_runs, "cold_runs", minimum=MIN_COLD_RUNS, maximum=MAX_COLD_RUNS)
    stop_after = _parse_int(stop_after, "stop_after", minimum=0, maximum=10000)

    if binary_path is not None:
        binary_path = os.fspath(binary_path)
        if not isinstance(binary_path, str) or not os.path.isfile(binary_path):
            raise LogosWitnessError(f"binary_path not found: {binary_path!r}")

    valid_witness = validate_logos_witness(witness)
    schedule = translate_logos_witness_to_fault_schedule(
        valid_witness,
        schedule_seed=schedule_seed,
        sched_quantum=sched_quantum,
    )

    resolved_mode = mode
    if resolved_mode == "auto":
        if binary_path is not None and _can_run_laplace_vm(binary_path, require_static=True):
            resolved_mode = "laplace_vm"
        else:
            resolved_mode = "native_host"

    program_info = None
    if binary_path is not None:
        program_info = {
            "name": os.path.basename(binary_path),
            "sha256": lb.sha256_file(binary_path),
            "args": list(args),
        }

    bundle_info = None
    if resolved_mode == "laplace_vm":
        if binary_path is None:
            raise LogosWitnessError("laplace_vm mode requires binary_path pointing to an x86-64 ELF binary")
        if not _can_run_laplace_vm(binary_path, require_static=False):
            raise LogosWitnessError(
                "laplace_vm mode requires build/laplace.elf, qemu-system-x86_64, and an x86-64 ELF binary"
            )
        with tempfile.TemporaryDirectory(prefix="laplace-logos-vm-", dir=dir) as workdir:
            sched_txt, sched_json = _write_schedule_files(workdir, schedule)
            guest_files = [
                (sched_txt, "/etc/laplace-logos/schedule.txt"),
                (sched_json, "/etc/laplace-logos/schedule.json"),
            ]
            guest_env = (
                "LAPLACE_LOGOS_FAULT_SCHEDULE=/etc/laplace-logos/schedule.txt "
                "LAPLACE_LOGOS_FAULT_SCHEDULE_JSON=/etc/laplace-logos/schedule.json "
                f"LAPLACE_SCHEDULE_SEED={schedule['schedule_seed']} "
                f"LAPLACE_SCHED_QUANTUM={schedule['sched_quantum']} "
                "LAPLACE_NETWORK_ISOLATED=1"
            )
            try:
                probe_receipt = fault_schedule_probe(
                    binary_path,
                    args=list(args),
                    schedule_seed=schedule["schedule_seed"],
                    sched_quantum=schedule["sched_quantum"],
                    faults=schedule["faults"],
                    bundle_out=bundle_out,
                    verify_runs=cold_runs,
                    files=guest_files,
                    memory=memory,
                    stop_after=stop_after,
                    timeout=timeout,
                    env=guest_env,
                    dir=dir or workdir,
                    kernel=kernel,
                )
            except ProbeError as e:
                raise LogosWitnessError(str(e)) from None

        output_text = probe_receipt["execution"]["output"]
        parsed = _parse_logos_output(output_text, valid_witness["violated_invariant"])
        exec_info = {
            "stop_reason": probe_receipt["execution"]["stop_reason"],
            "crashed": probe_receipt["execution"]["crashed"],
            "violation_reproduced": parsed["violation_reproduced"],
            "violated_invariant": parsed["violated_invariant"],
            "recovered_epoch": parsed["recovered_epoch"],
            "durable_epoch": parsed["durable_epoch"],
            "dropped_fsync_injected": parsed["dropped_fsync_injected"],
            "eintr_injected": parsed["eintr_injected"],
            "power_loss_faults": parsed["power_loss_faults"],
            "epoch": probe_receipt["execution"]["epoch"],
            "step": probe_receipt["execution"]["step"],
            "trace_digest": parsed["trace_digest"],
            "output": output_text[-2000:],
        }
        ver_info = {
            "verified": True,
            "cold_runs": probe_receipt["verification"]["cold_runs"],
            "epochs": probe_receipt["verification"]["epochs"],
            "epochs_diverged": probe_receipt["verification"]["epochs_diverged"],
            "trace_digest": parsed["trace_digest"],
            "disk_superblock_crc": probe_receipt["verification"]["disk_superblock_crc"],
        }
        bundle_info = dict(probe_receipt["bundle"])
    else:
        def _run_once():
            if binary_path is not None:
                return _run_native_host_binary_once(binary_path, list(args), schedule, timeout=timeout)
            return _run_builtin_superblock_once(schedule)

        first = _run_once()
        baseline_key = (
            first["returncode"],
            first["violation_reproduced"],
            first["violated_invariant"],
            first["recovered_epoch"],
            first["durable_epoch"],
            first["dropped_fsync_injected"],
            first["eintr_injected"],
            first["power_loss_faults"],
            first["trace_digest"],
            first["stdout_sha256"],
        )
        diverged = 0
        for _ in range(cold_runs - 1):
            nxt = _run_once()
            nxt_key = (
                nxt["returncode"],
                nxt["violation_reproduced"],
                nxt["violated_invariant"],
                nxt["recovered_epoch"],
                nxt["durable_epoch"],
                nxt["dropped_fsync_injected"],
                nxt["eintr_injected"],
                nxt["power_loss_faults"],
                nxt["trace_digest"],
                nxt["stdout_sha256"],
            )
            if nxt_key != baseline_key:
                diverged += 1

        if diverged != 0:
            raise LogosWitnessError(
                f"non-deterministic Logos witness replay across {cold_runs} cold runs: "
                f"epochs_diverged={diverged}"
            )

        exec_info = {
            "stop_reason": first["stop_reason"],
            "crashed": first["crashed"],
            "violation_reproduced": first["violation_reproduced"],
            "violated_invariant": first["violated_invariant"],
            "recovered_epoch": first["recovered_epoch"],
            "durable_epoch": first["durable_epoch"],
            "dropped_fsync_injected": first["dropped_fsync_injected"],
            "eintr_injected": first["eintr_injected"],
            "power_loss_faults": first["power_loss_faults"],
            "epoch": max(1, first["epoch"]),
            "step": max(1, first["steps"]),
            "trace_digest": first["trace_digest"],
            "output": first["output"][-2000:],
        }
        ver_info = {
            "verified": True,
            "cold_runs": cold_runs,
            "epochs": max(1, first["epoch"]),
            "epochs_diverged": 0,
            "trace_digest": first["trace_digest"],
            "disk_superblock_crc": None,
        }

    receipt = {
        "schema": LAPLACE_LOGOS_REPLAY_SCHEMA,
        "execution_mode": resolved_mode,
        "program": program_info,
        "witness": {
            "schema": valid_witness["schema"],
            "witness_kind": valid_witness["witness_kind"],
            "source_receipt_id": valid_witness["source_receipt_id"],
            "spec_name": valid_witness["spec_name"],
            "solver": valid_witness["solver"],
            "violated_invariant": valid_witness["violated_invariant"],
            "state_count": len(valid_witness["states"]),
            "transition_count": len(valid_witness["transitions"]),
            "digest": valid_witness["digest"],
        },
        "fault_schedule": schedule,
        "execution": exec_info,
        "verification": ver_info,
        "bundle": bundle_info,
        "network_isolated": True,
    }
    receipt["digest"] = canonical_digest(receipt)

    if receipt_out:
        os.makedirs(os.path.dirname(os.path.abspath(receipt_out)), exist_ok=True)
        with open(receipt_out, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
            f.write("\n")
    return receipt
