"""ADR-0017 LAPLACE-310: Macro-to-Micro Chora DES <-> Laplace fault & concurrency bridge.

  export_latency_histogram_to_chora_model   exports measured Laplace syscall / fsync /
                                            lock-hold latency histograms (p50/p95/p99,
                                            empirical bucket CDF) into a provenance-tagged
                                            `chora.model-v1` (`mode: "des_calendar"`).
  search_des_race_witness                   invokes Chora `:8200 /v2/model/sweep` via an
                                            injectable transport (with a deterministic
                                            local priority-heap DES calendar fallback) to
                                            isolate the minimal violating `chora.witness-v1`
                                            split-brain or deadlock schedule.
  translate_witness_to_fault_schedule       translates `chora.witness-v1` events into a
                                            deterministic Laplace `fault_schedule_probe`
                                            schedule (`--schedule-seed`, `sched_quantum`,
                                            exact `EINTR` / `dropped_fsync` / delay rules).
  replay_chora_witness_on_binary            replays a `chora.witness-v1` schedule on a
                                            compiled x86-64 binary (via Laplace VM
                                            `fault_schedule_probe` or deterministic host
                                            replay), verifying `epochs_diverged == 0`
                                            across repeated cold runs and emitting a
                                            `laplace.chora-des-replay-v1` receipt.

Standard library only.
"""

import hashlib
import heapq
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import urllib.error
import urllib.request

import laplace_bundle as lb
import laplace_fuzz_proto as lfp

from .probe import (
    SYSCALL_NUMBERS,
    FaultSpec,
    ProbeError,
    canonical_digest,
    fault_schedule_probe,
)

CHORA_MODEL_SCHEMA = "chora.model-v1"
CHORA_RECEIPT_SCHEMA = "chora.receipt-v1"
CHORA_WITNESS_SCHEMA = "chora.witness-v1"
LAPLACE_CHORA_SCHEDULE_SCHEMA = "laplace.chora-fault-schedule-v1"
LAPLACE_CHORA_REPLAY_SCHEMA = "laplace.chora-des-replay-v1"
LAPLACE_CHORA_WIRE_MAGIC = "LAPLACE_CHORA_DES_V1"

DEFAULT_CHORA_ENDPOINT = "http://127.0.0.1:8200/v2/model/sweep"

EXPORT_SOURCE_KINDS = ("metron_attested", "ast_extracted")
ALLOWED_PROVENANCE_SOURCES = (
    "ast_extracted",
    "metron_attested",
    "noesis_cited",
    "morphe_lumped",
    "caller_assumed",
    "unbound",
)
EXECUTION_MODES = ("auto", "laplace_vm", "native_host")
SEARCH_STRATEGIES = ("boundary_hunt", "monte_carlo")

MIN_VERIFY_RUNS = 2
MAX_VERIFY_RUNS = 100
MAX_TRAJECTORIES = 250_000
MAX_FAULTS_PER_SCHEDULE = 32

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
_KV_RE = re.compile(r'([a-z0-9_]+)=(?:"([^"]*)"|(\S+))')
_MASK64 = (1 << 64) - 1

CHORA_DES_BRIDGE_HEADER = r"""/* laplace_chora_des_bridge.h - ADR-0017 LAPLACE-310 Chora DES -> Laplace binary bridge.
 * Dependency-free C/C++ header for deterministic lease-expiry vs. fsync-stall / EINTR
 * schedule replay on x86-64 binaries.
 */
#ifndef LAPLACE_CHORA_DES_BRIDGE_H
#define LAPLACE_CHORA_DES_BRIDGE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t schedule_seed;
    uint32_t sched_quantum;
    uint64_t trajectory_id;
    double lease_ttl_ms;
    double fsync_stall_ms;
    double lock_hold_ms;
    double eintr_backoff_ms;
    double secondary_poll_offset_ms;
    uint32_t eintr_count;
    uint32_t eintr_nth;
    uint32_t eintr_syscall_nr;
    uint32_t fsync_nth;
    uint32_t dropped_fsync_errno;
    char violation_kind[32];
} laplace_chora_schedule_t;

static inline int laplace_chora_load_schedule(const char* path, laplace_chora_schedule_t* out) {
    FILE* f;
    char line[512];
    if (!path || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->schedule_seed = 1;
    out->sched_quantum = 1000;
    out->lease_ttl_ms = 50.0;
    out->fsync_nth = 1;
    out->eintr_nth = 1;
    out->eintr_syscall_nr = 74;
    strncpy(out->violation_kind, "split_brain", sizeof(out->violation_kind) - 1);
    f = fopen(path, "r");
    if (!f) return -2;
    if (!fgets(line, sizeof(line), f) || strncmp(line, "LAPLACE_CHORA_DES_V1", 20) != 0) {
        fclose(f);
        return -3;
    }
    while (fgets(line, sizeof(line), f)) {
        unsigned long long u0 = 0;
        unsigned int a = 0;
        double d0 = 0.0;
        char tok[64];
        if (sscanf(line, "schedule_seed %llu", &u0) == 1) {
            out->schedule_seed = (uint64_t)u0;
        } else if (sscanf(line, "sched_quantum %u", &a) == 1) {
            out->sched_quantum = a;
        } else if (sscanf(line, "trajectory_id %llu", &u0) == 1) {
            out->trajectory_id = (uint64_t)u0;
        } else if (sscanf(line, "lease_ttl_ms %lf", &d0) == 1) {
            out->lease_ttl_ms = d0;
        } else if (sscanf(line, "fsync_stall_ms %lf", &d0) == 1) {
            out->fsync_stall_ms = d0;
        } else if (sscanf(line, "lock_hold_ms %lf", &d0) == 1) {
            out->lock_hold_ms = d0;
        } else if (sscanf(line, "eintr_backoff_ms %lf", &d0) == 1) {
            out->eintr_backoff_ms = d0;
        } else if (sscanf(line, "secondary_poll_offset_ms %lf", &d0) == 1) {
            out->secondary_poll_offset_ms = d0;
        } else if (sscanf(line, "eintr_count %u", &a) == 1) {
            out->eintr_count = a;
        } else if (sscanf(line, "eintr_nth %u", &a) == 1) {
            out->eintr_nth = a;
        } else if (sscanf(line, "eintr_syscall_nr %u", &a) == 1) {
            out->eintr_syscall_nr = a;
        } else if (sscanf(line, "fsync_nth %u", &a) == 1) {
            out->fsync_nth = a;
        } else if (sscanf(line, "dropped_fsync_errno %u", &a) == 1) {
            out->dropped_fsync_errno = a;
        } else if (sscanf(line, "violation_kind %31s", tok) == 1) {
            strncpy(out->violation_kind, tok, sizeof(out->violation_kind) - 1);
            out->violation_kind[sizeof(out->violation_kind) - 1] = '\0';
        }
    }
    fclose(f);
    return 0;
}

#endif /* LAPLACE_CHORA_DES_BRIDGE_H */
"""


class ChoraDesBridgeError(Exception):
    pass


def _parse_int(value, name, minimum=0, maximum=(1 << 63) - 1):
    if isinstance(value, bool):
        raise ChoraDesBridgeError(f"{name}: integer required")
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError:
            raise ChoraDesBridgeError(f"{name}: invalid integer {value!r}") from None
    if not isinstance(value, int) or not (minimum <= value <= maximum):
        raise ChoraDesBridgeError(f"{name}: must be an integer in [{minimum}, {maximum}]")
    return value


def _parse_float(value, name, minimum=0.0, maximum=1e12):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ChoraDesBridgeError(f"{name}: finite number required")
    fval = float(value)
    if not math.isfinite(fval) or not (minimum <= fval <= maximum):
        raise ChoraDesBridgeError(f"{name}: must be a finite number in [{minimum}, {maximum}]")
    return fval


def _normalize_sha256(value, label="digest"):
    if not isinstance(value, str):
        raise ChoraDesBridgeError(f"{label}: SHA-256 hex digest string required")
    m = _SHA256_RE.match(value.strip())
    if not m:
        raise ChoraDesBridgeError(f"{label}: invalid SHA-256 digest {value!r}")
    return "sha256:" + m.group(1).lower()


def _canonical_json_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _canonical_sha256(obj, exclude=()):
    if isinstance(obj, dict) and exclude:
        data = {k: v for k, v in obj.items() if k not in exclude}
    else:
        data = obj
    return "sha256:" + hashlib.sha256(_canonical_json_bytes(data)).hexdigest()


def _merkle_root(leaves):
    """Deterministic binary SHA-256 Merkle root over canonical leaf strings."""
    if not leaves:
        return "sha256:" + hashlib.sha256(b"empty").hexdigest()
    level = [hashlib.sha256(leaf.encode("utf-8")).digest() for leaf in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(left + right).digest())
        level = nxt
    return "sha256:" + level[0].hex()


def _provenance_merkle_root(parameters):
    leaves = []
    for name in sorted(parameters):
        spec = parameters[name]
        if not isinstance(spec, dict):
            continue
        leaf = json.dumps(
            {
                "name": name,
                "source_kind": spec.get("source_kind"),
                "source_digest": spec.get("source_digest"),
                "source_ref": spec.get("source_ref"),
                "status": spec.get("status", "bound"),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        leaves.append(leaf)
    return _merkle_root(leaves)


def _quantile(sorted_vals, q):
    """Deterministic linear-interpolated quantile over a non-empty sorted list."""
    n = len(sorted_vals)
    if n == 1:
        return float(sorted_vals[0])
    pos = q * (n - 1)
    lo = math.floor(pos)
    hi = min(n - 1, lo + 1)
    frac = pos - lo
    return round(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]), 6)


def _build_empirical_buckets(sorted_vals, bucket_edges_ms=None):
    """Build sorted empirical bucket CDF `[{"le_ms", "count", "cdf"}]`."""
    n = len(sorted_vals)
    lo = sorted_vals[0]
    hi = sorted_vals[-1]

    if bucket_edges_ms is not None:
        edges = sorted({round(_parse_float(e, "bucket_edge_ms", minimum=0.0), 6) for e in bucket_edges_ms})
        if not edges or edges[-1] < hi:
            edges.append(round(hi, 6))
    else:
        if hi <= lo:
            edges = [round(hi, 6)]
        else:
            # 10 deterministic quantile + log/linear edges anchored on min..max.
            raw_edges = [
                _quantile(sorted_vals, frac)
                for frac in (0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 0.99, 1.00)
            ]
            edges = sorted({round(v, 6) for v in raw_edges})
            if edges[-1] < round(hi, 6):
                edges.append(round(hi, 6))

    buckets = []
    idx = 0
    for edge in edges:
        count = 0
        while idx < n and sorted_vals[idx] <= edge + 1e-12:
            count += 1
            idx += 1
        buckets.append({
            "le_ms": edge,
            "count": count,
            "cdf": round(idx / n, 6),
        })
    if idx < n:
        buckets.append({
            "le_ms": round(hi, 6),
            "count": n - idx,
            "cdf": 1.0,
        })
    elif buckets:
        buckets[-1]["cdf"] = 1.0
    return buckets


def _expand_prebinned_buckets(buckets_raw):
    if not isinstance(buckets_raw, list) or not buckets_raw:
        raise ChoraDesBridgeError("histogram buckets must be a non-empty list")
    parsed = []
    prev_edge = 0.0
    for b in buckets_raw:
        if not isinstance(b, dict) or "le_ms" not in b or "count" not in b:
            raise ChoraDesBridgeError("each histogram bucket requires 'le_ms' and 'count'")
        edge = _parse_float(b["le_ms"], "bucket.le_ms", minimum=0.0)
        cnt = _parse_int(b["count"], "bucket.count", minimum=0, maximum=1_000_000)
        parsed.append((edge, cnt))
    parsed.sort(key=lambda pair: pair[0])
    total = sum(c for _, c in parsed)
    if total <= 0:
        raise ChoraDesBridgeError("histogram buckets must have positive total count")

    samples = []
    for edge, cnt in parsed:
        mid = edge if prev_edge <= 0.0 else (prev_edge + edge) / 2.0
        for _ in range(cnt):
            samples.append(round(mid, 6))
        prev_edge = edge
    return samples, parsed


def _normalize_histogram_inputs(histograms):
    """Normalize raw latency samples, syscall event lists, or bucketed dicts into
    `{metric_name: sorted_samples_ms}`."""
    metric_samples = {}

    if isinstance(histograms, (list, tuple)):
        if not histograms:
            raise ChoraDesBridgeError("histograms input may not be empty")
        if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in histograms):
            metric_samples["fsync"] = sorted(_parse_float(x, "fsync sample", minimum=0.0) for x in histograms)
        elif all(isinstance(x, dict) for x in histograms):
            for ev in histograms:
                name = str(ev.get("metric") or ev.get("syscall") or ev.get("op") or "syscall").strip().lower()
                if not name:
                    name = "syscall"
                if "latency_ms" in ev:
                    ms = _parse_float(ev["latency_ms"], f"{name}.latency_ms", minimum=0.0)
                elif "latency_ns" in ev:
                    ms = _parse_float(ev["latency_ns"], f"{name}.latency_ns", minimum=0.0) / 1_000_000.0
                elif "latency_us" in ev:
                    ms = _parse_float(ev["latency_us"], f"{name}.latency_us", minimum=0.0) / 1_000.0
                else:
                    raise ChoraDesBridgeError(f"event record for {name!r} missing latency_ms/latency_us/latency_ns")
                metric_samples.setdefault(name, []).append(round(ms, 6))
            for k in list(metric_samples):
                metric_samples[k].sort()
        else:
            raise ChoraDesBridgeError("histograms sequence must contain either numeric latencies or event dicts")
    elif isinstance(histograms, dict):
        if not histograms:
            raise ChoraDesBridgeError("histograms mapping may not be empty")
        for raw_key, raw_val in histograms.items():
            key = str(raw_key).strip().lower()
            key = key.removesuffix("_ms")
            if not key:
                raise ChoraDesBridgeError(f"invalid histogram metric name: {raw_key!r}")
            if isinstance(raw_val, (list, tuple)):
                if not raw_val:
                    raise ChoraDesBridgeError(f"histogram {raw_key!r} must be non-empty")
                metric_samples[key] = sorted(
                    round(_parse_float(x, f"{raw_key} sample", minimum=0.0), 6) for x in raw_val
                )
            elif isinstance(raw_val, dict):
                if "samples_ms" in raw_val:
                    vals = raw_val["samples_ms"]
                    if not isinstance(vals, (list, tuple)) or not vals:
                        raise ChoraDesBridgeError(f"{raw_key}.samples_ms must be a non-empty list")
                    metric_samples[key] = sorted(
                        round(_parse_float(x, f"{raw_key}.samples_ms", minimum=0.0), 6) for x in vals
                    )
                elif "samples_ns" in raw_val:
                    vals = raw_val["samples_ns"]
                    if not isinstance(vals, (list, tuple)) or not vals:
                        raise ChoraDesBridgeError(f"{raw_key}.samples_ns must be a non-empty list")
                    metric_samples[key] = sorted(
                        round(_parse_float(x, f"{raw_key}.samples_ns", minimum=0.0) / 1_000_000.0, 6)
                        for x in vals
                    )
                elif "buckets" in raw_val:
                    vals, _ = _expand_prebinned_buckets(raw_val["buckets"])
                    metric_samples[key] = sorted(vals)
                else:
                    raise ChoraDesBridgeError(
                        f"histogram dict {raw_key!r} must contain 'samples_ms', 'samples_ns', or 'buckets'"
                    )
            else:
                raise ChoraDesBridgeError(f"unsupported histogram value for {raw_key!r}")
    else:
        raise ChoraDesBridgeError("histograms must be a mapping or non-empty sequence")

    return metric_samples


def _summarize_metric(sorted_vals, *, source_kind, source_digest, bucket_edges_ms=None):
    n = len(sorted_vals)
    buckets = _build_empirical_buckets(sorted_vals, bucket_edges_ms=bucket_edges_ms)
    return {
        "count": n,
        "min_ms": round(sorted_vals[0], 6),
        "max_ms": round(sorted_vals[-1], 6),
        "mean_ms": round(sum(sorted_vals) / n, 6),
        "p50_ms": _quantile(sorted_vals, 0.50),
        "p95_ms": _quantile(sorted_vals, 0.95),
        "p99_ms": _quantile(sorted_vals, 0.99),
        "buckets": buckets,
        "source_kind": source_kind,
        "source_digest": source_digest,
    }


def export_latency_histogram_to_chora_model(
    histograms,
    *,
    model_id="laplace_lease_fsync_race",
    source_kind="metron_attested",
    source_ref=None,
    lease_ttl_ms=None,
    eintr_rate=0.25,
    eintr_retry_backoff_ms=5.0,
    lease_renew_margin_ms=1.0,
    deadlock_timeout_ms=None,
    master_seed=20261225,
    trajectories=4000,
    horizon_ns=600_000_000_000,
    allow_caller_assumed=False,
    halt_on_unbound=True,
    bucket_edges_ms=None,
    extra_parameters=None,
):
    """Export measured Laplace syscall / `fsync` / lock-hold latency histograms
    (`p50/p95/p99`, empirical bucket CDF) into a provenance-tagged
    `chora.model-v1` (`mode: "des_calendar"`).

    Enforces ADR-0017 `CHORA-INV-03`:
      - `source_kind` must be `"metron_attested"` or `"ast_extracted"` (unless
        explicitly relaxed via `allow_caller_assumed=True` for `"caller_assumed"`).
      - Every calibrated parameter carries `source_kind` and SHA-256
        `source_digest` over the canonical measurement corpus.
      - Passing `lease_ttl_ms="unbound"` (or an `unbound` entry in
        `extra_parameters`) preserves an explicit `"unbound"` slot that halts
        `search_des_race_witness` before trajectory `0` (`needs_parameters`).
    """
    if not isinstance(model_id, str) or not model_id.strip():
        raise ChoraDesBridgeError("model_id: non-empty string required")
    if source_kind not in ALLOWED_PROVENANCE_SOURCES:
        raise ChoraDesBridgeError(
            f"unsupported source_kind {source_kind!r}; expected one of {', '.join(EXPORT_SOURCE_KINDS)}"
        )
    if source_kind == "caller_assumed" and not allow_caller_assumed:
        raise ChoraDesBridgeError(
            "CHORA-INV-03 provenance violation: source_kind='caller_assumed' rejected when allow_caller_assumed=False"
        )
    if source_kind not in EXPORT_SOURCE_KINDS and not (source_kind == "caller_assumed" and allow_caller_assumed):
        raise ChoraDesBridgeError(
            f"export_latency_histogram_to_chora_model requires source_kind in {EXPORT_SOURCE_KINDS}, got {source_kind!r}"
        )

    master_seed = _parse_int(master_seed, "master_seed", minimum=0, maximum=(1 << 63) - 1)
    trajectories = _parse_int(trajectories, "trajectories", minimum=1, maximum=MAX_TRAJECTORIES)
    horizon_ns = _parse_int(horizon_ns, "horizon_ns", minimum=1, maximum=(1 << 63) - 1)
    eintr_rate = _parse_float(eintr_rate, "eintr_rate", minimum=0.0, maximum=1.0)
    eintr_retry_backoff_ms = _parse_float(eintr_retry_backoff_ms, "eintr_retry_backoff_ms", minimum=0.0)
    lease_renew_margin_ms = _parse_float(lease_renew_margin_ms, "lease_renew_margin_ms", minimum=0.0)

    metric_samples = _normalize_histogram_inputs(histograms)
    measurement_digest = _canonical_sha256(
        {
            "metrics": {k: metric_samples[k] for k in sorted(metric_samples)},
            "source_kind": source_kind,
            "source_ref": source_ref,
        }
    )

    summaries = {}
    for name in sorted(metric_samples):
        summaries[name] = _summarize_metric(
            metric_samples[name],
            source_kind=source_kind,
            source_digest=measurement_digest,
            bucket_edges_ms=bucket_edges_ms,
        )

    # Identify canonical fsync and lock_hold distributions (falling back gracefully to syscall/primary metric).
    primary_name = "fsync" if "fsync" in summaries else ("syscall" if "syscall" in summaries else min(summaries))
    fsync_summary = summaries[primary_name]
    if "lock_hold" in summaries:
        lock_summary = summaries["lock_hold"]
    elif "futex" in summaries:
        lock_summary = summaries["futex"]
    elif "lock" in summaries:
        lock_summary = summaries["lock"]
    else:
        # Synthesize a conservative zero-lock baseline tagged with the same measurement digest.
        lock_summary = _summarize_metric(
            [0.0],
            source_kind=source_kind,
            source_digest=measurement_digest,
        )

    def _param(val, ptype="f64"):
        entry = {
            "type": ptype,
            "value": val,
            "source_kind": source_kind,
            "source_digest": measurement_digest,
        }
        if source_ref is not None:
            entry["source_ref"] = str(source_ref)
        return entry

    parameters = {
        "fsync_latency_p50_ms": _param(fsync_summary["p50_ms"]),
        "fsync_latency_p95_ms": _param(fsync_summary["p95_ms"]),
        "fsync_latency_p99_ms": _param(fsync_summary["p99_ms"]),
        "fsync_latency_max_ms": _param(fsync_summary["max_ms"]),
        "lock_hold_p50_ms": _param(lock_summary["p50_ms"]),
        "lock_hold_p95_ms": _param(lock_summary["p95_ms"]),
        "lock_hold_p99_ms": _param(lock_summary["p99_ms"]),
        "lock_hold_max_ms": _param(lock_summary["max_ms"]),
        "eintr_rate": _param(round(eintr_rate, 6)),
        "eintr_retry_backoff_ms": _param(round(eintr_retry_backoff_ms, 6)),
        "lease_renew_margin_ms": _param(round(lease_renew_margin_ms, 6)),
    }

    if lease_ttl_ms == "unbound":
        parameters["lease_ttl_ms"] = {
            "type": "f64",
            "status": "unbound",
            "source_kind": "unbound",
        }
    else:
        if lease_ttl_ms is None:
            # Default calibrated lease TTL sits between p50 and p95+lock_hold so tail stalls are testable.
            resolved_lease_ttl = round(
                max(1.0, fsync_summary["p95_ms"] + lock_summary["p50_ms"]),
                6,
            )
        else:
            resolved_lease_ttl = round(_parse_float(lease_ttl_ms, "lease_ttl_ms", minimum=0.001), 6)
        parameters["lease_ttl_ms"] = _param(resolved_lease_ttl)

    if deadlock_timeout_ms is not None:
        if deadlock_timeout_ms == "unbound":
            parameters["deadlock_timeout_ms"] = {
                "type": "f64",
                "status": "unbound",
                "source_kind": "unbound",
            }
        else:
            parameters["deadlock_timeout_ms"] = _param(
                round(_parse_float(deadlock_timeout_ms, "deadlock_timeout_ms", minimum=0.001), 6)
            )

    if extra_parameters:
        if not isinstance(extra_parameters, dict):
            raise ChoraDesBridgeError("extra_parameters must be a dict")
        for k, v in extra_parameters.items():
            if not isinstance(v, dict):
                raise ChoraDesBridgeError(f"extra_parameters[{k!r}] must be a parameter spec dict")
            parameters[str(k)] = dict(v)

    model = {
        "$schema": "https://krasforge.local/schemas/chora.model-v1.json",
        "schema": CHORA_MODEL_SCHEMA,
        "model_id": model_id.strip(),
        "mode": "des_calendar",
        "determinism": {
            "master_seed": master_seed,
            "trajectories": trajectories,
            "horizon_ns": horizon_ns,
            "fp_contract": "off",
            "reduction": "fixed_tree_4",
        },
        "provenance_policy": {
            "allow_caller_assumed": bool(allow_caller_assumed),
            "halt_on_unbound": bool(halt_on_unbound),
        },
        "measurement_digest": measurement_digest,
        "histograms": summaries,
        "parameters": parameters,
        "state": {
            "primary_holds_lease": {"type": "u64", "init": 1},
            "secondary_holds_lease": {"type": "u64", "init": 0},
            "active_leaders": {"type": "u64", "init": 1},
            "fsync_in_flight": {"type": "u64", "init": 0},
            "split_brain_events": {"type": "u64", "init": 0},
            "deadlock_events": {"type": "u64", "init": 0},
        },
        "stochastic": {
            "fsync_stall_dist": {
                "dist": "empirical_cdf",
                "metric": primary_name,
                "min_ms": fsync_summary["min_ms"],
                "max_ms": fsync_summary["max_ms"],
                "buckets": fsync_summary["buckets"],
            },
            "lock_hold_dist": {
                "dist": "empirical_cdf",
                "metric": "lock_hold" if "lock_hold" in summaries else primary_name,
                "min_ms": lock_summary["min_ms"],
                "max_ms": lock_summary["max_ms"],
                "buckets": lock_summary["buckets"],
            },
        },
        "transitions": [
            {
                "id": "primary_acquire_lease",
                "trigger": "calendar_at(0)",
                "expr": "primary_holds_lease' = 1; active_leaders' = 1",
            },
            {
                "id": "primary_begin_fsync",
                "trigger": "after(lock_hold_dist)",
                "expr": "fsync_in_flight' = 1",
            },
            {
                "id": "lease_expiry_check",
                "trigger": "calendar_at(lease_ttl_ms)",
                "expr": "secondary_holds_lease' = (fsync_in_flight == 1 ? 1 : 0)",
            },
            {
                "id": "primary_fsync_complete_stale_write",
                "trigger": "after(fsync_stall_dist + eintr_retry_backoff_ms)",
                "expr": "split_brain_events' = split_brain_events + (secondary_holds_lease == 1 ? 1 : 0)",
            },
        ],
        "invariants": [
            {
                "id": "inv_single_active_leader",
                "expr": "split_brain_events == 0 && active_leaders <= 1",
                "margin_expr": "lease_ttl_ms - (fsync_stall_ms + lock_hold_ms + eintr_backoff_ms)",
            },
            {
                "id": "inv_no_deadlock",
                "expr": "deadlock_events == 0",
                "margin_expr": "deadlock_timeout_ms - lock_hold_ms",
            },
        ],
        "outputs": ["receipt", "min_violating_witness", "quantiles"],
    }
    model["model_sha256"] = _canonical_sha256(model, exclude=("model_sha256",))
    return model


def _validate_model_preflight(model):
    """Enforce CHORA-INV-03 provenance & unbound parameter gates before trajectory 0."""
    if not isinstance(model, dict) or model.get("schema") != CHORA_MODEL_SCHEMA:
        raise ChoraDesBridgeError(f"expected schema {CHORA_MODEL_SCHEMA!r}")
    if model.get("mode") != "des_calendar":
        raise ChoraDesBridgeError(f"expected mode 'des_calendar', got {model.get('mode')!r}")
    params = model.get("parameters")
    if not isinstance(params, dict):
        raise ChoraDesBridgeError("chora.model-v1 missing 'parameters' mapping")

    policy = model.get("provenance_policy") or {}
    allow_caller_assumed = bool(policy.get("allow_caller_assumed", False))
    halt_on_unbound = bool(policy.get("halt_on_unbound", True))

    missing = []
    rejected = []
    for name in sorted(params):
        spec = params[name]
        if not isinstance(spec, dict):
            raise ChoraDesBridgeError(f"parameter {name!r} must be an object")
        sk = spec.get("source_kind")
        status = spec.get("status", "bound")
        if sk not in ALLOWED_PROVENANCE_SOURCES:
            rejected.append(name)
            continue
        if status == "unbound" or sk == "unbound" or "value" not in spec:
            missing.append(name)
            continue
        if sk == "caller_assumed" and not allow_caller_assumed:
            rejected.append(name)

    if missing and halt_on_unbound:
        return "needs_parameters", missing, rejected
    if rejected:
        return "provenance_rejected", missing, rejected
    return "ok", [], []


def _splitmix64(x):
    z = (x + 0x9E3779B97F4A7C15) & _MASK64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
    return (z ^ (z >> 31)) & _MASK64


def _counter_uniform(master_seed, trajectory_id, step_index, var_slot):
    """Counter-based deterministic PRNG in [0.0, 1.0) (`CHORA-INV-04`)."""
    h = _splitmix64(master_seed & _MASK64)
    h = _splitmix64(h ^ ((trajectory_id + 1) * 0xD6E8FEB86659FD93))
    h = _splitmix64(h ^ ((step_index + 1) * 0xA5A3564E27F8862D))
    h = _splitmix64(h ^ ((var_slot + 1) * 0x9E3779B97F4A7C15))
    # 53-bit IEEE-754 uniform float in [0, 1).
    return (h >> 11) * (1.0 / (1 << 53))


def _sample_empirical_cdf(dist_spec, u):
    """Sample a latency value in ms from an empirical bucket CDF."""
    buckets = dist_spec.get("buckets") or []
    min_ms = float(dist_spec.get("min_ms", 0.0))
    if not buckets:
        return min_ms
    prev_edge = min_ms
    prev_cdf = 0.0
    for b in buckets:
        edge = float(b["le_ms"])
        cdf = float(b["cdf"])
        if u <= cdf or cdf >= 1.0:
            span_cdf = max(cdf - prev_cdf, 1e-12)
            frac = max(0.0, min(1.0, (u - prev_cdf) / span_cdf))
            val = prev_edge + frac * max(0.0, edge - prev_edge)
            return round(val, 6)
        prev_edge = edge
        prev_cdf = cdf
    return round(float(buckets[-1]["le_ms"]), 6)


def _simulate_des_trajectory(
    *,
    master_seed,
    trajectory_id,
    lease_ttl_ms,
    fsync_dist,
    lock_dist,
    eintr_rate,
    eintr_retry_backoff_ms,
    lease_renew_margin_ms,
    deadlock_timeout_ms,
    horizon_ns,
    boundary_probe=False,
):
    """Execute one deterministic priority-heap DES calendar trajectory."""
    u_fsync = _counter_uniform(master_seed, trajectory_id, 0, 0)
    u_lock = _counter_uniform(master_seed, trajectory_id, 0, 1)
    u_eintr = _counter_uniform(master_seed, trajectory_id, 0, 2)
    u_poll = _counter_uniform(master_seed, trajectory_id, 0, 3)
    u_quantum = _counter_uniform(master_seed, trajectory_id, 0, 4)

    if boundary_probe:
        # Concentrate boundary_hunt probes in the upper empirical tail [0.90, 1.0).
        u_fsync = 0.90 + 0.10 * u_fsync
        u_lock = 0.80 + 0.20 * u_lock

    fsync_stall_ms = _sample_empirical_cdf(fsync_dist, u_fsync)
    lock_hold_ms = _sample_empirical_cdf(lock_dist, u_lock)
    eintr_triggered = (eintr_rate > 0.0) and (u_eintr < (min(1.0, eintr_rate * 2.0) if boundary_probe else eintr_rate))
    eintr_count = 1 if eintr_triggered else 0
    eintr_backoff_ms = round(eintr_retry_backoff_ms * eintr_count, 6)
    secondary_poll_offset_ms = round(0.05 + u_poll * max(0.05, min(lease_renew_margin_ms, 2.0)), 6)
    sched_quantum = 200 + int(u_quantum * 1800)

    lease_ttl_ns = round(lease_ttl_ms * 1_000_000.0)
    lock_hold_ns = round(lock_hold_ms * 1_000_000.0)
    fsync_stall_ns = round(fsync_stall_ms * 1_000_000.0)
    eintr_backoff_ns = round(eintr_backoff_ms * 1_000_000.0)
    secondary_poll_offset_ns = max(1_000, round(secondary_poll_offset_ms * 1_000_000.0))

    # Priority-heap DES calendar: (timestamp_ns, priority, event_id, kind, actor, payload)
    calendar = []
    next_eid = 0

    def push(ts_ns, prio, kind, actor, payload):
        nonlocal next_eid
        if ts_ns <= horizon_ns:
            heapq.heappush(calendar, (int(ts_ns), int(prio), next_eid, kind, actor, payload))
            next_eid += 1

    push(0, 0, "lease_acquire", "primary", {"epoch": 1, "syscall": "openat", "duration_ns": 0})
    push(10_000, 1, "lock_acquire", "primary", {"epoch": 1, "syscall": "futex", "duration_ns": lock_hold_ns})

    fsync_start_ns = 10_000 + lock_hold_ns
    push(fsync_start_ns, 2, "fsync_start", "primary", {"epoch": 1, "syscall": "fsync", "duration_ns": fsync_stall_ns})

    if eintr_count > 0:
        eintr_at_ns = fsync_start_ns + max(1_000, fsync_stall_ns // 2)
        push(
            eintr_at_ns,
            2,
            "syscall_eintr",
            "primary",
            {"epoch": 1, "syscall": "fsync", "duration_ns": eintr_backoff_ns, "nth": 1},
        )

    fsync_complete_ns = fsync_start_ns + fsync_stall_ns + eintr_backoff_ns
    push(
        fsync_complete_ns,
        3,
        "fsync_complete",
        "primary",
        {"epoch": 1, "syscall": "fsync", "duration_ns": fsync_stall_ns + eintr_backoff_ns},
    )
    push(lease_ttl_ns, 1, "lease_expire", "coordinator", {"epoch": 1, "syscall": "clock_nanosleep", "duration_ns": 0})

    if deadlock_timeout_ms is not None:
        dl_ns = round(deadlock_timeout_ms * 1_000_000.0)
        if lock_hold_ns > dl_ns:
            push(dl_ns, 1, "deadlock_timeout", "primary", {"epoch": 1, "syscall": "futex", "duration_ns": lock_hold_ns})

    ordered_events = []
    primary_completed = False
    lease_expired = False
    secondary_active = False
    violation_kind = None
    invariant_id = None

    while calendar:
        ts_ns, prio, eid, kind, actor, payload = heapq.heappop(calendar)
        ev_record = {
            "event_id": eid,
            "timestamp_ns": ts_ns,
            "priority": prio,
            "kind": kind,
            "actor": actor,
            "syscall": payload.get("syscall"),
            "duration_ns": int(payload.get("duration_ns", 0)),
            "epoch": int(payload.get("epoch", 1)),
            "detail": "",
        }

        if kind == "lease_acquire":
            ev_record["detail"] = "primary acquired lease epoch=1"
            ordered_events.append(ev_record)
        elif kind == "lock_acquire":
            ev_record["detail"] = f"primary holds mutex for {lock_hold_ms:.3f}ms"
            ordered_events.append(ev_record)
        elif kind == "deadlock_timeout":
            ev_record["detail"] = f"lock hold {lock_hold_ms:.3f}ms exceeded deadlock_timeout_ms={deadlock_timeout_ms:.3f}ms"
            ordered_events.append(ev_record)
            violation_kind = "deadlock"
            invariant_id = "inv_no_deadlock"
            break
        elif kind == "fsync_start":
            ev_record["detail"] = f"primary entered fsync stall={fsync_stall_ms:.3f}ms"
            ordered_events.append(ev_record)
        elif kind == "syscall_eintr":
            ev_record["detail"] = f"EINTR interrupted fsync (nth=1), retry backoff={eintr_backoff_ms:.3f}ms"
            ordered_events.append(ev_record)
        elif kind == "lease_expire":
            if primary_completed:
                ev_record["detail"] = "primary already renewed lease before ttl"
                ordered_events.append(ev_record)
            else:
                lease_expired = True
                ev_record["detail"] = f"lease ttl={lease_ttl_ms:.3f}ms expired while primary stalled in fsync"
                ordered_events.append(ev_record)
                push(
                    ts_ns + secondary_poll_offset_ns,
                    1,
                    "secondary_acquire_lease",
                    "secondary",
                    {"epoch": 2, "syscall": "openat", "duration_ns": 0},
                )
        elif kind == "secondary_acquire_lease":
            secondary_active = True
            ev_record["detail"] = "secondary acquired lease epoch=2"
            ordered_events.append(ev_record)
        elif kind == "fsync_complete":
            primary_completed = True
            ev_record["detail"] = "primary fsync returned"
            ordered_events.append(ev_record)
            if lease_expired or secondary_active:
                push(
                    ts_ns + 1_000,
                    4,
                    "stale_primary_write",
                    "primary",
                    {"epoch": 1, "syscall": "pwrite64", "duration_ns": 0},
                )
        elif kind == "stale_primary_write":
            ev_record["detail"] = "primary committed write under stale epoch=1 while secondary holds epoch=2 (split-brain)"
            ordered_events.append(ev_record)
            violation_kind = "split_brain"
            invariant_id = "inv_single_active_leader"
            break

    total_stall_ms = round(fsync_complete_ns / 1_000_000.0, 6)
    if violation_kind == "deadlock" and deadlock_timeout_ms is not None:
        margin_ms = round(deadlock_timeout_ms - lock_hold_ms, 6)
    else:
        margin_ms = round(lease_ttl_ms - total_stall_ms, 6)

    parameter_point = {
        "lease_ttl_ms": round(lease_ttl_ms, 6),
        "fsync_stall_ms": round(fsync_stall_ms, 6),
        "lock_hold_ms": round(lock_hold_ms, 6),
        "eintr_count": eintr_count,
        "eintr_backoff_ms": round(eintr_backoff_ms, 6),
        "eintr_syscall": "fsync",
        "eintr_nth": 1,
        "fsync_nth": 1,
        "dropped_fsync_errno": 0,
        "sched_quantum": sched_quantum,
        "secondary_poll_offset_ms": round(secondary_poll_offset_ms, 6),
        "total_stall_ms": total_stall_ms,
    }
    return {
        "trajectory_id": trajectory_id,
        "violated": violation_kind is not None,
        "violation_kind": violation_kind,
        "invariant_id": invariant_id,
        "invariant_margin_ms": margin_ms,
        "parameter_point": parameter_point,
        "ordered_events": ordered_events,
    }


def _build_witness_doc(model, traj):
    witness = {
        "schema": CHORA_WITNESS_SCHEMA,
        "model_id": model["model_id"],
        "model_sha256": model.get("model_sha256") or _canonical_sha256(model, exclude=("model_sha256",)),
        "invariant_id": traj["invariant_id"],
        "violation_kind": traj["violation_kind"],
        "master_seed": int(model["determinism"]["master_seed"]),
        "trajectory_id": int(traj["trajectory_id"]),
        "invariant_margin_ms": round(float(traj["invariant_margin_ms"]), 6),
        "parameter_point": traj["parameter_point"],
        "ordered_events": traj["ordered_events"],
    }
    witness["digest"] = canonical_digest(witness)
    return witness


def _local_des_calendar_sweep(model, *, search_strategy="boundary_hunt", max_trajectories=None):
    det = model.get("determinism") or {}
    master_seed = _parse_int(det.get("master_seed", 1), "determinism.master_seed", minimum=0)
    trajectories = _parse_int(det.get("trajectories", 1000), "determinism.trajectories", minimum=1, maximum=MAX_TRAJECTORIES)
    if max_trajectories is not None:
        trajectories = min(trajectories, _parse_int(max_trajectories, "max_trajectories", minimum=1, maximum=MAX_TRAJECTORIES))
    horizon_ns = _parse_int(det.get("horizon_ns", 600_000_000_000), "determinism.horizon_ns", minimum=1)

    params = model["parameters"]
    lease_ttl_ms = float(params["lease_ttl_ms"]["value"])
    eintr_rate = float(params.get("eintr_rate", {}).get("value", 0.25))
    eintr_retry_backoff_ms = float(params.get("eintr_retry_backoff_ms", {}).get("value", 5.0))
    lease_renew_margin_ms = float(params.get("lease_renew_margin_ms", {}).get("value", 1.0))
    deadlock_timeout_ms = (
        float(params["deadlock_timeout_ms"]["value"])
        if "deadlock_timeout_ms" in params and "value" in params["deadlock_timeout_ms"]
        else None
    )

    stoch = model.get("stochastic") or {}
    fsync_dist = stoch.get("fsync_stall_dist") or {
        "min_ms": float(params.get("fsync_latency_p50_ms", {}).get("value", 1.0)),
        "buckets": [{"le_ms": float(params.get("fsync_latency_p99_ms", {}).get("value", 10.0)), "count": 1, "cdf": 1.0}],
    }
    lock_dist = stoch.get("lock_hold_dist") or {
        "min_ms": float(params.get("lock_hold_p50_ms", {}).get("value", 0.0)),
        "buckets": [{"le_ms": float(params.get("lock_hold_p99_ms", {}).get("value", 1.0)), "count": 1, "cdf": 1.0}],
    }

    margins = []
    violations = 0
    best_violating = None
    best_key = None

    for tid in range(trajectories):
        boundary_probe = (search_strategy == "boundary_hunt") and (tid % 4 == 3)
        res = _simulate_des_trajectory(
            master_seed=master_seed,
            trajectory_id=tid,
            lease_ttl_ms=lease_ttl_ms,
            fsync_dist=fsync_dist,
            lock_dist=lock_dist,
            eintr_rate=eintr_rate,
            eintr_retry_backoff_ms=eintr_retry_backoff_ms,
            lease_renew_margin_ms=lease_renew_margin_ms,
            deadlock_timeout_ms=deadlock_timeout_ms,
            horizon_ns=horizon_ns,
            boundary_probe=boundary_probe,
        )
        margins.append(res["invariant_margin_ms"])
        if res["violated"]:
            violations += 1
            # Minimal violating witness: fewest events, shortest finish time, lowest trajectory_id.
            end_ts = res["ordered_events"][-1]["timestamp_ns"] if res["ordered_events"] else horizon_ns
            cand_key = (len(res["ordered_events"]), end_ts, tid)
            if best_key is None or cand_key < best_key:
                best_key = cand_key
                best_violating = res

    margins.sort()
    model_sha256 = model.get("model_sha256") or _canonical_sha256(model, exclude=("model_sha256",))
    witness = _build_witness_doc(model, best_violating) if best_violating is not None else None
    receipt = {
        "schema": CHORA_RECEIPT_SCHEMA,
        "status": "invariant_violated" if witness is not None else "verified_envelope",
        "model_id": model["model_id"],
        "model_sha256": model_sha256,
        "input_provenance_merkle_root": _provenance_merkle_root(params),
        "master_seed": master_seed,
        "trajectories_executed": trajectories,
        "violations_found": violations,
        "search_backend": "local_des_calendar",
        "search_strategy": search_strategy,
        "quantiles": {
            "margin_ms_min": round(margins[0], 6),
            "margin_ms_p05": _quantile(margins, 0.05),
            "margin_ms_p50": _quantile(margins, 0.50),
            "margin_ms_p95": _quantile(margins, 0.95),
            "margin_ms_max": round(margins[-1], 6),
        },
        "witness_digest": witness["digest"] if witness is not None else None,
    }
    receipt["output_sha256"] = _canonical_sha256(
        {"receipt": receipt, "witness": witness},
        exclude=("output_sha256",),
    )
    return {
        "receipt": receipt,
        "witness": witness,
    }


def _default_http_transport(endpoint, payload, headers, timeout):
    body = _canonical_json_bytes(payload)
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
    return json.loads(raw)


def search_des_race_witness(
    model,
    *,
    endpoint=DEFAULT_CHORA_ENDPOINT,
    transport=None,
    fallback_local=True,
    search_strategy="boundary_hunt",
    max_trajectories=None,
    timeout=10.0,
    traceparent=None,
):
    """Search for a minimal violating `chora.witness-v1` split-brain or deadlock
    schedule by invoking Chora `:8200 /v2/model/sweep` (via `transport` or HTTP),
    with deterministic local priority-heap DES calendar fallback.

    Enforces ADR-0017 `CHORA-INV-03` before trajectory `0`:
      - Unbound parameter -> `status == "needs_parameters"`, `trajectories_executed == 0`.
      - Disallowed `caller_assumed` -> `status == "provenance_rejected"`, `trajectories_executed == 0`.
    """
    if search_strategy not in SEARCH_STRATEGIES:
        raise ChoraDesBridgeError(
            f"unsupported search_strategy {search_strategy!r}; expected one of {', '.join(SEARCH_STRATEGIES)}"
        )

    status, missing, rejected = _validate_model_preflight(model)
    model_sha256 = model.get("model_sha256") or _canonical_sha256(model, exclude=("model_sha256",))
    master_seed = int((model.get("determinism") or {}).get("master_seed", 1))
    prov_root = _provenance_merkle_root(model["parameters"])

    if status != "ok":
        receipt = {
            "schema": CHORA_RECEIPT_SCHEMA,
            "status": status,
            "model_id": model.get("model_id", ""),
            "model_sha256": model_sha256,
            "input_provenance_merkle_root": prov_root,
            "master_seed": master_seed,
            "trajectories_executed": 0,
            "violations_found": 0,
            "missing_parameters": missing,
            "rejected_parameters": rejected,
            "search_backend": "preflight_gate",
            "search_strategy": search_strategy,
            "witness_digest": None,
        }
        receipt["output_sha256"] = _canonical_sha256(receipt, exclude=("output_sha256",))
        return {"receipt": receipt, "witness": None}

    headers = {}
    if traceparent:
        headers["traceparent"] = str(traceparent)

    request_payload = dict(model)
    if max_trajectories is not None:
        det = dict(request_payload.get("determinism") or {})
        det["trajectories"] = min(
            int(det.get("trajectories", max_trajectories)),
            _parse_int(max_trajectories, "max_trajectories", minimum=1, maximum=MAX_TRAJECTORIES),
        )
        request_payload["determinism"] = det
    if traceparent:
        request_payload["_meta"] = {"traceparent": str(traceparent)}

    caller = transport if transport is not None else (_default_http_transport if endpoint else None)
    remote_err = None
    if caller is not None:
        try:
            resp = caller(endpoint, request_payload, headers, float(timeout))
            if not isinstance(resp, dict):
                raise ChoraDesBridgeError("Chora /v2/model/sweep returned non-object payload")
            receipt = resp.get("receipt")
            witness = resp.get("witness") or resp.get("min_violating_witness")
            if receipt is None and resp.get("schema") == CHORA_RECEIPT_SCHEMA:
                receipt = dict(resp)
            if not isinstance(receipt, dict):
                raise ChoraDesBridgeError("Chora /v2/model/sweep response missing 'receipt'")
            receipt = dict(receipt)
            receipt.setdefault("schema", CHORA_RECEIPT_SCHEMA)
            receipt.setdefault("model_sha256", model_sha256)
            receipt.setdefault("input_provenance_merkle_root", prov_root)
            receipt.setdefault("master_seed", master_seed)
            receipt.setdefault("search_backend", "chora_http")
            if witness is not None:
                witness = _validate_witness(witness, allow_missing_digest=True)
                receipt["witness_digest"] = witness["digest"]
            if "output_sha256" not in receipt:
                receipt["output_sha256"] = _canonical_sha256(
                    {"receipt": receipt, "witness": witness},
                    exclude=("output_sha256",),
                )
            return {"receipt": receipt, "witness": witness}
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, ChoraDesBridgeError) as e:
            remote_err = e
            if not fallback_local:
                raise ChoraDesBridgeError(f"Chora /v2/model/sweep request failed: {e}") from None

    if not fallback_local:
        raise ChoraDesBridgeError(f"Chora sweep unavailable and fallback_local=False ({remote_err})")

    local_result = _local_des_calendar_sweep(
        model,
        search_strategy=search_strategy,
        max_trajectories=max_trajectories,
    )
    if remote_err is not None:
        local_result["receipt"]["fallback_reason"] = str(remote_err)
    return local_result


def _validate_witness(witness, *, allow_missing_digest=False):
    if isinstance(witness, str) and os.path.isfile(witness):
        try:
            with open(witness, encoding="utf-8") as f:
                witness = json.load(f)
        except (OSError, ValueError) as e:
            raise ChoraDesBridgeError(f"failed to load witness {witness!r}: {e}") from None

    if not isinstance(witness, dict):
        raise ChoraDesBridgeError("witness must be a chora.witness-v1 object or JSON file path")
    if witness.get("schema") != CHORA_WITNESS_SCHEMA:
        raise ChoraDesBridgeError(f"expected witness schema {CHORA_WITNESS_SCHEMA!r}, got {witness.get('schema')!r}")

    for req in ("trajectory_id", "parameter_point", "ordered_events"):
        if req not in witness:
            raise ChoraDesBridgeError(f"chora.witness-v1 missing required field {req!r}")
    if not isinstance(witness["parameter_point"], dict):
        raise ChoraDesBridgeError("chora.witness-v1 parameter_point must be an object")
    if not isinstance(witness["ordered_events"], list) or not witness["ordered_events"]:
        raise ChoraDesBridgeError("chora.witness-v1 ordered_events must be a non-empty list")

    tid = _parse_int(witness["trajectory_id"], "witness.trajectory_id", minimum=0)
    master_seed = _parse_int(witness.get("master_seed", 1), "witness.master_seed", minimum=0)

    normalized = {
        "schema": CHORA_WITNESS_SCHEMA,
        "model_id": str(witness.get("model_id", "laplace_lease_fsync_race")),
        "model_sha256": (
            _normalize_sha256(witness["model_sha256"], "witness.model_sha256")
            if witness.get("model_sha256")
            else _canonical_sha256({"model_id": witness.get("model_id", ""), "trajectory_id": tid})
        ),
        "invariant_id": str(witness.get("invariant_id", "inv_single_active_leader")),
        "violation_kind": str(witness.get("violation_kind", "split_brain")),
        "master_seed": master_seed,
        "trajectory_id": tid,
        "invariant_margin_ms": round(float(witness.get("invariant_margin_ms", -1.0)), 6),
        "parameter_point": dict(witness["parameter_point"]),
        "ordered_events": list(witness["ordered_events"]),
    }

    expected_digest = canonical_digest(witness)
    if "digest" in witness and witness["digest"] is not None:
        got = _normalize_sha256(witness["digest"], "witness.digest")
        if got != expected_digest:
            raise ChoraDesBridgeError(f"chora.witness-v1 digest mismatch: expected {expected_digest}, got {got}")
        normalized["digest"] = got
    elif allow_missing_digest:
        normalized["digest"] = canonical_digest(normalized)
    else:
        raise ChoraDesBridgeError("chora.witness-v1 missing canonical 'digest'")
    return normalized


def _derive_schedule_seed(master_seed, trajectory_id, witness_digest):
    raw = f"{master_seed}:{trajectory_id}:{witness_digest}".encode()
    h = int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")
    return 1 + (h % ((1 << 31) - 2))


def translate_witness_to_fault_schedule(witness, *, base_seed=None):
    """Translate a `chora.witness-v1` schedule directly into a deterministic
    Laplace `fault_schedule_probe` schedule (`--schedule-seed`, `sched_quantum`,
    exact `EINTR` / `dropped_fsync` / `partial_read` rules, and timing delays)."""
    w = _validate_witness(witness, allow_missing_digest=False)
    pp = w["parameter_point"]
    events = w["ordered_events"]

    schedule_seed = (
        _parse_int(base_seed, "base_seed", minimum=0, maximum=(1 << 63) - 1)
        if base_seed is not None
        else _derive_schedule_seed(w["master_seed"], w["trajectory_id"], w["digest"])
    )
    sched_quantum = _parse_int(pp.get("sched_quantum", 1000), "sched_quantum", minimum=1, maximum=10_000_000)

    fault_specs = []
    timing_injections = []
    eintr_seen = 0
    fsync_seen = 0

    for ev in events:
        if not isinstance(ev, dict):
            raise ChoraDesBridgeError("ordered_events entries must be objects")
        kind = str(ev.get("kind", "")).strip()
        ts_ns = _parse_int(ev.get("timestamp_ns", 0), "event.timestamp_ns", minimum=0)
        duration_ns = _parse_int(ev.get("duration_ns", 0), "event.duration_ns", minimum=0)
        syscall = ev.get("syscall")

        if kind == "syscall_eintr":
            eintr_seen += 1
            sc = str(syscall or pp.get("eintr_syscall", "fsync"))
            nth = _parse_int(pp.get("eintr_nth", eintr_seen), "eintr_nth", minimum=1)
            fault_specs.append(FaultSpec("EINTR", syscall=sc, nth=nth))
            timing_injections.append({
                "timestamp_ns": ts_ns,
                "kind": "eintr_retry_backoff",
                "syscall": sc,
                "duration_ms": round(duration_ns / 1_000_000.0, 6),
                "nth": nth,
            })
        elif kind in ("fsync_start", "fsync_stall", "fsync_drop"):
            fsync_seen += 1
            nth = _parse_int(pp.get("fsync_nth", fsync_seen), "fsync_nth", minimum=1)
            errno = _parse_int(pp.get("dropped_fsync_errno", 0), "dropped_fsync_errno", minimum=0, maximum=255)
            if kind == "fsync_drop" or errno != 0 or duration_ns > 0:
                fault_specs.append(FaultSpec("dropped_fsync", nth=nth, errno=errno))
            timing_injections.append({
                "timestamp_ns": ts_ns,
                "kind": "fsync_delay",
                "syscall": "fsync",
                "duration_ms": round(duration_ns / 1_000_000.0, 6),
                "nth": nth,
            })
        elif kind == "lock_acquire" and duration_ns > 0:
            timing_injections.append({
                "timestamp_ns": ts_ns,
                "kind": "lock_hold_delay",
                "syscall": str(syscall or "futex"),
                "duration_ms": round(duration_ns / 1_000_000.0, 6),
                "nth": 1,
            })
        elif kind == "partial_read":
            nth = _parse_int(ev.get("nth", 1), "partial_read.nth", minimum=1)
            max_bytes = _parse_int(ev.get("max_bytes", 1), "partial_read.max_bytes", minimum=1, maximum=1 << 20)
            fault_specs.append(FaultSpec("partial_read", nth=nth, max_bytes=max_bytes))

    # Deduplicate FaultSpecs preserving deterministic order while respecting Laplace's 32-fault cap.
    dedup_faults = []
    seen_args = set()
    for f in fault_specs:
        ka = f.to_kernel_arg()
        if ka not in seen_args:
            seen_args.add(ka)
            dedup_faults.append(f)

    if len(dedup_faults) > MAX_FAULTS_PER_SCHEDULE:
        raise ChoraDesBridgeError(f"translated witness exceeds {MAX_FAULTS_PER_SCHEDULE} fault rules")

    fault_args = []
    cli_flags = ["--schedule-seed", str(schedule_seed), "--sched-quantum", str(sched_quantum)]
    for f in dedup_faults:
        if f.kind == "EINTR":
            arg = f"eintr:{f.nr}:{f.nth}"
        elif f.kind == "partial_read":
            arg = f"partial_read:{f.nth}:{f.max_bytes}"
        else:
            arg = f"dropped_fsync:{f.nth}:{f.errno}"
        fault_args.append(arg)
        cli_flags.extend(["--fault", arg])

    schedule = {
        "schema": LAPLACE_CHORA_SCHEDULE_SCHEMA,
        "witness_digest": w["digest"],
        "trajectory_id": w["trajectory_id"],
        "schedule_seed": schedule_seed,
        "sched_quantum": sched_quantum,
        "faults": [f.to_dict() for f in dedup_faults],
        "fault_args": fault_args,
        "cli_flags": cli_flags,
        "timing_injections": timing_injections,
        "parameters": {
            "lease_ttl_ms": round(float(pp.get("lease_ttl_ms", 50.0)), 6),
            "fsync_stall_ms": round(float(pp.get("fsync_stall_ms", 0.0)), 6),
            "lock_hold_ms": round(float(pp.get("lock_hold_ms", 0.0)), 6),
            "eintr_count": int(pp.get("eintr_count", eintr_seen)),
            "eintr_backoff_ms": round(float(pp.get("eintr_backoff_ms", 0.0)), 6),
            "eintr_nth": int(pp.get("eintr_nth", 1)),
            "eintr_syscall_nr": SYSCALL_NUMBERS.get(str(pp.get("eintr_syscall", "fsync")), 74),
            "fsync_nth": int(pp.get("fsync_nth", 1)),
            "dropped_fsync_errno": int(pp.get("dropped_fsync_errno", 0)),
            "secondary_poll_offset_ms": round(float(pp.get("secondary_poll_offset_ms", 0.5)), 6),
            "violation_kind": w["violation_kind"],
        },
    }
    schedule["digest"] = canonical_digest(schedule)
    return schedule


def _schedule_to_wire_text(schedule):
    p = schedule["parameters"]
    lines = [
        LAPLACE_CHORA_WIRE_MAGIC,
        f"schedule_seed {schedule['schedule_seed']}",
        f"sched_quantum {schedule['sched_quantum']}",
        f"trajectory_id {schedule['trajectory_id']}",
        f"lease_ttl_ms {p['lease_ttl_ms']:.6f}",
        f"fsync_stall_ms {p['fsync_stall_ms']:.6f}",
        f"lock_hold_ms {p['lock_hold_ms']:.6f}",
        f"eintr_backoff_ms {p['eintr_backoff_ms']:.6f}",
        f"secondary_poll_offset_ms {p['secondary_poll_offset_ms']:.6f}",
        f"eintr_count {p['eintr_count']}",
        f"eintr_nth {p['eintr_nth']}",
        f"eintr_syscall_nr {p['eintr_syscall_nr']}",
        f"fsync_nth {p['fsync_nth']}",
        f"dropped_fsync_errno {p['dropped_fsync_errno']}",
        f"violation_kind {p['violation_kind']}",
    ]
    return "\n".join(lines) + "\n"


def write_chora_des_bridge_header(path):
    """Write `laplace_chora_des_bridge.h` for x86-64 C/C++ binaries."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(CHORA_DES_BRIDGE_HEADER)
    return os.path.abspath(path)


def _write_schedule_files(directory, schedule):
    os.makedirs(directory, exist_ok=True)
    txt_path = os.path.join(directory, "chora_des_schedule.txt")
    json_path = os.path.join(directory, "chora_des_schedule.json")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(_schedule_to_wire_text(schedule))
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(schedule, f, indent=2, sort_keys=True)
        f.write("\n")
    return txt_path, json_path


def _is_static_elf64_x86_64(program):
    """True iff `program` is a static x86-64 ELF64 binary (no PT_INTERP)."""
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
                if p_type == 3:  # PT_INTERP -> dynamically linked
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


def _parse_des_output(text):
    """Parse structured `des:` telemetry emitted by a replayed x86-64 binary."""
    bug_reproduced = False
    violation = None
    violation_kind = None
    primary_epoch = None
    secondary_epoch = None
    fsync_stall_ms = 0.0
    lease_ttl_ms = 0.0
    eintr_injected = 0
    step_count = 0
    trace_digest = None

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line.startswith("des:"):
            continue
        rest = line[len("des:"):].strip()
        kv = {}
        for m in _KV_RE.finditer(rest):
            kv[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)

        if "bug_reproduced" in kv:
            bug_reproduced = kv["bug_reproduced"].lower() in ("1", "true", "yes")
        if "split_brain" in kv and kv["split_brain"].lower() in ("1", "true", "yes"):
            bug_reproduced = True
            violation_kind = violation_kind or "split_brain"
        if "violation" in kv and kv["violation"] not in ("", "none", "null"):
            violation = kv["violation"]
            bug_reproduced = True
        if "violation_kind" in kv and kv["violation_kind"] not in ("", "none", "null"):
            violation_kind = kv["violation_kind"]
        if "primary_epoch" in kv:
            try:
                primary_epoch = int(kv["primary_epoch"], 0)
            except ValueError:
                pass
        if "secondary_epoch" in kv:
            try:
                secondary_epoch = int(kv["secondary_epoch"], 0)
            except ValueError:
                pass
        if "fsync_stall_ms" in kv:
            try:
                fsync_stall_ms = round(float(kv["fsync_stall_ms"]), 6)
            except ValueError:
                pass
        if "lease_ttl_ms" in kv:
            try:
                lease_ttl_ms = round(float(kv["lease_ttl_ms"]), 6)
            except ValueError:
                pass
        if "eintr_injected" in kv:
            try:
                eintr_injected = int(kv["eintr_injected"], 0)
            except ValueError:
                pass
        if "steps" in kv:
            try:
                step_count = max(step_count, int(kv["steps"], 0))
            except ValueError:
                pass
        if "trace_digest" in kv:
            trace_digest = kv["trace_digest"]

    if trace_digest is not None:
        trace_digest = _normalize_sha256(trace_digest, "trace_digest")
    else:
        trace_digest = canonical_digest(
            {
                "bug_reproduced": bug_reproduced,
                "violation": violation,
                "violation_kind": violation_kind,
                "primary_epoch": primary_epoch,
                "secondary_epoch": secondary_epoch,
                "eintr_injected": eintr_injected,
                "stdout_sha256": hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest(),
            }
        )

    return {
        "bug_reproduced": bug_reproduced,
        "violation": violation,
        "violation_kind": violation_kind,
        "primary_epoch": primary_epoch,
        "secondary_epoch": secondary_epoch,
        "fsync_stall_ms": fsync_stall_ms,
        "lease_ttl_ms": lease_ttl_ms,
        "eintr_injected": eintr_injected,
        "steps": step_count,
        "trace_digest": trace_digest,
    }


def _run_native_host_once(program, args, schedule, *, timeout=60.0):
    with tempfile.TemporaryDirectory(prefix="laplace-chora-des-run-") as rundir:
        sched_txt, sched_json = _write_schedule_files(rundir, schedule)
        env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "TZ": "UTC",
            "LAPLACE_CHORA_FAULT_SCHEDULE": sched_txt,
            "LAPLACE_CHORA_FAULT_SCHEDULE_JSON": sched_json,
            "LAPLACE_SCHEDULE_SEED": str(schedule["schedule_seed"]),
            "LAPLACE_SCHED_QUANTUM": str(schedule["sched_quantum"]),
            "LAPLACE_NETWORK_ISOLATED": "1",
        }
        try:
            proc = subprocess.run(
                [program, *args],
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
            raise ChoraDesBridgeError(f"x86-64 binary timed out after {timeout:g}s") from None
        except OSError as e:
            raise ChoraDesBridgeError(f"failed to execute {program!r}: {e}") from None

    output_text = (proc.stdout or "").replace("\r", "")
    parsed = _parse_des_output(output_text)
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


def replay_chora_witness_on_binary(
    program,
    witness,
    *,
    args=(),
    base_seed=None,
    verify_runs=2,
    mode="auto",
    bundle_out=None,
    memory="256M",
    stop_after=0,
    timeout=120.0,
    dir=None,
    kernel=None,
    receipt_out=None,
):
    """Translate a `chora.witness-v1` schedule into a deterministic Laplace
    `fault_schedule_probe` schedule and replay it on a compiled x86-64 binary,
    verifying `epochs_diverged == 0` across `verify_runs >= 2` cold runs."""
    if not isinstance(program, str) or not os.path.isfile(program):
        raise ChoraDesBridgeError(f"program not found: {program!r}")
    if mode not in EXECUTION_MODES:
        raise ChoraDesBridgeError(f"unsupported mode {mode!r}; expected one of {', '.join(EXECUTION_MODES)}")

    verify_runs = _parse_int(verify_runs, "verify_runs", minimum=MIN_VERIFY_RUNS, maximum=MAX_VERIFY_RUNS)
    stop_after = _parse_int(stop_after, "stop_after", minimum=0, maximum=10000)

    valid_witness = _validate_witness(witness, allow_missing_digest=False)
    schedule = translate_witness_to_fault_schedule(valid_witness, base_seed=base_seed)

    resolved_mode = mode
    if resolved_mode == "auto":
        resolved_mode = "laplace_vm" if _can_run_laplace_vm(program, require_static=True) else "native_host"

    prog_sha = lb.sha256_file(program)
    bundle_info = None

    if resolved_mode == "laplace_vm":
        if not _can_run_laplace_vm(program, require_static=False):
            raise ChoraDesBridgeError(
                "laplace_vm mode requires build/laplace.elf, qemu-system-x86_64, and an x86-64 ELF binary"
            )
        with tempfile.TemporaryDirectory(prefix="laplace-chora-vm-", dir=dir) as workdir:
            sched_txt, sched_json = _write_schedule_files(workdir, schedule)
            guest_files = [
                (sched_txt, "/etc/laplace-chora-des/schedule.txt"),
                (sched_json, "/etc/laplace-chora-des/schedule.json"),
            ]
            guest_env = (
                "LAPLACE_CHORA_FAULT_SCHEDULE=/etc/laplace-chora-des/schedule.txt "
                "LAPLACE_CHORA_FAULT_SCHEDULE_JSON=/etc/laplace-chora-des/schedule.json "
                f"LAPLACE_SCHEDULE_SEED={schedule['schedule_seed']} "
                f"LAPLACE_SCHED_QUANTUM={schedule['sched_quantum']} "
                "LAPLACE_NETWORK_ISOLATED=1"
            )
            try:
                probe_receipt = fault_schedule_probe(
                    program,
                    args=list(args),
                    schedule_seed=schedule["schedule_seed"],
                    sched_quantum=schedule["sched_quantum"],
                    faults=schedule["faults"],
                    bundle_out=bundle_out,
                    verify_runs=verify_runs,
                    files=guest_files,
                    memory=memory,
                    stop_after=stop_after,
                    timeout=timeout,
                    env=guest_env,
                    dir=dir or workdir,
                    kernel=kernel,
                )
            except ProbeError as e:
                raise ChoraDesBridgeError(str(e)) from None

        output_text = probe_receipt["execution"]["output"]
        parsed = _parse_des_output(output_text)
        exec_info = {
            "stop_reason": probe_receipt["execution"]["stop_reason"],
            "crashed": probe_receipt["execution"]["crashed"],
            "bug_reproduced": parsed["bug_reproduced"],
            "violation": parsed["violation"],
            "violation_kind": parsed["violation_kind"],
            "primary_epoch": parsed["primary_epoch"],
            "secondary_epoch": parsed["secondary_epoch"],
            "fsync_stall_ms": parsed["fsync_stall_ms"],
            "lease_ttl_ms": parsed["lease_ttl_ms"],
            "eintr_injected": parsed["eintr_injected"],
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
        first = _run_native_host_once(program, list(args), schedule, timeout=timeout)
        baseline_key = (
            first["returncode"],
            first["bug_reproduced"],
            first["violation"],
            first["violation_kind"],
            first["primary_epoch"],
            first["secondary_epoch"],
            first["eintr_injected"],
            first["trace_digest"],
            first["stdout_sha256"],
        )
        diverged = 0
        for _ in range(verify_runs - 1):
            nxt = _run_native_host_once(program, list(args), schedule, timeout=timeout)
            nxt_key = (
                nxt["returncode"],
                nxt["bug_reproduced"],
                nxt["violation"],
                nxt["violation_kind"],
                nxt["primary_epoch"],
                nxt["secondary_epoch"],
                nxt["eintr_injected"],
                nxt["trace_digest"],
                nxt["stdout_sha256"],
            )
            if nxt_key != baseline_key:
                diverged += 1

        if diverged != 0:
            raise ChoraDesBridgeError(
                f"non-deterministic Chora DES binary replay across {verify_runs} cold runs: epochs_diverged={diverged}"
            )

        exec_info = {
            "stop_reason": first["stop_reason"],
            "crashed": first["crashed"],
            "bug_reproduced": first["bug_reproduced"],
            "violation": first["violation"],
            "violation_kind": first["violation_kind"],
            "primary_epoch": first["primary_epoch"],
            "secondary_epoch": first["secondary_epoch"],
            "fsync_stall_ms": first["fsync_stall_ms"],
            "lease_ttl_ms": first["lease_ttl_ms"],
            "eintr_injected": first["eintr_injected"],
            "epoch": 1,
            "step": max(1, first["steps"]),
            "trace_digest": first["trace_digest"],
            "output": first["output"][-2000:],
        }
        ver_info = {
            "verified": True,
            "cold_runs": verify_runs,
            "epochs": max(1, first["steps"]),
            "epochs_diverged": 0,
            "trace_digest": first["trace_digest"],
            "disk_superblock_crc": None,
        }

    receipt = {
        "schema": LAPLACE_CHORA_REPLAY_SCHEMA,
        "execution_mode": resolved_mode,
        "program": {
            "name": os.path.basename(program),
            "sha256": prog_sha,
            "args": list(args),
        },
        "witness": valid_witness,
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
