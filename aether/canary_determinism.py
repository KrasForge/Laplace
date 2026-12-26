"""ADR-0022 Plane 1: Canary Double-Run Determinism Gate, Two-Lane Oikos Scheduler,
and `kernel/snapshot_store.c` PR #301 Flush-Barrier Verification (`LAPLACE-301`,
`LAPLACE-303`, `LAPLACE-304`, `LAPLACE-315`, `SAB-LAPLACE-01`, `SAB-LAPLACE-02`,
`SAB-LAPLACE-05`).

  verify_snapshot_store_invariants   verifies `kernel/snapshot_store.c` &
                                     `include/ab_superblock.h` PR #301 flush-barrier
                                     ordering and `SuperblockRecovery` metadata.
  SuperblockRecoverySimulator        deterministic A/B superblock + unflushed
                                     write-back cache model reproducing pre-PR#301
                                     corruption (`SAB-LAPLACE-02`) and clean recovery.
  build_zero_content_span            emits ADR-0014 zero-content `_meta.traceparent`
                                     `aristoteles.laplace.*` OTLP span metadata.
  LaplaceTwoLaneController           enforces Two-Lane Oikos resource budgets:
                                     Fast Lane (`praxis-cells.slice`, <= 512 MiB,
                                     <= 30s, bypasses `heavy_solver.flock`) vs
                                     Heavy Lane (`oikos-solvers.slice`, 5120 MiB
                                     compact ceiling, acquires `heavy_solver.flock`,
                                     recording `heavy_flock_wait_ms`).
  run_canary_double_run              executes a `laplace.schedule-v1` twice in fresh
                                     cold-boot contexts with perturbed host VM layout
                                     (env / ASLR offset perturbation), asserting
                                     bit-identical `retired_branches` and
                                     `post_state_sha256` (`epochs_diverged == 0`);
                                     any divergence fails closed with
                                     `outcome == "NONDETERMINISM_LEAK_FAULT"`.

Standard library only.
"""

import fcntl
import hashlib
import os
import pathlib
import re
import secrets
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field

from .probe import canonical_digest

SCHEDULE_SCHEMA = "laplace.schedule-v1"
TRANSCRIPT_SCHEMA = "laplace.transcript-v1"
SLICE_SCHEMA = "laplace.slice-v1"
RECEIPT_SCHEMA = "laplace.receipt-v1"

SCHEDULE_SCHEMA_URI = "https://krasforge.local/schemas/laplace.schedule-v1.json"

OUTCOMES = (
    "REPRODUCED",
    "CLEAN",
    "NONDETERMINISM_LEAK_FAULT",
    "UNINITIALIZED_HW_STATE_LEAK",
)
X_SCRAMBLE_MODES = (
    "seeded_splitmix64",
    "inverted_splitmix64",
    "pattern_aaaa5555",
    "disabled",
)
SCHEDULE_EVENT_KINDS = (
    "thread_pin",
    "thread_yield",
    "syscall_fault",
    "power_cut_drop_unflushed",
    "clock_warp",
    "packet_drop",
    "lease_expire",
    "irq_jitter",
    "dma_reorder",
    "seu_bitflip",
    "voltage_glitch_skip",
    "clock_glitch_skip",
    "hook_detonate",
    "custom",
)

FAST_LANE_SLICE = "praxis-cells.slice"
FAST_LANE_MEMORY_MAX_MIB = 512
FAST_LANE_WALL_CAP_S = 30.0

HEAVY_LANE_SLICE = "oikos-solvers.slice"
HEAVY_LANE_MEMORY_MAX_MIB_COMPACT = 5120
HEAVY_LANE_MEMORY_MAX_MIB_WORKSTATION = 20480
DEFAULT_HEAVY_FLOCK_PATH = "/run/oikos/locks/heavy_solver.flock"

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TRACEPARENT_RE = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")
_SPAN_OP_RE = re.compile(r"^[a-z0-9_.-]+$")
_FORBIDDEN_SPAN_ATTR_KEYS = frozenset({
    "stdout",
    "stderr",
    "payload",
    "raw_output",
    "memory_dump",
    "environ",
    "secret",
    "token",
    "source_code",
    "code",
})

_DEFAULT_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


class CanaryDeterminismError(Exception):
    """Fail-closed exception for Plane 1 determinism or Oikos lane violations."""


def normalize_sha256(value, label="sha256"):
    if not isinstance(value, str):
        raise CanaryDeterminismError(f"{label}: expected sha256 string")
    s = value.strip().lower()
    if not s.startswith("sha256:"):
        s = "sha256:" + s
    if not _SHA256_RE.match(s):
        raise CanaryDeterminismError(f"{label}: invalid sha256 digest {value!r}")
    return s


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def default_laplace_binary_sha256(repo_root=None) -> str:
    root = pathlib.Path(repo_root) if repo_root else _DEFAULT_REPO_ROOT
    candidates = (
        root / "build" / "kernel.elf",
        root / "kernel" / "snapshot_store.c",
    )
    for cand in candidates:
        if cand.is_file():
            return sha256_file(cand)
    return sha256_bytes(b"laplace-kernel-adr-0022")


def validate_schedule_v1(schedule):
    """Validate and return a normalized `laplace.schedule-v1` dict."""
    if not isinstance(schedule, dict):
        raise CanaryDeterminismError("schedule must be a JSON object")
    if schedule.get("schema") != SCHEDULE_SCHEMA:
        raise CanaryDeterminismError(f"schedule.schema must be {SCHEDULE_SCHEMA!r}")
    schedule_id = schedule.get("schedule_id")
    if not isinstance(schedule_id, str) or not schedule_id.strip():
        raise CanaryDeterminismError("schedule.schedule_id must be a non-empty string")
    master_seed = schedule.get("master_seed")
    if isinstance(master_seed, bool) or not isinstance(master_seed, int) or master_seed < 0:
        raise CanaryDeterminismError("schedule.master_seed must be a non-negative integer")
    vclk = schedule.get("virtual_clock_start_ns")
    if isinstance(vclk, bool) or not isinstance(vclk, int) or vclk < 0:
        raise CanaryDeterminismError("schedule.virtual_clock_start_ns must be a non-negative integer")
    qrbc = schedule.get("quantum_rbc")
    if isinstance(qrbc, bool) or not isinstance(qrbc, int) or qrbc < 1:
        raise CanaryDeterminismError("schedule.quantum_rbc must be an integer >= 1")
    xmode = schedule.get("x_scramble_mode")
    if xmode not in X_SCRAMBLE_MODES:
        raise CanaryDeterminismError(f"schedule.x_scramble_mode must be one of {X_SCRAMBLE_MODES}")
    events = schedule.get("events")
    if not isinstance(events, list):
        raise CanaryDeterminismError("schedule.events must be a list")
    for idx, ev in enumerate(events):
        if not isinstance(ev, dict):
            raise CanaryDeterminismError(f"schedule.events[{idx}] must be an object")
        at_epoch = ev.get("at_epoch")
        if isinstance(at_epoch, bool) or not isinstance(at_epoch, int) or at_epoch < 0:
            raise CanaryDeterminismError(f"schedule.events[{idx}].at_epoch must be int >= 0")
        kind = ev.get("kind")
        if kind not in SCHEDULE_EVENT_KINDS:
            raise CanaryDeterminismError(f"schedule.events[{idx}].kind invalid: {kind!r}")
    return schedule


def make_schedule_v1(
    schedule_id,
    events,
    *,
    master_seed=20261226,
    virtual_clock_start_ns=1766707200000000000,
    quantum_rbc=5000,
    x_scramble_mode="seeded_splitmix64",
    origin_witness_ref=None,
    target_sha256=None,
    metadata=None,
):
    doc = {
        "$schema": SCHEDULE_SCHEMA_URI,
        "schema": SCHEDULE_SCHEMA,
        "schedule_id": str(schedule_id),
        "origin_witness_ref": origin_witness_ref,
        "master_seed": int(master_seed),
        "virtual_clock_start_ns": int(virtual_clock_start_ns),
        "quantum_rbc": int(quantum_rbc),
        "x_scramble_mode": str(x_scramble_mode),
        "events": [dict(e) for e in events],
    }
    if target_sha256 is not None:
        doc["target_sha256"] = normalize_sha256(target_sha256, "target_sha256")
    if metadata is not None:
        doc["metadata"] = dict(metadata)
    validate_schedule_v1(doc)
    doc["digest"] = canonical_digest(doc)
    return doc


def verify_snapshot_store_invariants(repo_root=None):
    """Inspect `kernel/snapshot_store.c` and `include/ab_superblock.h` to verify
    PR #301 flush-barrier invariants and `SuperblockRecovery` metadata."""
    root = pathlib.Path(repo_root) if repo_root else _DEFAULT_REPO_ROOT
    snapshot_c = root / "kernel" / "snapshot_store.c"
    ab_h = root / "include" / "ab_superblock.h"
    snapshot_h = root / "include" / "snapshot_store.h"

    missing = [str(p) for p in (snapshot_c, ab_h, snapshot_h) if not p.is_file()]
    if missing:
        raise CanaryDeterminismError(f"missing snapshot store sources: {', '.join(missing)}")

    src_c = snapshot_c.read_text(encoding="utf-8", errors="replace")
    src_ab = ab_h.read_text(encoding="utf-8", errors="replace")

    # Verify slot header write precedes write_superblock inside snapshot_store_commit
    commit_pos = src_c.find("int snapshot_store_commit(")
    slot_write_pos = src_c.find("dev_write(store, writer->slot_base, 1, sec)", commit_pos) if commit_pos >= 0 else -1
    sb_write_pos = src_c.find("write_superblock(store, &sb)", commit_pos) if commit_pos >= 0 else -1
    slot_header_before_superblock = commit_pos >= 0 and 0 <= slot_write_pos < sb_write_pos

    # Verify ab_commit runs flush barrier BEFORE and AFTER the alternating superblock write
    ab_commit_pos = src_ab.find("ab_commit(")
    ab_pre_barrier_pos = src_ab.find("ab_store_barrier_before", ab_commit_pos) if ab_commit_pos >= 0 else -1
    ab_write_pos = src_ab.find("dev->write_sectors(dev->private_data, base + (st.copy ^ 1u)", ab_commit_pos) if ab_commit_pos >= 0 else -1
    ab_post_barrier_pos = src_ab.find("return ab_store_barrier ?", ab_write_pos) if ab_write_pos >= 0 else -1

    ab_commit_pre_barrier = ab_commit_pos >= 0 and 0 <= ab_pre_barrier_pos < ab_write_pos
    ab_commit_post_barrier = ab_write_pos >= 0 and ab_post_barrier_pos > ab_write_pos
    has_lab2_magic = "0x3242414Cu" in src_ab and "ab_crc32c" in src_ab
    has_monotonic_seq = "st.seq + 1" in src_ab
    has_load_validation = "validate_slot(store, slot_base, &sh)" in src_c and "superblock_valid(&sb)" in src_c

    pr301_flush_barrier_present = (
        slot_header_before_superblock
        and ab_commit_pre_barrier
        and ab_commit_post_barrier
        and has_lab2_magic
        and has_monotonic_seq
        and has_load_validation
    )

    return {
        "spec_name": "SuperblockRecovery",
        "pr301_flush_barrier_present": pr301_flush_barrier_present,
        "slot_header_before_superblock": slot_header_before_superblock,
        "ab_commit_pre_barrier": ab_commit_pre_barrier,
        "ab_commit_post_barrier": ab_commit_post_barrier,
        "ab_trailer_magic_lab2": has_lab2_magic,
        "monotonic_superblock_seq": has_monotonic_seq,
        "full_slot_crc_validation_on_load": has_load_validation,
        "invariant_ok": pr301_flush_barrier_present,
        "source_sha256s": {
            "kernel/snapshot_store.c": sha256_file(snapshot_c),
            "include/ab_superblock.h": sha256_file(ab_h),
            "include/snapshot_store.h": sha256_file(snapshot_h),
        },
    }


def _crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if (crc & 1) else 0)
    return crc ^ 0xFFFFFFFF


class SuperblockRecoverySimulator:
    """Deterministic disk/cache model of `kernel/snapshot_store.c` + `ab_superblock.h`.

    When `flush_barrier_enabled=True` (post-PR#301), `commit()` flushes slot pages
    and the slot header to durable media BEFORE writing the alternating A/B
    superblock copy. When `flush_barrier_enabled=False` (sabotaged pre-PR#301
    fixture for `SAB-LAPLACE-02`), the superblock sector can reach durable media
    while the slot header / page sectors remain in the volatile write-back cache
    and are dropped on `power_cut_drop_unflushed`, deterministically causing
    superblock/slot CRC corruption on recovery.
    """

    def __init__(self, *, flush_barrier_enabled=True, seed=20261226):
        self.flush_barrier_enabled = bool(flush_barrier_enabled)
        self.seed = int(seed)
        self.durable_sectors: dict[int, bytes] = {}
        self.volatile_cache: dict[int, bytes] = {}
        self.active_copy = 1  # first commit writes A (0)
        self.seq = 0
        self.committed_generation = 0
        self.retired_branches = 0
        self.epoch_hashes: list[str] = []

    def _write_sector(self, sector: int, payload: bytes, *, durable_direct: bool = False):
        padded = payload[:512].ljust(512, b"\x00")
        self.retired_branches += 37
        if durable_direct:
            self.durable_sectors[sector] = padded
            self.volatile_cache.pop(sector, None)
        else:
            self.volatile_cache[sector] = padded

    def _flush_barrier(self):
        for sec, data in sorted(self.volatile_cache.items()):
            self.durable_sectors[sec] = data
        self.volatile_cache.clear()
        self.retired_branches += 19

    def _encode_superblock(self, active_slot: int, epoch: int, slot_crc: int, seq: int) -> bytes:
        buf = bytearray(512)
        buf[0:4] = (0x534E4150).to_bytes(4, "little")  # SNAP magic
        buf[4:8] = (1).to_bytes(4, "little")
        buf[8:12] = active_slot.to_bytes(4, "little")
        buf[12:20] = epoch.to_bytes(8, "little")
        buf[20:24] = slot_crc.to_bytes(4, "little")
        buf[496:504] = seq.to_bytes(8, "little")
        buf[504:508] = (0x3242414C).to_bytes(4, "little")  # LAB2
        buf[508:512] = _crc32c(bytes(buf[:508])).to_bytes(4, "little")
        return bytes(buf)

    def _decode_valid_superblock(self):
        best = None
        for copy in (0, 1):
            sec = self.durable_sectors.get(copy)
            if not sec or len(sec) != 512:
                continue
            if int.from_bytes(sec[504:508], "little") != 0x3242414C:
                continue
            if int.from_bytes(sec[508:512], "little") != _crc32c(sec[:508]):
                continue
            seq = int.from_bytes(sec[496:504], "little")
            if best is None or seq > best["seq"]:
                best = {
                    "copy": copy,
                    "seq": seq,
                    "active_slot": int.from_bytes(sec[8:12], "little"),
                    "epoch": int.from_bytes(sec[12:20], "little"),
                    "slot_crc": int.from_bytes(sec[20:24], "little"),
                }
        return best

    def _state_hash(self, epoch: int) -> str:
        h = hashlib.sha256()
        h.update(f"epoch={epoch};barrier={self.flush_barrier_enabled};seq={self.seq}".encode())
        for sec in sorted(self.durable_sectors):
            h.update(sec.to_bytes(4, "little"))
            h.update(self.durable_sectors[sec])
        return "sha256:" + h.hexdigest()

    def run_schedule(self, schedule) -> "CanaryRunObservation":
        validate_schedule_v1(schedule)
        # Establish baseline clean committed epoch 1 in slot 0 (copy A)
        base_page = hashlib.sha256(f"base:{self.seed}".encode()).digest() * 16
        base_crc = _crc32c(base_page)
        slot0_hdr = (0x534C4F54).to_bytes(4, "little") + (1).to_bytes(8, "little") + base_crc.to_bytes(4, "little")
        self._write_sector(10, slot0_hdr)
        self._write_sector(11, base_page)
        self._flush_barrier()
        self.seq = 1
        self.active_copy = 0
        self.committed_generation = 1
        self._write_sector(0, self._encode_superblock(0, 1, base_crc, self.seq), durable_direct=True)
        self.epoch_hashes.append(self._state_hash(1))

        # Begin writing epoch 2 into inactive slot 1 (sectors 20, 21)
        page2 = hashlib.sha256(f"epoch2:{schedule['master_seed']}".encode()).digest() * 16
        partial_bytes = None
        power_cut_seen = False

        for ev in schedule["events"]:
            ep = int(ev["at_epoch"])
            kind = ev["kind"]
            self.retired_branches += 128 + (ep % 17)
            if kind == "thread_pin":
                self.retired_branches += 64
            elif kind == "syscall_fault" and ev.get("action") == "partial_bytes":
                partial_bytes = int(ev.get("bytes", 256))
                self.retired_branches += 96
            elif kind == "power_cut_drop_unflushed":
                power_cut_seen = True
                # Write slot 1 data & header to volatile write-back cache
                written_page = page2[:partial_bytes].ljust(512, b"\x00") if partial_bytes is not None else page2
                expected_crc = _crc32c(page2)
                slot1_hdr = (0x534C4F54).to_bytes(4, "little") + (2).to_bytes(8, "little") + expected_crc.to_bytes(4, "little")
                self._write_sector(20, slot1_hdr)
                self._write_sector(21, written_page)

                if self.flush_barrier_enabled:
                    # PR #301 invariant: barrier makes slot sectors durable BEFORE superblock write;
                    # and a torn partial write fails before superblock commit or keeps intact slot.
                    if partial_bytes is not None and partial_bytes < 512:
                        # Partial pwrite64 returned short write -> abort commit before writing superblock!
                        self.volatile_cache.clear()
                    else:
                        self._flush_barrier()
                        self.seq += 1
                        self.active_copy ^= 1
                        self._write_sector(
                            self.active_copy,
                            self._encode_superblock(1, 2, expected_crc, self.seq),
                            durable_direct=True,
                        )
                        self._flush_barrier()
                else:
                    # Sabotaged pre-PR#301 omission: superblock reaches disk while slot
                    # sectors in volatile_cache are dropped by the power cut!
                    self.seq += 1
                    self.active_copy ^= 1
                    self._write_sector(
                        self.active_copy,
                        self._encode_superblock(1, 2, expected_crc, self.seq),
                        durable_direct=True,
                    )
                    self.volatile_cache.clear()
            self.epoch_hashes.append(self._state_hash(ep))

        # Recovery check on durable sectors only
        sb = self._decode_valid_superblock()
        corrupted = False
        reason = "clean_recovery"
        if sb is None:
            corrupted = True
            reason = "no_valid_superblock"
        else:
            slot_base = 10 if sb["active_slot"] == 0 else 20
            hdr = self.durable_sectors.get(slot_base)
            page = self.durable_sectors.get(slot_base + 1)
            if hdr is None or page is None:
                corrupted = True
                reason = "superblock_points_to_unflushed_slot_sectors"
            else:
                magic = int.from_bytes(hdr[0:4], "little")
                hdr_epoch = int.from_bytes(hdr[4:12], "little")
                hdr_crc = int.from_bytes(hdr[12:16], "little")
                actual_crc = _crc32c(page)
                if magic != 0x534C4F54 or hdr_epoch != sb["epoch"] or hdr_crc != sb["slot_crc"] or actual_crc != sb["slot_crc"]:
                    corrupted = True
                    reason = "slot_crc_mismatch_after_power_cut"
                elif sb["epoch"] < self.committed_generation:
                    corrupted = True
                    reason = "superblock_generation_regressed"

        post_hash = self._state_hash(9999)
        self.epoch_hashes.append(post_hash)
        return CanaryRunObservation(
            retired_branches=self.retired_branches,
            post_state_sha256=post_hash,
            epoch_hashes=tuple(self.epoch_hashes),
            reproduced=corrupted,
            details={
                "flush_barrier_enabled": self.flush_barrier_enabled,
                "power_cut_seen": power_cut_seen,
                "recovery_reason": reason,
                "recovered_epoch": sb["epoch"] if sb else None,
            },
        )


def generate_traceparent() -> str:
    """Generate a valid W3C traceparent (`00-<32hex>-<16hex>-01`)."""
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01"


def validate_traceparent(traceparent: str) -> str:
    if not isinstance(traceparent, str) or not _TRACEPARENT_RE.match(traceparent):
        raise CanaryDeterminismError(f"invalid W3C traceparent: {traceparent!r}")
    return traceparent


def build_zero_content_span(
    operation: str,
    *,
    traceparent: str | None = None,
    lane: str = "fast",
    oikos_slice: str | None = None,
    attributes: dict | None = None,
):
    """Build ADR-0014 zero-content `_meta` OTLP span (`aristoteles.laplace.*`).

    Strictly refuses raw target output, memory dumps, or secret payload keys.
    """
    op = str(operation).strip().lower()
    if not _SPAN_OP_RE.match(op):
        raise CanaryDeterminismError(f"invalid OTLP span operation: {operation!r}")
    tp = validate_traceparent(traceparent) if traceparent is not None else generate_traceparent()
    resolved_slice = oikos_slice or (FAST_LANE_SLICE if lane == "fast" else HEAVY_LANE_SLICE)

    clean_attrs = {
        "laplace.lane": lane,
        "oikos.slice": resolved_slice,
    }
    if attributes:
        for k, v in attributes.items():
            key_lower = str(k).lower()
            if key_lower in _FORBIDDEN_SPAN_ATTR_KEYS or any(
                bad in key_lower for bad in ("stdout", "stderr", "secret", "token", "memory_dump", "payload")
            ):
                raise CanaryDeterminismError(f"ADR-0014 zero-content violation: forbidden span attribute {k!r}")
            if not isinstance(v, (str, int, float, bool)):
                raise CanaryDeterminismError(f"ADR-0014 span attribute {k!r} must be scalar")
            clean_attrs[str(k)] = v

    return {
        "traceparent": tp,
        "span_name": f"aristoteles.laplace.{op}",
        "zero_content": True,
        "attributes": clean_attrs,
    }


@dataclass
class LaneLease:
    lane: str
    oikos_slice: str
    memory_cap_mib: int
    wall_cap_s: float | None
    flock_acquired: bool
    heavy_flock_wait_ms: float
    meta: dict


class LaplaceTwoLaneController:
    """Two-Lane Oikos resource & concurrency controller (`LAPLACE-304`, `SAB-LAPLACE-05`).

    - Fast Lane (`praxis-cells.slice`, `<= 512 MiB`, `<= 30s`): bypasses
      `heavy_solver.flock` (`heavy_flock_wait_ms == 0.0`).
    - Heavy Lane (`oikos-solvers.slice`, `5120 MiB` compact / `20480 MiB` workstation):
      acquires POSIX `fcntl.flock(LOCK_EX)` on `flock_path` (default
      `/run/oikos/locks/heavy_solver.flock`), serializing heavy co-sim and SMT
      campaigns with 0 OOM kills while recording exact `heavy_flock_wait_ms`.
    """

    def __init__(
        self,
        *,
        flock_path: str | None = None,
        profile: str = "compact",
    ):
        if profile not in ("compact", "workstation"):
            raise CanaryDeterminismError(f"unsupported Oikos profile: {profile!r}")
        env_path = os.environ.get("LAPLACE_HEAVY_FLOCK_PATH")
        self._explicit_flock_path = flock_path is not None
        self.flock_path = str(flock_path if flock_path is not None else (env_path or DEFAULT_HEAVY_FLOCK_PATH))
        self.profile = profile
        self._stats_lock = threading.Lock()
        self.active_heavy = 0
        self.peak_heavy = 0
        self.oom_kills = 0
        self.heavy_acquisitions = 0
        self.fast_executions = 0
        self.recorded_spans: list[dict] = []

    def _open_flock_fd(self) -> int:
        target = self.flock_path
        try:
            lock_dir = os.path.dirname(target)
            if lock_dir:
                os.makedirs(lock_dir, exist_ok=True)
            return os.open(target, os.O_CREAT | os.O_RDWR, 0o644)
        except PermissionError:
            if self._explicit_flock_path:
                raise
            fallback = os.path.join(tempfile.gettempdir(), "laplace_heavy_solver.flock")
            self.flock_path = fallback
            return os.open(fallback, os.O_CREAT | os.O_RDWR, 0o644)

    @property
    def heavy_memory_cap_mib(self) -> int:
        return (
            HEAVY_LANE_MEMORY_MAX_MIB_COMPACT
            if self.profile == "compact"
            else HEAVY_LANE_MEMORY_MAX_MIB_WORKSTATION
        )

    @contextmanager
    def acquire_lane(
        self,
        lane: str = "fast",
        *,
        operation: str = "execute",
        traceparent: str | None = None,
        memory_estimate_mib: int | None = None,
        wall_cap_s: float | None = None,
        attributes: dict | None = None,
    ):
        if lane not in ("fast", "heavy"):
            raise CanaryDeterminismError(f"lane must be 'fast' or 'heavy', got {lane!r}")

        if lane == "fast":
            cap_mib = FAST_LANE_MEMORY_MAX_MIB
            effective_wall = FAST_LANE_WALL_CAP_S if wall_cap_s is None else float(wall_cap_s)
            if memory_estimate_mib is not None and memory_estimate_mib > cap_mib:
                raise CanaryDeterminismError(
                    f"fast lane memory {memory_estimate_mib} MiB exceeds {FAST_LANE_SLICE} cap ({cap_mib} MiB)"
                )
            if effective_wall > FAST_LANE_WALL_CAP_S:
                raise CanaryDeterminismError(
                    f"fast lane wall cap {effective_wall}s exceeds {FAST_LANE_SLICE} limit ({FAST_LANE_WALL_CAP_S}s)"
                )
            attrs = dict(attributes or {})
            attrs["laplace.heavy_flock_wait_ms"] = 0.0
            meta = build_zero_content_span(
                operation,
                traceparent=traceparent,
                lane="fast",
                oikos_slice=FAST_LANE_SLICE,
                attributes=attrs,
            )
            with self._stats_lock:
                self.fast_executions += 1
                self.recorded_spans.append(meta)
            lease = LaneLease(
                lane="fast",
                oikos_slice=FAST_LANE_SLICE,
                memory_cap_mib=cap_mib,
                wall_cap_s=effective_wall,
                flock_acquired=False,
                heavy_flock_wait_ms=0.0,
                meta=meta,
            )
            yield lease
            return

        # Heavy Lane (`oikos-solvers.slice` behind `heavy_solver.flock`)
        cap_mib = self.heavy_memory_cap_mib
        if memory_estimate_mib is not None and memory_estimate_mib > cap_mib:
            raise CanaryDeterminismError(
                f"heavy lane memory {memory_estimate_mib} MiB exceeds {HEAVY_LANE_SLICE} "
                f"{self.profile} cap ({cap_mib} MiB)"
            )

        fd = self._open_flock_fd()
        wait_start = time.monotonic()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            wait_ms = round((time.monotonic() - wait_start) * 1000.0, 3)
            attrs = dict(attributes or {})
            attrs["laplace.heavy_flock_wait_ms"] = wait_ms
            attrs["oikos.profile"] = self.profile
            attrs["oikos.memory_max_mib"] = cap_mib
            meta = build_zero_content_span(
                operation,
                traceparent=traceparent,
                lane="heavy",
                oikos_slice=HEAVY_LANE_SLICE,
                attributes=attrs,
            )
            with self._stats_lock:
                self.active_heavy += 1
                self.peak_heavy = max(self.peak_heavy, self.active_heavy)
                self.heavy_acquisitions += 1
                self.recorded_spans.append(meta)
            lease = LaneLease(
                lane="heavy",
                oikos_slice=HEAVY_LANE_SLICE,
                memory_cap_mib=cap_mib,
                wall_cap_s=wall_cap_s,
                flock_acquired=True,
                heavy_flock_wait_ms=wait_ms,
                meta=meta,
            )
            try:
                yield lease
            finally:
                with self._stats_lock:
                    self.active_heavy -= 1
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


@dataclass
class ColdBootContext:
    run_id: str
    aslr_base_offset: int
    host_vm_salt: str
    env_perturbation: dict = field(default_factory=dict)


@dataclass
class CanaryRunObservation:
    retired_branches: int
    post_state_sha256: str
    epoch_hashes: tuple = ()
    reproduced: bool = False
    outcome_hint: str | None = None
    details: dict | None = None


def _coerce_observation(obs) -> CanaryRunObservation:
    if isinstance(obs, CanaryRunObservation):
        return CanaryRunObservation(
            retired_branches=int(obs.retired_branches),
            post_state_sha256=normalize_sha256(obs.post_state_sha256, "post_state_sha256"),
            epoch_hashes=tuple(normalize_sha256(h, "epoch_hash") for h in obs.epoch_hashes),
            reproduced=bool(obs.reproduced),
            outcome_hint=obs.outcome_hint,
            details=obs.details,
        )
    if isinstance(obs, dict):
        return CanaryRunObservation(
            retired_branches=int(obs["retired_branches"]),
            post_state_sha256=normalize_sha256(obs["post_state_sha256"], "post_state_sha256"),
            epoch_hashes=tuple(normalize_sha256(h, "epoch_hash") for h in obs.get("epoch_hashes", ())),
            reproduced=bool(obs.get("reproduced", False)),
            outcome_hint=obs.get("outcome_hint"),
            details=obs.get("details"),
        )
    raise CanaryDeterminismError("runner must return CanaryRunObservation or dict")


def _count_diverged_epochs(obs_a: CanaryRunObservation, obs_b: CanaryRunObservation) -> int:
    len_a, len_b = len(obs_a.epoch_hashes), len(obs_b.epoch_hashes)
    diverged = abs(len_a - len_b)
    for ha, hb in zip(obs_a.epoch_hashes, obs_b.epoch_hashes):
        if ha != hb:
            diverged += 1
    if (
        obs_a.retired_branches != obs_b.retired_branches
        or obs_a.post_state_sha256 != obs_b.post_state_sha256
    ):
        diverged = max(diverged, 1)
    return diverged


def run_canary_double_run(
    schedule,
    runner,
    *,
    laplace_binary_sha256: str | None = None,
    target_sha256: str | None = None,
    lane_controller: LaplaceTwoLaneController | None = None,
    lane: str = "fast",
    operation: str = "canary_double_run",
    traceparent: str | None = None,
    memory_estimate_mib: int | None = None,
    minimized_events_count: int | None = None,
    aslr_offset_a: int = 0x0000_7F00_0000,
    aslr_offset_b: int = 0x0000_7F13_5000,
    include_superblock_verification: bool = False,
):
    """Execute `schedule` twice in fresh cold-boot contexts with perturbed host
    virtual-memory placement (`ASLR` offset & `env` padding) and assert
    bit-identical `retired_branches` + `post_state_sha256` (`epochs_diverged == 0`).

    Any divergence fails closed with `outcome == "NONDETERMINISM_LEAK_FAULT"`.
    Returns a canonical `laplace.receipt-v1` dict matching `schemas/laplace.receipt-v1.json`.
    """
    validate_schedule_v1(schedule)
    if not callable(runner):
        raise CanaryDeterminismError("runner must be callable(schedule, cold_context)")

    bin_sha = (
        normalize_sha256(laplace_binary_sha256, "laplace_binary_sha256")
        if laplace_binary_sha256 is not None
        else default_laplace_binary_sha256()
    )
    tgt_sha = (
        normalize_sha256(target_sha256, "target_sha256")
        if target_sha256 is not None
        else normalize_sha256(
            schedule.get("target_sha256", sha256_bytes(b"laplace-target-default")),
            "target_sha256",
        )
    )
    sched_sha = canonical_digest(schedule)

    ctx_a = ColdBootContext(
        run_id="A",
        aslr_base_offset=aslr_offset_a,
        host_vm_salt="cold-boot-run-a-0x7f000000",
        env_perturbation={
            "LAPLACE_COLD_RUN": "A",
            "LAPLACE_ASLR_OFFSET": hex(aslr_offset_a),
            "LAPLACE_ENV_PAD": "A" * 17,
        },
    )
    ctx_b = ColdBootContext(
        run_id="B",
        aslr_base_offset=aslr_offset_b,
        host_vm_salt="cold-boot-run-b-0x7f135000",
        env_perturbation={
            "LAPLACE_COLD_RUN": "B",
            "LAPLACE_ASLR_OFFSET": hex(aslr_offset_b),
            "LAPLACE_ENV_PAD": "B" * 241,
        },
    )

    controller = lane_controller or LaplaceTwoLaneController()
    with controller.acquire_lane(
        lane,
        operation=operation,
        traceparent=traceparent,
        memory_estimate_mib=memory_estimate_mib,
        attributes={"laplace.schedule_id": schedule["schedule_id"]},
    ) as lease:
        obs_a = _coerce_observation(runner(schedule, ctx_a))
        obs_b = _coerce_observation(runner(schedule, ctx_b))

    epochs_diverged = _count_diverged_epochs(obs_a, obs_b)
    if epochs_diverged > 0:
        outcome = "NONDETERMINISM_LEAK_FAULT"
    elif obs_a.outcome_hint == "UNINITIALIZED_HW_STATE_LEAK" or obs_b.outcome_hint == "UNINITIALIZED_HW_STATE_LEAK":
        outcome = "UNINITIALIZED_HW_STATE_LEAK"
    elif obs_a.reproduced and obs_b.reproduced:
        outcome = "REPRODUCED"
    else:
        outcome = "CLEAN"

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "laplace_binary_sha256": bin_sha,
        "target_sha256": tgt_sha,
        "schedule_sha256": sched_sha,
        "canary_double_run": {
            "run_a_retired_branches": obs_a.retired_branches,
            "run_b_retired_branches": obs_b.retired_branches,
            "run_a_post_state_sha256": obs_a.post_state_sha256,
            "run_b_post_state_sha256": obs_b.post_state_sha256,
            "epochs_diverged": epochs_diverged,
        },
        "outcome": outcome,
        "minimized_events_count": (
            int(minimized_events_count)
            if minimized_events_count is not None
            else len(schedule["events"])
        ),
        "heavy_flock_wait_ms": lease.heavy_flock_wait_ms,
        "lane": lease.lane,
        "oikos_slice": lease.oikos_slice,
        "_meta": lease.meta,
    }
    if include_superblock_verification:
        receipt["superblock_verification"] = verify_snapshot_store_invariants()
    if obs_a.details or obs_b.details:
        receipt["details"] = {
            "run_a": obs_a.details or {},
            "run_b": obs_b.details or {},
        }
    receipt["digest"] = canonical_digest(receipt)
    return receipt
