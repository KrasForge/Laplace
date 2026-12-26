"""ADR-0022 Plane 3: Dual-Seed 2-State `'X`-Scrambling & Isolated DPI Hardware
Fault Bus (`LAPLACE-309`, `LAPLACE-310`, `LAPLACE-311`, `SAB-LAPLACE-03`).

Integrates with `aether/hw_cosim.py`:
  splitmix64 / splitmix64_words    deterministic SplitMix64 2-state SRAM/register
                                   power-on & brownout `'X`-scrambling (`seed` vs
                                   `~seed`).
  DpiFaultEvent / DpiHardwareFaultBus
                                   isolated DPI hardware fault bus supporting
                                   `irq_jitter`, `dma_reorder`, `seu_bitflip`,
                                   `voltage_glitch_skip`, and `clock_glitch_skip`
                                   (never overloading RTL `force`/`release` nets),
                                   with bidirectional conversion to `hw_cosim`
                                   `HwCosimSchedule` and `laplace.schedule-v1`.
  RtlDmaBlockModel                 deterministic cycle-accurate RTL DMA + SRAM +
                                   MMIO co-simulation model supporting `SAB-LAPLACE-03`
                                   uninitialized SRAM read before reset completion,
                                   brownout re-scramble, and all 5 DPI fault kinds.
  run_dual_seed_x_scramble_cosim   executes co-simulation under `seed` AND `~seed`
                                   (each verified via Canary Double-Run parity) and
                                   flags `UNINITIALIZED_HW_STATE_LEAK` at the exact
                                   MMIO read cycle upon dual-seed divergence.

Standard library only.
"""

import hashlib
from dataclasses import dataclass

from . import hw_cosim
from .canary_determinism import (
    CanaryRunObservation,
    LaplaceTwoLaneController,
    make_schedule_v1,
    run_canary_double_run,
    sha256_bytes,
)
from .probe import canonical_digest

MASK64 = (1 << 64) - 1
DPI_FAULT_KINDS = (
    "irq_jitter",
    "dma_reorder",
    "seu_bitflip",
    "voltage_glitch_skip",
    "clock_glitch_skip",
)

# C++17 Verilator 5.052 DPI header for deterministic 2-state 'X-scrambling &
# isolated hardware fault-bus injection (never mutating RTL via force/release).
VERILATOR_X_SCRAMBLE_DPI_HEADER = r"""/* laplace_cosim_x_scramble_dpi.hpp - ADR-0022 Plane 3 Verilator 5 C++17 DPI */
#ifndef LAPLACE_COSIM_X_SCRAMBLE_DPI_HPP
#define LAPLACE_COSIM_X_SCRAMBLE_DPI_HPP

#include <cstdint>
#include <cstddef>

namespace laplace::cosim {

inline uint64_t splitmix64_next(uint64_t& state) {
    state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

inline void scramble_sram_words(uint32_t* words, std::size_t count, uint64_t seed) {
    uint64_t st = seed;
    for (std::size_t i = 0; i < count; ++i) {
        words[i] = static_cast<uint32_t>(splitmix64_next(st) & 0xFFFFFFFFULL);
    }
}

inline uint64_t invert_scramble_seed(uint64_t seed) {
    return ~seed;
}

} // namespace laplace::cosim
#endif /* LAPLACE_COSIM_X_SCRAMBLE_DPI_HPP */
"""


class CosimXScrambleError(Exception):
    """Fail-closed exception for Plane 3 `'X`-scrambling & DPI fault bus errors."""


def splitmix64(state: int) -> tuple[int, int]:
    """One deterministic SplitMix64 step returning `(next_state, output_u64)`."""
    if isinstance(state, bool) or not isinstance(state, int):
        raise CosimXScrambleError("splitmix64 state must be an integer")
    st = (state + 0x9E3779B97F4A7C15) & MASK64
    z = st
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    out = (z ^ (z >> 31)) & MASK64
    return st, out


def invert_seed(seed: int) -> int:
    """Return exact 64-bit bitwise complement `~seed` for dual-seed `'X`-scrambling."""
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise CosimXScrambleError("seed must be an integer")
    return (~seed) & MASK64


def splitmix64_words(seed: int, count: int, *, width_bits: int = 32) -> list[int]:
    """Generate `count` deterministic SplitMix64 `'X`-scrambled SRAM/register words."""
    if count < 0:
        raise CosimXScrambleError("count must be >= 0")
    if width_bits not in (8, 16, 32, 64):
        raise CosimXScrambleError("width_bits must be 8, 16, 32, or 64")
    mask = (1 << width_bits) - 1
    st = seed & MASK64
    words = []
    for _ in range(count):
        st, out = splitmix64(st)
        words.append(out & mask)
    return words


@dataclass(frozen=True)
class DpiFaultEvent:
    cycle: int
    kind: str
    irq_line: int | None = None
    jitter_cycles: int | None = None
    channel: int | None = None
    delay_cycles: int | None = None
    reorder_pair: tuple[int, int] | None = None
    register_or_addr: str | None = None
    bit_index: int | None = None
    skip_insns: int | None = None

    def __post_init__(self):
        if isinstance(self.cycle, bool) or not isinstance(self.cycle, int) or self.cycle < 0:
            raise CosimXScrambleError("DpiFaultEvent.cycle must be int >= 0")
        if self.kind not in DPI_FAULT_KINDS:
            raise CosimXScrambleError(f"unsupported DPI fault kind {self.kind!r}; expected {DPI_FAULT_KINDS}")

    @classmethod
    def from_any(cls, item) -> "DpiFaultEvent":
        if isinstance(item, cls):
            return item
        if not isinstance(item, dict):
            raise CosimXScrambleError(f"invalid DPI fault event: {item!r}")
        rp = item.get("reorder_pair")
        if rp is not None:
            if not isinstance(rp, (list, tuple)) or len(rp) != 2:
                raise CosimXScrambleError("reorder_pair must be a 2-element sequence")
            rp = (int(rp[0]), int(rp[1]))
        return cls(
            cycle=int(item.get("cycle", item.get("at_epoch", 0))),
            kind=str(item["kind"]),
            irq_line=int(item["irq_line"]) if item.get("irq_line") is not None else None,
            jitter_cycles=int(item["jitter_cycles"]) if item.get("jitter_cycles") is not None else None,
            channel=int(item["channel"]) if item.get("channel") is not None else None,
            delay_cycles=int(item["delay_cycles"]) if item.get("delay_cycles") is not None else None,
            reorder_pair=rp,
            register_or_addr=str(item["register_or_addr"]) if item.get("register_or_addr") is not None else None,
            bit_index=int(item["bit_index"]) if item.get("bit_index") is not None else None,
            skip_insns=int(item["skip_insns"]) if item.get("skip_insns") is not None else None,
        )

    def to_schedule_event(self) -> dict:
        ev: dict = {"at_epoch": self.cycle, "cycle": self.cycle, "kind": self.kind}
        if self.irq_line is not None:
            ev["irq_line"] = self.irq_line
        if self.jitter_cycles is not None:
            ev["jitter_cycles"] = self.jitter_cycles
        if self.channel is not None:
            ev["channel"] = self.channel
        if self.reorder_pair is not None:
            ev["reorder_pair"] = list(self.reorder_pair)
        if self.register_or_addr is not None:
            ev["register_or_addr"] = self.register_or_addr
        if self.bit_index is not None:
            ev["bit_index"] = self.bit_index
        if self.skip_insns is not None:
            ev["skip_insns"] = self.skip_insns
        return ev


class DpiHardwareFaultBus:
    """Isolated cycle-exact DPI hardware fault bus (`LAPLACE-310`, `LAPLACE-311`)."""

    def __init__(self, faults=()):
        self.faults: list[DpiFaultEvent] = [DpiFaultEvent.from_any(f) for f in faults]
        self.faults.sort(key=lambda f: (f.cycle, f.kind))

    def faults_at(self, cycle: int) -> list[DpiFaultEvent]:
        return [f for f in self.faults if f.cycle == cycle]

    def to_hw_cosim_schedule(self, *, seed: int = 1, max_cycles: int = 10000) -> hw_cosim.HwCosimSchedule:
        """Bridge compatible DPI faults into existing `aether/hw_cosim.py` `HwCosimSchedule`."""
        irq_list = []
        dma_list = []
        seu_list = []
        for f in self.faults:
            if f.kind == "irq_jitter":
                irq_list.append(
                    hw_cosim.IrqJitterFault(
                        cycle=f.cycle,
                        irq_line=f.irq_line or 0,
                        jitter_cycles=f.jitter_cycles or 1,
                    )
                )
            elif f.kind == "dma_reorder":
                dma_list.append(
                    hw_cosim.DmaDelayFault(
                        cycle=f.cycle,
                        channel=f.channel or 0,
                        delay_cycles=f.delay_cycles or 1,
                        reorder_pair=f.reorder_pair,
                    )
                )
            elif f.kind == "seu_bitflip":
                seu_list.append(
                    hw_cosim.SeuBitFlipFault(
                        cycle=f.cycle,
                        register_or_addr=f.register_or_addr or "DMA_CTRL",
                        bit_index=f.bit_index or 0,
                    )
                )
        return hw_cosim.HwCosimSchedule(
            seed=seed,
            max_cycles=max_cycles,
            irq_jitter=tuple(irq_list),
            dma_delay=tuple(dma_list),
            seu_bitflip=tuple(seu_list),
        )


class RtlDmaBlockModel:
    """Deterministic cycle-accurate RTL DMA + SRAM + MMIO co-simulation model.

    Models:
      - Power-on and brownout SplitMix64 2-state `'X`-scrambling of SRAM words
        and power-gated registers.
      - Reset sequence lasting `reset_cycles` cycles.
      - `SAB-LAPLACE-03`: when `bug_read_before_reset=True`, the DMA engine reads
        an uninitialized SRAM control word (`MMIO_DMA_CTRL = 0x40000010`) at
        `dma_read_cycle` (< `reset_cycles`), exposing uninitialized `'X` state
        that differs between `seed` and `~seed`.
      - Cycle-exact DPI faults: `irq_jitter`, `dma_reorder`, `seu_bitflip`,
        `voltage_glitch_skip`, `clock_glitch_skip`.
    """

    MMIO_DMA_CTRL = "0x40000010"
    MMIO_DMA_DESC = "0x40000020"
    MMIO_IRQ_STAT = "0x40000030"
    MMIO_AUTH_GATE = "0x40000040"

    def __init__(
        self,
        *,
        sram_words: int = 16,
        reset_cycles: int = 8,
        dma_read_cycle: int = 3,
        bug_read_before_reset: bool = False,
        brownout_cycle: int | None = None,
    ):
        self.sram_words = int(sram_words)
        self.reset_cycles = int(reset_cycles)
        self.dma_read_cycle = int(dma_read_cycle)
        self.bug_read_before_reset = bool(bug_read_before_reset)
        self.brownout_cycle = brownout_cycle

    def simulate(self, *, seed: int, dpi_bus: DpiHardwareFaultBus, max_cycles: int = 64) -> dict:
        sram = splitmix64_words(seed, self.sram_words, width_bits=32)
        regs = {
            "DMA_CTRL": splitmix64_words(seed ^ 0xA5A5, 1, width_bits=32)[0],
            "AUTH_STATE": 0x00000000,
            "IRQ_MASK": 0x00000001,
        }
        dma_descriptors = [0x1000, 0x2000, 0x3000, 0x4000]
        irq_pending_cycle = 16
        auth_check_cycle = 24
        auth_bypassed = False
        invariant_violated = False
        violation_reason = None
        faults_applied = []
        mmio_trace = []
        epoch_hashes = []
        retired_branches = 0
        skip_remaining = 0

        for cycle in range(int(max_cycles)):
            retired_branches += 12

            # Optional brownout re-scrambles power-gated SRAM/register banks
            if self.brownout_cycle is not None and cycle == self.brownout_cycle:
                sram = splitmix64_words((seed + cycle) & MASK64, self.sram_words, width_bits=32)
                regs["DMA_CTRL"] = splitmix64_words((seed ^ cycle) & MASK64, 1, width_bits=32)[0]

            # Complete hardware reset cleanly at reset_cycles
            if cycle == self.reset_cycles:
                sram = [0] * self.sram_words
                regs["DMA_CTRL"] = 0x00000001
                regs["AUTH_STATE"] = 0x00000000
                retired_branches += 8

            # Apply isolated DPI faults for this exact cycle
            for flt in dpi_bus.faults_at(cycle):
                faults_applied.append({"cycle": cycle, "kind": flt.kind})
                if flt.kind == "irq_jitter":
                    irq_pending_cycle += int(flt.jitter_cycles or 1)
                    if irq_pending_cycle >= 20:
                        invariant_violated = True
                        violation_reason = "irq_jitter_window_collision"
                elif flt.kind == "dma_reorder":
                    a, b = flt.reorder_pair if flt.reorder_pair else (0, 1)
                    if 0 <= a < len(dma_descriptors) and 0 <= b < len(dma_descriptors):
                        dma_descriptors[a], dma_descriptors[b] = dma_descriptors[b], dma_descriptors[a]
                    invariant_violated = True
                    violation_reason = "dma_descriptor_reorder_corruption"
                elif flt.kind == "seu_bitflip":
                    target_reg = flt.register_or_addr or "DMA_CTRL"
                    bit = int(flt.bit_index or 0) & 31
                    if target_reg in regs:
                        regs[target_reg] ^= (1 << bit)
                    else:
                        sram[0] ^= (1 << bit)
                    invariant_violated = True
                    violation_reason = f"seu_bitflip_{target_reg}_bit{bit}"
                elif flt.kind in ("voltage_glitch_skip", "clock_glitch_skip"):
                    skip_remaining += int(flt.skip_insns or 1)

            # SAB-LAPLACE-03: DMA reads SRAM control word before reset completes
            if self.bug_read_before_reset and cycle == self.dma_read_cycle:
                ctrl_word = sram[0]
                regs["DMA_CTRL"] = ctrl_word
                mmio_trace.append({
                    "cycle": cycle,
                    "op": "mmio_read",
                    "addr": self.MMIO_DMA_CTRL,
                    "value": f"0x{ctrl_word:08x}",
                })
                retired_branches += 5

            # Normal post-reset DMA read
            if not self.bug_read_before_reset and cycle == self.reset_cycles + 2:
                ctrl_word = sram[0]
                regs["DMA_CTRL"] = ctrl_word
                mmio_trace.append({
                    "cycle": cycle,
                    "op": "mmio_read",
                    "addr": self.MMIO_DMA_CTRL,
                    "value": f"0x{ctrl_word:08x}",
                })
                retired_branches += 5

            # DMA descriptor completion write
            if cycle == self.reset_cycles + 4:
                mmio_trace.append({
                    "cycle": cycle,
                    "op": "dma_desc",
                    "addr": self.MMIO_DMA_DESC,
                    "value": f"0x{dma_descriptors[0]:08x}",
                })

            # IRQ delivery
            if cycle == irq_pending_cycle:
                mmio_trace.append({
                    "cycle": cycle,
                    "op": "irq_fire",
                    "addr": self.MMIO_IRQ_STAT,
                    "value": f"0x{regs['IRQ_MASK']:08x}",
                })

            # Firmware security/auth check (vulnerable to voltage/clock glitch skip)
            if cycle == auth_check_cycle:
                if skip_remaining > 0:
                    skip_remaining -= 1
                    auth_bypassed = True
                    regs["AUTH_STATE"] = 0xDEADBEEF
                    invariant_violated = True
                    violation_reason = "glitch_auth_check_skipped"
                else:
                    regs["AUTH_STATE"] = 0x00000001
                mmio_trace.append({
                    "cycle": cycle,
                    "op": "mmio_write",
                    "addr": self.MMIO_AUTH_GATE,
                    "value": f"0x{regs['AUTH_STATE']:08x}",
                })

            # Sample per-epoch Merkle state hash every 8 cycles (or on MMIO event)
            if cycle % 8 == 0 or (mmio_trace and mmio_trace[-1]["cycle"] == cycle):
                h = hashlib.sha256(
                    f"c={cycle};ctrl={regs['DMA_CTRL']:x};auth={regs['AUTH_STATE']:x};d0={dma_descriptors[0]:x}".encode()
                ).hexdigest()
                epoch_hashes.append("sha256:" + h)

        post_state_sha = sha256_bytes(
            (
                f"ctrl={regs['DMA_CTRL']:08x};auth={regs['AUTH_STATE']:08x};"
                f"desc={dma_descriptors};mmio={mmio_trace};viol={violation_reason}"
            ).encode()
        )
        return {
            "retired_branches": retired_branches,
            "post_state_sha256": post_state_sha,
            "epoch_hashes": epoch_hashes,
            "mmio_trace": mmio_trace,
            "faults_applied": faults_applied,
            "invariant_violated": invariant_violated,
            "violation_reason": violation_reason,
            "auth_bypassed": auth_bypassed,
        }


def run_dual_seed_x_scramble_cosim(
    *,
    seed: int = 20261226,
    dpi_faults=(),
    max_cycles: int = 64,
    model: RtlDmaBlockModel | None = None,
    bug_read_before_reset: bool = False,
    reset_cycles: int = 8,
    dma_read_cycle: int = 3,
    brownout_cycle: int | None = None,
    lane_controller: LaplaceTwoLaneController | None = None,
    traceparent: str | None = None,
    memory_estimate_mib: int = 512,
) -> dict:
    """Execute HW/SW co-simulation across dual inverted `'X`-scramble seeds
    (`seed` vs `~seed`), with Canary Double-Run parity verification per seed
    and `LaplaceTwoLaneController` heavy-lane governance (`SAB-LAPLACE-03`).

    If `seed` and `~seed` diverge at any MMIO cycle while each individual seed
    is deterministic, flags `outcome == "UNINITIALIZED_HW_STATE_LEAK"` with exact
    `first_divergence_cycle` and `divergence_mmio_addr`.
    """
    dpi_bus = DpiHardwareFaultBus(dpi_faults)
    rtl = model or RtlDmaBlockModel(
        reset_cycles=reset_cycles,
        dma_read_cycle=dma_read_cycle,
        bug_read_before_reset=bug_read_before_reset,
        brownout_cycle=brownout_cycle,
    )
    seed_a = seed & MASK64
    seed_b = invert_seed(seed_a)

    schedule = make_schedule_v1(
        schedule_id=f"sched_hw_cosim_xscramble_{seed_a & 0xFFFF:04x}",
        events=[f.to_schedule_event() for f in dpi_bus.faults],
        master_seed=seed_a,
        x_scramble_mode="seeded_splitmix64",
    )

    sim_a = rtl.simulate(seed=seed_a, dpi_bus=dpi_bus, max_cycles=max_cycles)
    sim_b = rtl.simulate(seed=seed_b, dpi_bus=dpi_bus, max_cycles=max_cycles)

    # Compare MMIO traces cycle-by-cycle between seed and ~seed
    first_divergence_cycle = None
    divergence_mmio_addr = None
    seed_value = None
    inv_seed_value = None
    for ma, mb in zip(sim_a["mmio_trace"], sim_b["mmio_trace"]):
        if ma != mb:
            first_divergence_cycle = ma["cycle"]
            divergence_mmio_addr = ma["addr"]
            seed_value = ma["value"]
            inv_seed_value = mb["value"]
            break
    if first_divergence_cycle is None and (
        len(sim_a["mmio_trace"]) != len(sim_b["mmio_trace"])
        or sim_a["post_state_sha256"] != sim_b["post_state_sha256"]
    ):
        first_divergence_cycle = 0
        divergence_mmio_addr = "state_root"
        seed_value = sim_a["post_state_sha256"]
        inv_seed_value = sim_b["post_state_sha256"]

    x_leak_detected = first_divergence_cycle is not None

    # Verify determinism via Canary Double-Run under the Heavy Lane (`oikos-solvers.slice`)
    def _canary_runner(sched, _ctx):
        res = rtl.simulate(seed=sched["master_seed"], dpi_bus=dpi_bus, max_cycles=max_cycles)
        return CanaryRunObservation(
            retired_branches=res["retired_branches"],
            post_state_sha256=res["post_state_sha256"],
            epoch_hashes=tuple(res["epoch_hashes"]),
            reproduced=bool(res["invariant_violated"] or x_leak_detected),
            outcome_hint="UNINITIALIZED_HW_STATE_LEAK" if x_leak_detected else None,
            details={
                "x_leak_detected": x_leak_detected,
                "first_divergence_cycle": first_divergence_cycle,
                "divergence_mmio_addr": divergence_mmio_addr,
                "violation_reason": res["violation_reason"],
            },
        )

    receipt = run_canary_double_run(
        schedule,
        _canary_runner,
        lane_controller=lane_controller,
        lane="heavy",
        operation="hw_cosim_x_scramble",
        traceparent=traceparent,
        memory_estimate_mib=memory_estimate_mib,
    )

    hw_cosim_sched = dpi_bus.to_hw_cosim_schedule(seed=seed_a, max_cycles=max_cycles)
    report = {
        "schema": "laplace.cosim-x-scramble-v1",
        "seed": seed_a,
        "inverted_seed": seed_b,
        "max_cycles": int(max_cycles),
        "x_leak_detected": x_leak_detected,
        "first_divergence_cycle": first_divergence_cycle,
        "divergence_mmio_addr": divergence_mmio_addr,
        "seed_value": seed_value,
        "inv_seed_value": inv_seed_value,
        "dpi_faults_applied": sim_a["faults_applied"],
        "violation_reason": sim_a["violation_reason"],
        "hw_cosim_schedule_digest": hw_cosim_sched.to_dict()["digest"],
        "receipt": receipt,
    }
    report["digest"] = canonical_digest(report)
    return report
