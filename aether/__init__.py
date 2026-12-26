"""Aether: deterministic simulation of clusters in Laplace (#288-#293).

  sandbox      run a scenario once: real programs, one node each, one seed
  vnet, vdisk  draw network and disk faults for it
  oracles      what must hold, whatever happens
  services     wire live Praxis and Metron binaries/checkouts into scenarios
  transcript   the faults that broke it: laplace.fault-transcript-v1, shrunk
  logos        a Logos counterexample as faults for the real programs
  multiverse   branch many futures from deep states
  probe        ADR-0015 BASANOS-244: laplace_trace_inspect & fault_schedule_probe
  detonate     ADR-0015 BASANOS-245: air-gapped supply-chain detonation & UNK_DeadDrop
  hw_cosim     ADR-0018 MORPHE-107: deterministic Verilator C++ <-> Laplace HW/SW co-simulation
  chora_des_bridge   ADR-0017 LAPLACE-310: Macro-to-Micro Chora DES <-> Laplace fault bridge
  logos_witness      ADR-0021 LOGOS-220: logos.witness-v1 ingestion & SuperblockRecovery replay
  canary_determinism ADR-0022 Plane 1: Canary Double-Run gate & Two-Lane Oikos scheduler
  fault_plane        ADR-0022 Plane 2: Chora timeline, ddmin, UNK_DeadDrop & calibrated histograms
  cosim_x_scramble   ADR-0022 Plane 3: Dual-seed 2-state 'X-scrambling & DPI hardware fault bus
  reverse_slicer     ADR-0022 Plane 4: Radix dirty-word watchpoint index & <2 KiB causal slicer

The simulator itself is in the kernel (include/core/sim.h); a fault is a line
of its plan (include/simplan.h). tools/laplace-sim is the command line.
Standard library only.
"""

import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from .canary_determinism import (
    CanaryDeterminismError,
    CanaryRunObservation,
    ColdBootContext,
    LaplaceTwoLaneController,
    SuperblockRecoverySimulator,
    build_zero_content_span,
    make_schedule_v1,
    run_canary_double_run,
    sha256_bytes,
    validate_schedule_v1,
    verify_snapshot_store_invariants,
)
from .chora_des_bridge import (
    export_latency_histogram_to_chora_model,
    replay_chora_witness_on_binary,
    search_des_race_witness,
    translate_witness_to_fault_schedule,
)
from .cosim_x_scramble import (
    CosimXScrambleError,
    DpiFaultEvent,
    DpiHardwareFaultBus,
    RtlDmaBlockModel,
    invert_seed,
    run_dual_seed_x_scramble_cosim,
    splitmix64,
    splitmix64_words,
)
from .fault_plane import (
    FaultPlaneError,
    ddmin_minimize_schedule,
    detonate_supply_chain_hook,
    export_laplace_calibrated_histograms,
    fault_schedule_probe,
    import_chora_timeline,
)
from .hw_cosim import run_hw_cosim_probe
from .logos_witness import (
    import_logos_counterexample,
    rebind_superblock_recovery,
    translate_logos_witness_to_fault_schedule,
    validate_logos_witness,
)
from .reverse_slicer import (
    DirtyWordEpochIndex,
    DirtyWordWrite,
    ReverseSlicerError,
    build_transcript_v1,
    laplace_trace_inspect,
    strip_ansi_and_control,
    wrap_untrusted_target_code,
)

__all__ = [
    "ROOT",
    "CanaryDeterminismError",
    "CanaryRunObservation",
    "ColdBootContext",
    "CosimXScrambleError",
    "DirtyWordEpochIndex",
    "DirtyWordWrite",
    "DpiFaultEvent",
    "DpiHardwareFaultBus",
    "FaultPlaneError",
    "LaplaceTwoLaneController",
    "ReverseSlicerError",
    "RtlDmaBlockModel",
    "SuperblockRecoverySimulator",
    "build_transcript_v1",
    "build_zero_content_span",
    "ddmin_minimize_schedule",
    "detonate_supply_chain_hook",
    "export_laplace_calibrated_histograms",
    "export_latency_histogram_to_chora_model",
    "fault_schedule_probe",
    "import_chora_timeline",
    "import_logos_counterexample",
    "invert_seed",
    "laplace_trace_inspect",
    "make_schedule_v1",
    "rebind_superblock_recovery",
    "replay_chora_witness_on_binary",
    "run_canary_double_run",
    "run_dual_seed_x_scramble_cosim",
    "run_hw_cosim_probe",
    "search_des_race_witness",
    "sha256_bytes",
    "splitmix64",
    "splitmix64_words",
    "strip_ansi_and_control",
    "translate_logos_witness_to_fault_schedule",
    "translate_witness_to_fault_schedule",
    "validate_logos_witness",
    "validate_schedule_v1",
    "verify_snapshot_store_invariants",
    "wrap_untrusted_target_code",
]
