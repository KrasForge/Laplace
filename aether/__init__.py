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
  chora_des_bridge  ADR-0017 LAPLACE-310: Macro-to-Micro Chora DES <-> Laplace fault bridge

The simulator itself is in the kernel (include/core/sim.h); a fault is a line
of its plan (include/simplan.h). tools/laplace-sim is the command line.
Standard library only.
"""

import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from .chora_des_bridge import (
    export_latency_histogram_to_chora_model,
    replay_chora_witness_on_binary,
    search_des_race_witness,
    translate_witness_to_fault_schedule,
)
from .hw_cosim import run_hw_cosim_probe

__all__ = [
    "ROOT",
    "export_latency_histogram_to_chora_model",
    "replay_chora_witness_on_binary",
    "run_hw_cosim_probe",
    "search_des_race_witness",
    "translate_witness_to_fault_schedule",
]
