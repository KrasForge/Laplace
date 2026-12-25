#!/usr/bin/env python3
"""ADR-0018 MORPHE-107 HW/SW co-simulation tests (KrasForge/Laplace#316):

  1. Schema validation (`schemas/laplace.hw-cosim-receipt-v1.json`), schedule
     canonicalization (`HwCosimSchedule`, `IrqJitterFault`, `DmaDelayFault`,
     `SeuBitFlipFault`), and canonical SHA-256 receipt digests.
  2. MMIO register contract parity & `systemrdl_sha256` drift rejection (`SAB-HW-03`).
  3. Air-gap `-nic none` & `pdk_nda_airgap` enforcement sabotage checks.
  4. Deterministic cycle-exact IRQ jitter, DMA descriptor reordering/delay, and
     SEU bit-flip injection reproducing a seeded firmware/RTL race & SEU fault
     across 10 cold runs (`epochs_diverged == 0`), plus non-determinism rejection.
  5. Real air-gapped Laplace VM (`-nic none`, `pdk_nda_airgap`) 10-cold-run
     `.laplace` proof bundle verification (`epochs_diverged == 0`).
  6. MCP tool registration (`aether/__init__.py`, `aether/mcp_tools.py`,
     `tools/laplace_mcp_host.py`) and `tools/laplace-hw-cosim` CLI.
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
from aether import hw_cosim, mcp_tools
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


def _validate_schema(doc, schema_name="laplace.hw-cosim-receipt-v1.json"):
    schema_path = ROOT / "schemas" / schema_name
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if jsonschema is not None:
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.validate(doc, schema)
    else:
        assert doc.get("schema") == schema["properties"]["schema"]["const"]
        for req in schema.get("required", []):
            assert req in doc, f"missing required key {req}"


_SAMPLE_RDL = """\
addrmap aes_dma_tile {
    reg {
        field { sw = rw; hw = r; } start[0:0] = 0;
    } csr_ctrl @ 0x40000000;
    reg {
        field { sw = r; hw = w; } dma_done[0:0] = 0;
        field { sw = rw; hw = rw; } auth_lock[5:5] = 1;
    } csr_status @ 0x40000004;
    reg {
        field { sw = rw; hw = r; } desc_ring[31:0] = 0;
    } csr_dma_ring @ 0x40000010;
    reg {
        field { sw = rw; hw = w; } irq_pending[3:3] = 0;
    } csr_irq_stat @ 0x40000018;
};
"""

# Deterministic Verilator-style RTL + firmware co-simulation harness (C/C++ compatible)
# that includes the generated laplace_hw_cosim_bridge.h and simulates:
#   - MMIO SystemRDL contract header parity
#   - DMA channel 0 descriptor ring [0: PAYLOAD, 1: COMMIT_MARKER] at cycle 40
#   - IRQ line 3 completion delivery at cycle 50 (shifted by irq_jitter)
#   - AUTH_LOCK CSR (csr.auth_lock / 0x40000004) integrity check at cycle 60 (SEU bit 5)
_COSIM_HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mmio_regs.h"
#include "laplace_hw_cosim_bridge.h"

static uint64_t fnv1a_step(uint64_t h, uint64_t v) {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

int main(void) {
    const char* sched_path = getenv("LAPLACE_HW_COSIM_SCHEDULE");
    laplace_hw_cosim_schedule_t sched;
    uint64_t cycle;
    uint64_t trace_h0 = 14695981039346656037ULL;
    uint64_t trace_h1 = 0x9e3779b97f4a7c15ULL;
    uint64_t trace_h2 = 0xcbf29ce484222325ULL;
    uint64_t trace_h3 = 0x517cc1b727220a95ULL;
    uint32_t faults_injected = 0;
    int fault_triggered = 0;
    const char* violation = "none";

    /* Hardware peripheral registers & DMA ring state */
    uint32_t csr_status = (1u << 5); /* bit 5 = AUTH_LOCK latched */
    uint32_t dma_desc[2] = { 0xA5A50001u, 0xC0DE0002u }; /* 0=PAYLOAD, 1=COMMIT */
    uint32_t payload_written = 0;
    uint32_t commit_visible = 0;
    uint64_t dma_ready_cycle = 40;
    int dma_reordered = 0;
    uint64_t irq3_deliver_cycle = 50;
    int irq3_serviced = 0;

    if (!sched_path || laplace_cosim_load_schedule(sched_path, &sched) != 0) {
        fprintf(stderr, "failed to load schedule\n");
        return 2;
    }

    printf("cosim: abi=1 seed=%llu max_cycles=%llu systemrdl_sha256=%s\n",
           (unsigned long long)sched.seed,
           (unsigned long long)sched.max_cycles,
           SYSTEMRDL_SHA256);

    for (cycle = 0; cycle < sched.max_cycles; cycle++) {
        uint32_t jitter = laplace_cosim_irq_jitter_at(&sched, cycle, 3);
        uint32_t dma_delay = 0;
        int32_t swap_a = -1, swap_b = -1;
        uint64_t seu_mask = 0;

        if (cycle == 40) {
            if (laplace_cosim_dma_delay_at(&sched, cycle, 0, &dma_delay, &swap_a, &swap_b)) {
                faults_injected++;
                dma_ready_cycle = cycle + dma_delay;
                if (swap_a >= 0 && swap_a < 2 && swap_b >= 0 && swap_b < 2 && swap_a != swap_b) {
                    uint32_t tmp = dma_desc[swap_a];
                    dma_desc[swap_a] = dma_desc[swap_b];
                    dma_desc[swap_b] = tmp;
                    dma_reordered = 1;
                }
                printf("cosim: inject cycle=%llu kind=dma_delay detail=\"channel=0 delay_cycles=%u reorder=%d,%d\"\n",
                       (unsigned long long)cycle, dma_delay, swap_a, swap_b);
            }
        }

        if (cycle == dma_ready_cycle) {
            /* Execute descriptor 0 then descriptor 1 in ring order */
            if (dma_desc[0] == 0xC0DE0002u) {
                commit_visible = 1;
                if (!payload_written) {
                    fault_triggered = 1;
                    violation = "dma_reordered_commit_before_payload_ch0";
                }
            } else {
                payload_written = 1;
                commit_visible = 1;
            }
        }

        if (cycle == 50 && jitter > 0) {
            faults_injected++;
            irq3_deliver_cycle = cycle + jitter;
            printf("cosim: inject cycle=%llu kind=irq_jitter detail=\"irq_line=3 jitter_cycles=%u delivered=%llu\"\n",
                   (unsigned long long)cycle, jitter, (unsigned long long)irq3_deliver_cycle);
        }

        if (cycle == irq3_deliver_cycle) {
            irq3_serviced = 1;
        }

        /* Firmware completion check window at cycle 53 assumes IRQ line 3 was serviced */
        if (cycle == 53 && !irq3_serviced) {
            fault_triggered = 1;
            if (strcmp(violation, "none") == 0) {
                violation = "irq_window_race_line3_delayed";
            } else {
                violation = "dma_and_irq_race_triggered";
            }
        }

        seu_mask = laplace_cosim_seu_mask_at(&sched, cycle, "csr.auth_lock")
                 | laplace_cosim_seu_mask_at(&sched, cycle, "0x40000004");
        if (seu_mask != 0) {
            faults_injected++;
            csr_status ^= (uint32_t)seu_mask;
            printf("cosim: inject cycle=%llu kind=seu_bitflip detail=\"reg=csr.auth_lock mask=0x%llx\"\n",
                   (unsigned long long)cycle, (unsigned long long)seu_mask);
        }

        if (cycle == 65 && ((csr_status & (1u << 5)) == 0)) {
            fault_triggered = 1;
            if (strcmp(violation, "none") == 0) {
                violation = "seu_auth_lock_bit5_corrupted";
            } else {
                violation = "combined_dma_irq_seu_fault_triggered";
            }
        }

        trace_h0 = fnv1a_step(trace_h0, (cycle << 16) ^ csr_status ^ (payload_written << 8) ^ (commit_visible << 9));
        trace_h1 = fnv1a_step(trace_h1, trace_h0 ^ (uint64_t)(irq3_serviced + (dma_reordered << 2)));
        trace_h2 = fnv1a_step(trace_h2, trace_h1 ^ sched.seed);
        trace_h3 = fnv1a_step(trace_h3, trace_h2 ^ (uint64_t)fault_triggered);

        if (cycle >= 80) {
            break;
        }
    }

    printf("cosim: summary cycles=%llu faults_injected=%u fault_triggered=%d violation=%s "
           "trace_digest=sha256:%016llx%016llx%016llx%016llx\n",
           (unsigned long long)(cycle + 1),
           faults_injected,
           fault_triggered,
           violation,
           (unsigned long long)trace_h0,
           (unsigned long long)trace_h1,
           (unsigned long long)trace_h2,
           (unsigned long long)trace_h3);
    fflush(stdout);
    return 0;
}
"""

_NONDET_HARNESS_C = r"""
#include <stdio.h>
#include <unistd.h>
#include "mmio_regs.h"

int main(void) {
    printf("cosim: abi=1 seed=1 max_cycles=10 systemrdl_sha256=%s\n", SYSTEMRDL_SHA256);
    printf("cosim: summary cycles=10 faults_injected=0 fault_triggered=0 violation=none pid=%ld\n",
           (long)getpid());
    return 0;
}
"""


def _build_fixture(workdir, *, compiler="g++", static=False, rdl_override=None, nondet=False):
    rdl_path = workdir / "registers.rdl"
    rdl_path.write_text(_SAMPLE_RDL, encoding="utf-8")
    rdl_hash = hw_cosim.hash_systemrdl(str(rdl_path))

    header_hash = rdl_override or rdl_hash
    mmio_h = workdir / "mmio_regs.h"
    mmio_h.write_text(
        f'#ifndef MMIO_REGS_H\n#define MMIO_REGS_H\n#define SYSTEMRDL_SHA256 "{header_hash}"\n#endif\n',
        encoding="utf-8",
    )
    hw_cosim.write_verilator_bridge_header(str(workdir / "laplace_hw_cosim_bridge.h"))

    src_name = "nondet.c" if nondet else ("cosim_model.cpp" if compiler == "g++" else "cosim_model.c")
    src_path = workdir / src_name
    src_path.write_text(_NONDET_HARNESS_C if nondet else _COSIM_HARNESS_C, encoding="utf-8")

    bin_name = f"cosim_{compiler.replace('-', '_')}_{'nondet' if nondet else 'det'}"
    bin_path = workdir / bin_name
    cmd = [compiler, "-O1", "-I", str(workdir), "-o", str(bin_path), str(src_path)]
    if static:
        cmd.insert(1, "-static")
        cmd.insert(1, "-mtune=generic")
        cmd.insert(1, "-march=x86-64")
    subprocess.run(cmd, check=True)
    return rdl_path, mmio_h, rdl_hash, bin_path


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


def test_schedule_validation_and_airgap():
    print("test_schedule_validation_and_airgap", flush=True)
    irq = hw_cosim.IrqJitterFault(cycle=50, irq_line=3, jitter_cycles=6)
    dma = hw_cosim.DmaDelayFault(cycle=40, channel=0, delay_cycles=8, reorder_pair=(0, 1))
    seu = hw_cosim.SeuBitFlipFault(cycle=60, register_or_addr="csr.auth_lock", bit_index=5)
    seu_hex = hw_cosim.SeuBitFlipFault(cycle=62, register_or_addr="0x40000004", bit_index=5)

    sched = hw_cosim.HwCosimSchedule(
        seed=42,
        max_cycles=1000,
        irq_jitter=[irq],
        dma_delay=[dma],
        seu_bitflip=[seu_hex, seu],
    )
    d = sched.to_dict()
    check(d["schema"] == hw_cosim.HW_COSIM_SCHEDULE_SCHEMA, "schedule carries canonical schema")
    check(d["digest"].startswith("sha256:") and len(d["digest"]) == 71, "schedule computes canonical sha256 digest")
    check(hw_cosim.HwCosimSchedule.from_any(d).digest() == sched.digest(), "schedule round-trips canonically")
    check([f["cycle"] for f in d["seu_bitflip"]] == [60, 62], "schedule canonically sorts faults by cycle")

    # Shorthand parsers work for all three fault types.
    check(hw_cosim.IrqJitterFault.from_any("irq_jitter:50:3:6") == irq, "irq_jitter shorthand parses")
    check(hw_cosim.DmaDelayFault.from_any("dma_delay:40:0:8:0,1") == dma, "dma_delay shorthand parses")
    check(hw_cosim.SeuBitFlipFault.from_any("seu_bitflip:60:csr.auth_lock:5") == seu, "seu_bitflip shorthand parses")

    # Tampered schedule digest and out-of-range faults fail closed.
    bad_cases = 0
    for fn in (
        lambda: hw_cosim.HwCosimSchedule.from_any({**d, "seed": 999}),
        lambda: hw_cosim.IrqJitterFault(cycle=-1, irq_line=0, jitter_cycles=1),
        lambda: hw_cosim.IrqJitterFault(cycle=1, irq_line=2000, jitter_cycles=1),
        lambda: hw_cosim.DmaDelayFault(cycle=1, channel=0, delay_cycles=4, reorder_pair=(2, 2)),
        lambda: hw_cosim.SeuBitFlipFault(cycle=1, register_or_addr="bad reg!", bit_index=0),
        lambda: hw_cosim.SeuBitFlipFault(cycle=1, register_or_addr="csr.a", bit_index=999),
        lambda: hw_cosim.HwCosimSchedule(seed=1, max_cycles=50, irq_jitter=[irq]),
    ):
        try:
            fn()
        except hw_cosim.HwCosimError:
            bad_cases += 1
    check(bad_cases == 7, "invalid fault specs, cycle bounds, and tampered schedule digests fail closed")

    # Air-gap -nic none and pdk_nda_airgap enforcement.
    ok_open = hw_cosim.enforce_hw_cosim_airgap(["qemu-system-x86_64", "-m", "256M", "-nic", "none"])
    ok_nda = hw_cosim.enforce_hw_cosim_airgap(
        ["qemu-system-x86_64", "-m", "256M", "-nic", "none"],
        pdk_nda_airgap=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    check(ok_open["network_isolated"] is True and ok_open["custody_mode"] == "open_pdk_local",
          "air-gap accepts -nic none in open_pdk_local mode")
    check(ok_nda["pdk_nda_airgap"] is True and ok_nda["tlp_level"] == "TLP:RED" and ok_nda["host_egress_bytes"] == 0,
          "air-gap enforces TLP:RED and host_egress_bytes=0 in pdk_nda_airgap mode")

    rejected_airgap = 0
    for bad_args, nda, env in (
        (["qemu-system-x86_64", "-m", "256M"], False, None),
        (["qemu-system-x86_64", "-nic", "user"], False, None),
        (["qemu-system-x86_64", "-nic", "none", "-netdev", "user,id=n0"], True, None),
        (["qemu-system-x86_64", "-nic", "none", "-device", "e1000,netdev=n0"], True, None),
        (["qemu-system-x86_64", "-nic", "none"], True, {"HTTPS_PROXY": "http://10.0.0.1:8080"}),
        (["qemu-system-x86_64", "-nic", "none"], True, {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example"}),
    ):
        try:
            hw_cosim.enforce_hw_cosim_airgap(bad_args, pdk_nda_airgap=nda, env=env)
        except hw_cosim.HwCosimError:
            rejected_airgap += 1
    check(rejected_airgap == 6, "air-gap sabotage (missing -nic none, netdev, NDA egress env) fails closed")


def test_mmio_systemrdl_drift_and_verilator_10_cold_runs():
    print("test_mmio_systemrdl_drift_and_verilator_10_cold_runs", flush=True)
    compiler = "g++" if shutil.which("g++") else "gcc"
    with tempfile.TemporaryDirectory(prefix="laplace-adr0018-") as td:
        d = pathlib.Path(td)
        rdl_path, mmio_h, rdl_hash, cosim_bin = _build_fixture(d, compiler=compiler)

        # 1. Counterfactual clean baseline (no faults) passes cleanly across 2 cold runs.
        clean_receipt = hw_cosim.run_hw_cosim_probe(
            str(cosim_bin),
            schedule=hw_cosim.HwCosimSchedule(seed=7, max_cycles=100),
            systemrdl_sha256=rdl_hash,
            systemrdl_path=str(rdl_path),
            firmware_header_path=str(mmio_h),
            verify_runs=2,
            verilator_model="Vaes_dma_tile",
            mode="verilator_host",
        )
        _validate_schema(clean_receipt)
        check(
            not clean_receipt["execution"]["fault_triggered"]
            and clean_receipt["execution"]["violation"] is None
            and clean_receipt["mmio_contract"]["parity_verified"] is True
            and clean_receipt["verification"]["epochs_diverged"] == 0
            and clean_receipt["digest"] == canonical_digest(clean_receipt),
            "counterfactual clean co-sim run passes schema, MMIO parity, and canonical digest",
        )

        # 2. Individual fault injections: irq_jitter, dma_delay (with reorder_pair), seu_bitflip.
        r_irq = hw_cosim.run_hw_cosim_probe(
            str(cosim_bin),
            seed=7,
            max_cycles=100,
            irq_jitter=[hw_cosim.IrqJitterFault(cycle=50, irq_line=3, jitter_cycles=6)],
            systemrdl_sha256=rdl_hash,
            verify_runs=2,
            mode="verilator_host",
        )
        _validate_schema(r_irq)
        check(
            r_irq["execution"]["fault_triggered"]
            and r_irq["execution"]["violation"] == "irq_window_race_line3_delayed"
            and len(r_irq["execution"]["injected_events"]) == 1
            and r_irq["execution"]["injected_events"][0]["kind"] == "irq_jitter",
            "cycle-exact irq_jitter deterministically reproduces IRQ window race",
        )

        r_dma = hw_cosim.run_hw_cosim_probe(
            str(cosim_bin),
            seed=7,
            max_cycles=100,
            dma_delay=[hw_cosim.DmaDelayFault(cycle=40, channel=0, delay_cycles=8, reorder_pair=(0, 1))],
            systemrdl_sha256=rdl_hash,
            verify_runs=2,
            mode="verilator_host",
        )
        _validate_schema(r_dma)
        check(
            r_dma["execution"]["fault_triggered"]
            and r_dma["execution"]["violation"] == "dma_reordered_commit_before_payload_ch0"
            and len(r_dma["execution"]["injected_events"]) == 1
            and r_dma["execution"]["injected_events"][0]["kind"] == "dma_delay",
            "cycle-exact dma_delay with reorder_pair deterministically reproduces DMA descriptor reorder race",
        )

        r_seu = hw_cosim.run_hw_cosim_probe(
            str(cosim_bin),
            seed=7,
            max_cycles=100,
            seu_bitflip=[hw_cosim.SeuBitFlipFault(cycle=60, register_or_addr="csr.auth_lock", bit_index=5)],
            systemrdl_sha256=rdl_hash,
            verify_runs=2,
            mode="verilator_host",
        )
        _validate_schema(r_seu)
        check(
            r_seu["execution"]["fault_triggered"]
            and r_seu["execution"]["violation"] == "seu_auth_lock_bit5_corrupted"
            and len(r_seu["execution"]["injected_events"]) == 1
            and r_seu["execution"]["injected_events"][0]["kind"] == "seu_bitflip",
            "cycle-exact seu_bitflip deterministically reproduces AUTH_LOCK bit-5 upset",
        )

        # 3. Combined IRQ jitter + DMA reorder + SEU bit-flip across 10 cold runs (epochs_diverged == 0).
        combined_sched = hw_cosim.HwCosimSchedule(
            seed=2026,
            max_cycles=100,
            irq_jitter=[hw_cosim.IrqJitterFault(cycle=50, irq_line=3, jitter_cycles=6)],
            dma_delay=[hw_cosim.DmaDelayFault(cycle=40, channel=0, delay_cycles=8, reorder_pair=(0, 1))],
            seu_bitflip=[hw_cosim.SeuBitFlipFault(cycle=60, register_or_addr="0x40000004", bit_index=5)],
        )
        receipt_out = d / "hw-cosim-10x.receipt.json"
        rec_10x = hw_cosim.run_hw_cosim_probe(
            str(cosim_bin),
            schedule=combined_sched,
            systemrdl_sha256=rdl_hash,
            systemrdl_path=str(rdl_path),
            firmware_header_path=str(mmio_h),
            verify_runs=10,
            pdk_nda_airgap=True,
            verilator_model="Vaes_dma_tile",
            mode="verilator_host",
            receipt_out=str(receipt_out),
        )
        _validate_schema(rec_10x)
        check(
            rec_10x["execution"]["fault_triggered"]
            and rec_10x["execution"]["violation"] == "combined_dma_irq_seu_fault_triggered"
            and [ev["kind"] for ev in rec_10x["execution"]["injected_events"]] == [
                "dma_delay", "irq_jitter", "seu_bitflip"
            ],
            "combined schedule injects DMA reorder, IRQ jitter, and SEU bit-flip at exact cycles",
        )
        check(
            rec_10x["verification"]["verified"] is True
            and rec_10x["verification"]["cold_runs"] == 10
            and rec_10x["verification"]["epochs_diverged"] == 0
            and rec_10x["airgap"]["pdk_nda_airgap"] is True
            and rec_10x["airgap"]["nic_flag"] == "-nic none"
            and rec_10x["network_isolated"] is True
            and receipt_out.is_file(),
            "combined firmware/RTL race & SEU fault verified across 10 cold runs (epochs_diverged == 0, pdk_nda_airgap)",
        )

        # 4. Sabotage SAB-HW-03: MMIO systemrdl_sha256 drift rejected at header, file, and runtime levels.
        drifted_hash = "sha256:" + ("0" * 63) + "f"
        drift_dir = d / "drift"
        drift_dir.mkdir()
        _, bad_hdr, _, bad_bin = _build_fixture(drift_dir, compiler=compiler, rdl_override=drifted_hash)

        drift_rejects = 0
        for kwargs in (
            # Expected hash disagrees with registers.rdl file
            {"program": str(cosim_bin), "systemrdl_sha256": drifted_hash, "systemrdl_path": str(rdl_path)},
            # Firmware MMIO header hash disagrees with registers.rdl
            {"program": str(cosim_bin), "systemrdl_sha256": rdl_hash, "firmware_header_path": str(bad_hdr)},
            # Compiled co-sim binary emits drifted runtime systemrdl_sha256
            {"program": str(bad_bin), "systemrdl_sha256": rdl_hash},
        ):
            try:
                hw_cosim.run_hw_cosim_probe(
                    schedule=combined_sched,
                    verify_runs=2,
                    mode="verilator_host",
                    **kwargs,
                )
            except hw_cosim.HwCosimError as e:
                if "drift" in str(e).lower():
                    drift_rejects += 1
        check(drift_rejects == 3, "SAB-HW-03: MMIO systemrdl_sha256 drift fails closed (file, header, and runtime)")

        # 5. Sabotage: verify_runs < 2 fails closed; non-deterministic harness fails closed.
        too_few_rejected = False
        try:
            hw_cosim.run_hw_cosim_probe(
                str(cosim_bin), schedule=combined_sched, systemrdl_sha256=rdl_hash, verify_runs=1, mode="verilator_host"
            )
        except hw_cosim.HwCosimError:
            too_few_rejected = True
        check(too_few_rejected, "verify_runs < 2 fails closed")

        nondet_dir = d / "nondet"
        nondet_dir.mkdir()
        _, _, nd_hash, nd_bin = _build_fixture(nondet_dir, compiler="gcc", nondet=True)
        nondet_rejected = False
        try:
            hw_cosim.run_hw_cosim_probe(
                str(nd_bin),
                schedule=hw_cosim.HwCosimSchedule(seed=1, max_cycles=20),
                systemrdl_sha256=nd_hash,
                verify_runs=4,
                mode="verilator_host",
            )
        except hw_cosim.HwCosimError as e:
            nondet_rejected = "epochs_diverged=" in str(e)
        check(nondet_rejected, "sabotage: non-deterministic co-sim harness fails closed with epochs_diverged > 0")

        # 6. CLI tools/laplace-hw-cosim probe + bridge-header.
        cli_hdr = d / "cli_bridge.h"
        r_hdr = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "laplace-hw-cosim"), "bridge-header", "--out", str(cli_hdr)],
            capture_output=True,
            text=True,
            check=False,
        )
        check(r_hdr.returncode == 0 and cli_hdr.is_file(), "CLI laplace-hw-cosim bridge-header emits bridge header")

        r_cli = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "laplace-hw-cosim"),
                "probe",
                "--systemrdl", str(rdl_path),
                "--firmware-header", str(mmio_h),
                "--seed", "2026",
                "--max-cycles", "100",
                "--irq-jitter", "50:3:6",
                "--dma-delay", "40:0:8:0,1",
                "--seu-bitflip", "60:csr.auth_lock:5",
                "--verify-runs", "3",
                "--pdk-nda-airgap",
                "--mode", "verilator_host",
                str(cosim_bin),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        check(r_cli.returncode == 0, f"CLI laplace-hw-cosim probe exits 0 ({r_cli.stderr.strip()})")
        if r_cli.returncode == 0:
            cli_doc = json.loads(r_cli.stdout)
            _validate_schema(cli_doc)
            check(
                cli_doc["verification"]["cold_runs"] == 3
                and cli_doc["verification"]["epochs_diverged"] == 0
                and cli_doc["execution"]["fault_triggered"] is True,
                "CLI laplace-hw-cosim emits schema-valid receipt with verified faults",
            )


def test_mcp_registration_and_invocation():
    print("test_mcp_registration_and_invocation", flush=True)
    # 1. Exported in aether/__init__.py, registered in aether/mcp_tools.py and laplace_mcp_host.HOST_TOOLS.
    check(hasattr(aether, "run_hw_cosim_probe") and aether.run_hw_cosim_probe is hw_cosim.run_hw_cosim_probe,
          "aether.__init__ exports run_hw_cosim_probe")
    check(any(t[0] == "run_hw_cosim_probe" for t in mcp_tools.TOOLS),
          "aether.mcp_tools.TOOLS registers run_hw_cosim_probe")
    check(any(t[0] == "run_hw_cosim_probe" for t in mcp_host.HOST_TOOLS),
          "laplace_mcp_host.HOST_TOOLS registers run_hw_cosim_probe")

    compiler = "g++" if shutil.which("g++") else "gcc"
    with tempfile.TemporaryDirectory(prefix="laplace-adr0018-mcp-") as td:
        d = pathlib.Path(td)
        rdl_path, mmio_h, rdl_hash, cosim_bin = _build_fixture(d, compiler=compiler)

        # Test BOTH Host() alone and Host(extra=mcp_tools.TOOLS) with zero duplicate tool entries.
        for label, extra in (("Host", ()), ("Host+aether.mcp_tools", mcp_tools.TOOLS)):
            host = mcp_host.Host(extra=extra)
            try:
                listed = [t["name"] for t in host.handle({"id": 1, "method": "tools/list"})["result"]["tools"]]
                check(listed.count("run_hw_cosim_probe") == 1,
                      f"{label}: tools/list exposes run_hw_cosim_probe exactly once")

                reply = host.handle({
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "run_hw_cosim_probe",
                        "arguments": {
                            "program": str(cosim_bin),
                            "seed": 11,
                            "max_cycles": 100,
                            "irq_jitter": [{"cycle": 50, "irq_line": 3, "jitter_cycles": 6}],
                            "dma_delay": [{"cycle": 40, "channel": 0, "delay_cycles": 8, "reorder_pair": [0, 1]}],
                            "seu_bitflip": [{"cycle": 60, "register_or_addr": "csr.auth_lock", "bit_index": 5}],
                            "systemrdl_sha256": rdl_hash,
                            "systemrdl_path": str(rdl_path),
                            "firmware_header_path": str(mmio_h),
                            "verify_runs": 2,
                            "pdk_nda_airgap": True,
                            "mode": "verilator_host",
                        },
                    },
                })
                check(not reply["result"]["isError"], f"{label}: MCP run_hw_cosim_probe succeeds")
                doc = _read_mcp_reply_json(host, reply)
                _validate_schema(doc)
                check(
                    doc["execution"]["fault_triggered"] is True
                    and doc["verification"]["epochs_diverged"] == 0
                    and doc["airgap"]["pdk_nda_airgap"] is True,
                    f"{label}: MCP run_hw_cosim_probe returns schema-valid receipt",
                )

                # MMIO drift via MCP fails closed (isError == True).
                bad_reply = host.handle({
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "run_hw_cosim_probe",
                        "arguments": {
                            "program": str(cosim_bin),
                            "systemrdl_sha256": "sha256:" + ("f" * 64),
                            "verify_runs": 2,
                            "mode": "verilator_host",
                        },
                    },
                })
                check(bad_reply["result"]["isError"] is True, f"{label}: MCP run_hw_cosim_probe rejects MMIO drift")
            finally:
                host.close()


def _can_run_vm():
    return (
        os.path.isfile(lfp.default_kernel())
        and shutil.which(lfp.qemu_bin()) is not None
        and shutil.which("musl-gcc") is not None
    )


def test_laplace_vm_airgapped_10_cold_runs():
    print("test_laplace_vm_airgapped_10_cold_runs", flush=True)
    if "--unit-only" in sys.argv[1:]:
        print("  skip --unit-only active", flush=True)
        return
    if not _can_run_vm():
        print("  skip Laplace VM kernel/QEMU/musl-gcc unavailable", flush=True)
        return

    with tempfile.TemporaryDirectory(prefix="laplace-adr0018-vm-") as td:
        d = pathlib.Path(td)
        rdl_path, mmio_h, rdl_hash, cosim_elf = _build_fixture(d, compiler="musl-gcc", static=True)

        sched = hw_cosim.HwCosimSchedule(
            seed=2026,
            max_cycles=100,
            irq_jitter=[hw_cosim.IrqJitterFault(cycle=50, irq_line=3, jitter_cycles=6)],
            dma_delay=[hw_cosim.DmaDelayFault(cycle=40, channel=0, delay_cycles=8, reorder_pair=(0, 1))],
            seu_bitflip=[hw_cosim.SeuBitFlipFault(cycle=60, register_or_addr="csr.auth_lock", bit_index=5)],
        )
        bundle_path = d / "hwcosim-10x.laplace"
        rec = hw_cosim.run_hw_cosim_probe(
            str(cosim_elf),
            schedule=sched,
            systemrdl_sha256=rdl_hash,
            systemrdl_path=str(rdl_path),
            firmware_header_path=str(mmio_h),
            verify_runs=10,
            pdk_nda_airgap=True,
            verilator_model="Vaes_dma_tile",
            mode="laplace_vm",
            bundle_out=str(bundle_path),
            dir=str(d),
            timeout=90.0,
        )
        _validate_schema(rec)
        check(
            rec["execution_mode"] == "laplace_vm"
            and rec["execution"]["fault_triggered"] is True
            and rec["execution"]["violation"] == "combined_dma_irq_seu_fault_triggered"
            and [ev["kind"] for ev in rec["execution"]["injected_events"]] == [
                "dma_delay", "irq_jitter", "seu_bitflip"
            ],
            "Laplace VM: cycle-exact DMA/IRQ/SEU faults reproduce firmware/RTL race & SEU inside -nic none VM",
        )
        check(
            rec["verification"]["verified"] is True
            and rec["verification"]["cold_runs"] == 10
            and rec["verification"]["epochs_diverged"] == 0
            and rec["airgap"]["network_isolated"] is True
            and rec["airgap"]["pdk_nda_airgap"] is True
            and rec["airgap"]["nic_flag"] == "-nic none"
            and rec["bundle"] is not None
            and bundle_path.is_file(),
            "Laplace VM: .laplace proof bundle verified across 10 cold boots with epochs_diverged == 0",
        )

        # Also exercise standalone verify_hw_cosim_determinism(bundle_path=..., verify_runs=2).
        recheck = hw_cosim.verify_hw_cosim_determinism(bundle_path=str(bundle_path), verify_runs=2)
        check(
            recheck["verified"] is True and recheck["cold_runs"] == 2 and recheck["epochs_diverged"] == 0,
            "verify_hw_cosim_determinism re-verifies .laplace bundle cleanly (epochs_diverged == 0)",
        )


def main():
    test_schedule_validation_and_airgap()
    test_mmio_systemrdl_drift_and_verilator_10_cold_runs()
    test_mcp_registration_and_invocation()
    if "--unit-only" not in sys.argv[1:]:
        test_laplace_vm_airgapped_10_cold_runs()
    print("test_adr0018_hw_cosim: " + (f"{FAILS} FAILED" if FAILS else "all ok"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
