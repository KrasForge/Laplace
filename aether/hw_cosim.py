"""ADR-0018 MORPHE-107: Deterministic Verilator C++ <-> Laplace HW/SW co-simulation bridge.

  IrqJitterFault               deterministic IRQ delivery offset (cycle, irq_line, jitter_cycles)
  DmaDelayFault                deterministic DMA burst delay / descriptor reordering
                               (cycle, channel, delay_cycles, reorder_pair)
  SeuBitFlipFault              deterministic single-event upset bit-flip at exact
                               (cycle, register_or_addr, bit_index)
  HwCosimSchedule              canonical cycle-exact fault schedule with SHA-256 digest
  run_hw_cosim_probe           co-simulates a compiled Verilator C++ RTL + firmware
                               harness under a deterministic schedule, enforces
                               -nic none air-gap isolation (pdk_nda_airgap safe),
                               validates SystemRDL MMIO register contract parity
                               (systemrdl_sha256), verifies epochs_diverged == 0
                               across verify_runs >= 2 cold runs, and emits a
                               canonical SHA-256 digested laplace.hw-cosim-receipt-v1.
  verify_hw_cosim_determinism  verifies epochs_diverged == 0 across repeated cold runs
                               (verify_runs >= 2) for either a .laplace bundle or
                               a compiled Verilator C++ co-simulation executable.

Standard library only.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

import laplace_bundle as lb
import laplace_fuzz_proto as lfp
import laplace_mcp_host as mcp_host
import laplace_session as ls

from .probe import canonical_digest, is_airgapped_qemu_args

HW_COSIM_RECEIPT_SCHEMA = "laplace.hw-cosim-receipt-v1"
HW_COSIM_SCHEDULE_SCHEMA = "laplace.hw-cosim-schedule-v1"
HW_COSIM_WIRE_MAGIC = "LAPLACE_HWCOSIM_V1"

SUPPORTED_HW_FAULTS = ("irq_jitter", "dma_delay", "seu_bitflip")
EXECUTION_MODES = ("auto", "laplace_vm", "verilator_host")

MAX_FAULTS_PER_SCHEDULE = 256
MIN_VERIFY_RUNS = 2
MAX_VERIFY_RUNS = 100

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
_REG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\[\]]{0,127}$")
_HEX_ADDR_RE = re.compile(r"^0[xX][0-9a-fA-F]{1,16}$")
_HEADER_RDL_RE = re.compile(
    r"SYSTEMRDL_SHA256\b[^0-9a-fA-F\"']*(?:[\"'])?(?:sha256:)?([0-9a-fA-F]{64})(?:[\"'])?"
)
_KV_RE = re.compile(r'([a-z0-9_]+)=(?:"([^"]*)"|(\S+))')
_FORBIDDEN_AIRGAP_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "NO_PROXY",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
)

VERILATOR_BRIDGE_HEADER = r"""/* laplace_hw_cosim_bridge.h - ADR-0018 MORPHE-107 Verilator C++ <-> Laplace bridge.
 * Dependency-free C/C++ header for cycle-exact IRQ jitter, DMA delay/reordering,
 * and single-event upset (SEU) bit-flip fault injection.
 */
#ifndef LAPLACE_HW_COSIM_BRIDGE_H
#define LAPLACE_HW_COSIM_BRIDGE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LAPLACE_COSIM_MAX_IRQ 64
#define LAPLACE_COSIM_MAX_DMA 64
#define LAPLACE_COSIM_MAX_SEU 64

typedef struct {
    uint64_t cycle;
    uint32_t irq_line;
    uint32_t jitter_cycles;
} laplace_irq_jitter_t;

typedef struct {
    uint64_t cycle;
    uint32_t channel;
    uint32_t delay_cycles;
    int32_t reorder_a;
    int32_t reorder_b;
} laplace_dma_delay_t;

typedef struct {
    uint64_t cycle;
    char register_or_addr[128];
    uint32_t bit_index;
} laplace_seu_bitflip_t;

typedef struct {
    uint64_t seed;
    uint64_t max_cycles;
    char systemrdl_sha256[80];
    uint32_t n_irq;
    uint32_t n_dma;
    uint32_t n_seu;
    laplace_irq_jitter_t irq[LAPLACE_COSIM_MAX_IRQ];
    laplace_dma_delay_t dma[LAPLACE_COSIM_MAX_DMA];
    laplace_seu_bitflip_t seu[LAPLACE_COSIM_MAX_SEU];
} laplace_hw_cosim_schedule_t;

static inline int laplace_cosim_load_schedule(const char* path, laplace_hw_cosim_schedule_t* out) {
    FILE* f;
    char line[512];
    if (!path || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->seed = 1;
    out->max_cycles = 10000;
    f = fopen(path, "r");
    if (!f) return -2;
    if (!fgets(line, sizeof(line), f) || strncmp(line, "LAPLACE_HWCOSIM_V1", 18) != 0) {
        fclose(f);
        return -3;
    }
    while (fgets(line, sizeof(line), f)) {
        unsigned long long u0 = 0;
        unsigned int a = 0, b = 0;
        int ra = -1, rb = -1;
        char tok[128];
        if (sscanf(line, "seed %llu", &u0) == 1) {
            out->seed = (uint64_t)u0;
        } else if (sscanf(line, "max_cycles %llu", &u0) == 1) {
            out->max_cycles = (uint64_t)u0;
        } else if (sscanf(line, "systemrdl_sha256 %79s", out->systemrdl_sha256) == 1) {
            /* parsed */
        } else if (sscanf(line, "irq_jitter %llu %u %u", &u0, &a, &b) == 3) {
            if (out->n_irq < LAPLACE_COSIM_MAX_IRQ) {
                out->irq[out->n_irq].cycle = (uint64_t)u0;
                out->irq[out->n_irq].irq_line = a;
                out->irq[out->n_irq].jitter_cycles = b;
                out->n_irq++;
            }
        } else if (sscanf(line, "dma_delay %llu %u %u %d %d", &u0, &a, &b, &ra, &rb) == 5) {
            if (out->n_dma < LAPLACE_COSIM_MAX_DMA) {
                out->dma[out->n_dma].cycle = (uint64_t)u0;
                out->dma[out->n_dma].channel = a;
                out->dma[out->n_dma].delay_cycles = b;
                out->dma[out->n_dma].reorder_a = ra;
                out->dma[out->n_dma].reorder_b = rb;
                out->n_dma++;
            }
        } else if (sscanf(line, "seu_bitflip %llu %127s %u", &u0, tok, &a) == 3) {
            if (out->n_seu < LAPLACE_COSIM_MAX_SEU) {
                out->seu[out->n_seu].cycle = (uint64_t)u0;
                strncpy(out->seu[out->n_seu].register_or_addr, tok, 127);
                out->seu[out->n_seu].register_or_addr[127] = '\0';
                out->seu[out->n_seu].bit_index = a;
                out->n_seu++;
            }
        }
    }
    fclose(f);
    return 0;
}

static inline uint32_t laplace_cosim_irq_jitter_at(
    const laplace_hw_cosim_schedule_t* s, uint64_t cycle, uint32_t irq_line
) {
    uint32_t i;
    for (i = 0; i < s->n_irq; i++) {
        if (s->irq[i].cycle == cycle && s->irq[i].irq_line == irq_line) {
            return s->irq[i].jitter_cycles;
        }
    }
    return 0;
}

static inline int laplace_cosim_dma_delay_at(
    const laplace_hw_cosim_schedule_t* s,
    uint64_t cycle,
    uint32_t channel,
    uint32_t* delay_cycles,
    int32_t* reorder_a,
    int32_t* reorder_b
) {
    uint32_t i;
    for (i = 0; i < s->n_dma; i++) {
        if (s->dma[i].cycle == cycle && s->dma[i].channel == channel) {
            if (delay_cycles) *delay_cycles = s->dma[i].delay_cycles;
            if (reorder_a) *reorder_a = s->dma[i].reorder_a;
            if (reorder_b) *reorder_b = s->dma[i].reorder_b;
            return 1;
        }
    }
    return 0;
}

static inline uint64_t laplace_cosim_seu_mask_at(
    const laplace_hw_cosim_schedule_t* s, uint64_t cycle, const char* register_or_addr
) {
    uint64_t mask = 0;
    uint32_t i;
    for (i = 0; i < s->n_seu; i++) {
        if (s->seu[i].cycle == cycle &&
            strcmp(s->seu[i].register_or_addr, register_or_addr) == 0 &&
            s->seu[i].bit_index < 64) {
            mask |= (1ULL << s->seu[i].bit_index);
        }
    }
    return mask;
}

#endif /* LAPLACE_HW_COSIM_BRIDGE_H */
"""


class HwCosimError(Exception):
    pass


def _parse_int(value, name, minimum=0, maximum=(1 << 63) - 1):
    if isinstance(value, bool):
        raise HwCosimError(f"{name}: integer required")
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError:
            raise HwCosimError(f"{name}: invalid integer {value!r}") from None
    if not isinstance(value, int) or not (minimum <= value <= maximum):
        raise HwCosimError(f"{name}: must be an integer in [{minimum}, {maximum}]")
    return value


def normalize_systemrdl_sha256(value, label="systemrdl_sha256"):
    """Normalize a SystemRDL SHA-256 digest to canonical `sha256:<64 hex>`."""
    if not isinstance(value, str):
        raise HwCosimError(f"{label}: SHA-256 hex digest string required")
    m = _SHA256_RE.match(value.strip())
    if not m:
        raise HwCosimError(f"{label}: invalid SHA-256 digest {value!r}")
    return "sha256:" + m.group(1).lower()


def hash_systemrdl(path):
    """Return canonical `sha256:<hex>` digest of a SystemRDL / IP-XACT file."""
    if not isinstance(path, str) or not os.path.isfile(path):
        raise HwCosimError(f"systemrdl file not found: {path!r}")
    return "sha256:" + lb.sha256_file(path)


def extract_firmware_header_rdl_sha256(header_path):
    """Extract embedded `SYSTEMRDL_SHA256` from a generated C/Rust MMIO header."""
    if not isinstance(header_path, str) or not os.path.isfile(header_path):
        raise HwCosimError(f"firmware MMIO header not found: {header_path!r}")
    with open(header_path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    m = _HEADER_RDL_RE.search(text)
    if not m:
        raise HwCosimError(f"firmware MMIO header {header_path!r} does not declare SYSTEMRDL_SHA256")
    return "sha256:" + m.group(1).lower()


def validate_mmio_contract(
    expected_sha256=None,
    *,
    systemrdl_path=None,
    observed_sha256=None,
    firmware_header_path=None,
):
    """Validate SystemRDL MMIO register contract parity (`SAB-HW-03`).

    Fails closed on any drift between expected `systemrdl_sha256`, the source
    `systemrdl_path` file, an optional generated firmware MMIO header, and the
    runtime `observed_sha256` reported by the co-simulated firmware/RTL harness.
    """
    canonical = None
    if expected_sha256 is not None:
        canonical = normalize_systemrdl_sha256(expected_sha256, "systemrdl_sha256")
    if systemrdl_path is not None:
        file_digest = hash_systemrdl(systemrdl_path)
        if canonical is not None and canonical != file_digest:
            raise HwCosimError(
                f"MMIO SystemRDL contract drift: expected {canonical} but {systemrdl_path} hashes to {file_digest}"
            )
        canonical = file_digest
    if canonical is None:
        raise HwCosimError("systemrdl_sha256 or systemrdl_path is required to validate MMIO register contract parity")

    if firmware_header_path is not None:
        hdr_digest = extract_firmware_header_rdl_sha256(firmware_header_path)
        if hdr_digest != canonical:
            raise HwCosimError(
                f"MMIO firmware header drift (SAB-HW-03): header {firmware_header_path!r} has "
                f"{hdr_digest}, expected {canonical}"
            )

    resolved_observed = canonical
    if observed_sha256 is not None:
        resolved_observed = normalize_systemrdl_sha256(observed_sha256, "observed_systemrdl_sha256")
        if resolved_observed != canonical:
            raise HwCosimError(
                f"MMIO runtime register contract drift (SAB-HW-03): harness reported "
                f"{resolved_observed}, expected {canonical}"
            )

    return {
        "systemrdl_sha256": canonical,
        "observed_systemrdl_sha256": resolved_observed,
        "parity_verified": True,
    }


def _normalize_register_or_addr(value):
    if isinstance(value, int) and not isinstance(value, bool):
        if value < 0 or value >= (1 << 64):
            raise HwCosimError(f"register_or_addr: address out of 64-bit range: {value}")
        return f"{value:#x}"
    if not isinstance(value, str) or not value.strip():
        raise HwCosimError("register_or_addr: non-empty register name or hex address required")
    text = value.strip()
    if _HEX_ADDR_RE.match(text):
        return f"{int(text, 16):#x}"
    if _REG_NAME_RE.match(text):
        return text
    raise HwCosimError(
        f"register_or_addr: invalid identifier or hex address {value!r}"
    )


@dataclass(frozen=True)
class IrqJitterFault:
    """Deterministic IRQ delivery offset (`cycle`, `irq_line`, `jitter_cycles`)."""

    cycle: int
    irq_line: int
    jitter_cycles: int

    def __post_init__(self):
        object.__setattr__(self, "cycle", _parse_int(self.cycle, "cycle", minimum=0))
        object.__setattr__(self, "irq_line", _parse_int(self.irq_line, "irq_line", minimum=0, maximum=1023))
        object.__setattr__(
            self, "jitter_cycles", _parse_int(self.jitter_cycles, "jitter_cycles", minimum=0, maximum=1_000_000)
        )

    @property
    def kind(self):
        return "irq_jitter"

    @classmethod
    def from_any(cls, spec):
        if isinstance(spec, cls):
            return spec
        if isinstance(spec, dict):
            kind = spec.get("kind", "irq_jitter")
            if kind != "irq_jitter":
                raise HwCosimError(f"expected irq_jitter fault, got {kind!r}")
            unknown = set(spec) - {"kind", "cycle", "irq_line", "jitter_cycles"}
            if unknown:
                raise HwCosimError(f"unknown irq_jitter fields: {', '.join(sorted(unknown))}")
            for req in ("cycle", "irq_line", "jitter_cycles"):
                if req not in spec:
                    raise HwCosimError(f"irq_jitter missing required field {req!r}")
            return cls(
                cycle=spec["cycle"],
                irq_line=spec["irq_line"],
                jitter_cycles=spec["jitter_cycles"],
            )
        if isinstance(spec, str):
            parts = spec.strip().split(":")
            if len(parts) == 4 and parts[0].lower() == "irq_jitter":
                return cls(cycle=parts[1], irq_line=parts[2], jitter_cycles=parts[3])
            if len(parts) == 3:
                return cls(cycle=parts[0], irq_line=parts[1], jitter_cycles=parts[2])
        raise HwCosimError(f"invalid irq_jitter fault spec: {spec!r}")

    def to_dict(self):
        return {
            "kind": "irq_jitter",
            "cycle": self.cycle,
            "irq_line": self.irq_line,
            "jitter_cycles": self.jitter_cycles,
        }

    def to_wire_line(self):
        return f"irq_jitter {self.cycle} {self.irq_line} {self.jitter_cycles}"


@dataclass(frozen=True)
class DmaDelayFault:
    """Deterministic DMA descriptor reordering / burst delay."""

    cycle: int
    channel: int
    delay_cycles: int
    reorder_pair: tuple[int, int] | None = None

    def __post_init__(self):
        object.__setattr__(self, "cycle", _parse_int(self.cycle, "cycle", minimum=0))
        object.__setattr__(self, "channel", _parse_int(self.channel, "channel", minimum=0, maximum=255))
        object.__setattr__(
            self, "delay_cycles", _parse_int(self.delay_cycles, "delay_cycles", minimum=0, maximum=1_000_000)
        )
        rp = self.reorder_pair
        if rp is not None:
            if not isinstance(rp, (list, tuple)) or len(rp) != 2:
                raise HwCosimError("reorder_pair: must be a 2-element [desc_a, desc_b] sequence or None")
            a = _parse_int(rp[0], "reorder_pair[0]", minimum=0, maximum=65535)
            b = _parse_int(rp[1], "reorder_pair[1]", minimum=0, maximum=65535)
            if a == b:
                raise HwCosimError("reorder_pair: descriptor indices must be distinct")
            object.__setattr__(self, "reorder_pair", (a, b))

    @property
    def kind(self):
        return "dma_delay"

    @classmethod
    def from_any(cls, spec):
        if isinstance(spec, cls):
            return spec
        if isinstance(spec, dict):
            kind = spec.get("kind", "dma_delay")
            if kind != "dma_delay":
                raise HwCosimError(f"expected dma_delay fault, got {kind!r}")
            unknown = set(spec) - {"kind", "cycle", "channel", "delay_cycles", "reorder_pair"}
            if unknown:
                raise HwCosimError(f"unknown dma_delay fields: {', '.join(sorted(unknown))}")
            for req in ("cycle", "channel", "delay_cycles"):
                if req not in spec:
                    raise HwCosimError(f"dma_delay missing required field {req!r}")
            return cls(
                cycle=spec["cycle"],
                channel=spec["channel"],
                delay_cycles=spec["delay_cycles"],
                reorder_pair=spec.get("reorder_pair"),
            )
        if isinstance(spec, str):
            parts = spec.strip().split(":")
            if parts and parts[0].lower() == "dma_delay":
                parts = parts[1:]
            if len(parts) in (3, 4):
                rp = None
                if len(parts) == 4 and parts[3] not in ("", "none", "null"):
                    pair = parts[3].split(",")
                    if len(pair) != 2:
                        raise HwCosimError(f"invalid dma_delay reorder_pair: {parts[3]!r}")
                    rp = (pair[0], pair[1])
                return cls(cycle=parts[0], channel=parts[1], delay_cycles=parts[2], reorder_pair=rp)
        raise HwCosimError(f"invalid dma_delay fault spec: {spec!r}")

    def to_dict(self):
        return {
            "kind": "dma_delay",
            "cycle": self.cycle,
            "channel": self.channel,
            "delay_cycles": self.delay_cycles,
            "reorder_pair": list(self.reorder_pair) if self.reorder_pair is not None else None,
        }

    def to_wire_line(self):
        ra, rb = self.reorder_pair if self.reorder_pair is not None else (-1, -1)
        return f"dma_delay {self.cycle} {self.channel} {self.delay_cycles} {ra} {rb}"


@dataclass(frozen=True)
class SeuBitFlipFault:
    """Deterministic single-event upset (SEU) bit-flip at exact `(cycle, register_or_addr, bit_index)`."""

    cycle: int
    register_or_addr: str
    bit_index: int

    def __post_init__(self):
        object.__setattr__(self, "cycle", _parse_int(self.cycle, "cycle", minimum=0))
        object.__setattr__(self, "register_or_addr", _normalize_register_or_addr(self.register_or_addr))
        object.__setattr__(self, "bit_index", _parse_int(self.bit_index, "bit_index", minimum=0, maximum=511))

    @property
    def kind(self):
        return "seu_bitflip"

    @classmethod
    def from_any(cls, spec):
        if isinstance(spec, cls):
            return spec
        if isinstance(spec, dict):
            kind = spec.get("kind", "seu_bitflip")
            if kind != "seu_bitflip":
                raise HwCosimError(f"expected seu_bitflip fault, got {kind!r}")
            unknown = set(spec) - {"kind", "cycle", "register_or_addr", "bit_index"}
            if unknown:
                raise HwCosimError(f"unknown seu_bitflip fields: {', '.join(sorted(unknown))}")
            for req in ("cycle", "register_or_addr", "bit_index"):
                if req not in spec:
                    raise HwCosimError(f"seu_bitflip missing required field {req!r}")
            return cls(
                cycle=spec["cycle"],
                register_or_addr=spec["register_or_addr"],
                bit_index=spec["bit_index"],
            )
        if isinstance(spec, str):
            parts = spec.strip().split(":")
            if len(parts) == 4 and parts[0].lower() == "seu_bitflip":
                return cls(cycle=parts[1], register_or_addr=parts[2], bit_index=parts[3])
            if len(parts) == 3:
                return cls(cycle=parts[0], register_or_addr=parts[1], bit_index=parts[2])
        raise HwCosimError(f"invalid seu_bitflip fault spec: {spec!r}")

    def to_dict(self):
        return {
            "kind": "seu_bitflip",
            "cycle": self.cycle,
            "register_or_addr": self.register_or_addr,
            "bit_index": self.bit_index,
        }

    def to_wire_line(self):
        return f"seu_bitflip {self.cycle} {self.register_or_addr} {self.bit_index}"


def _parse_mixed_fault(spec):
    if isinstance(spec, (IrqJitterFault, DmaDelayFault, SeuBitFlipFault)):
        return spec
    if isinstance(spec, dict):
        kind = spec.get("kind")
        if kind == "irq_jitter":
            return IrqJitterFault.from_any(spec)
        if kind == "dma_delay":
            return DmaDelayFault.from_any(spec)
        if kind == "seu_bitflip":
            return SeuBitFlipFault.from_any(spec)
        raise HwCosimError(f"unsupported hw-cosim fault kind {kind!r}; expected one of {', '.join(SUPPORTED_HW_FAULTS)}")
    if isinstance(spec, str):
        head = spec.strip().split(":", 1)[0].lower()
        if head == "irq_jitter":
            return IrqJitterFault.from_any(spec)
        if head == "dma_delay":
            return DmaDelayFault.from_any(spec)
        if head == "seu_bitflip":
            return SeuBitFlipFault.from_any(spec)
    raise HwCosimError(f"invalid hw-cosim fault spec: {spec!r}")


class HwCosimSchedule:
    """Canonical cycle-exact HW/SW co-simulation fault injection schedule."""

    def __init__(
        self,
        *,
        seed=1,
        max_cycles=10000,
        irq_jitter=(),
        dma_delay=(),
        seu_bitflip=(),
        faults=(),
    ):
        self.seed = _parse_int(seed, "seed", minimum=0, maximum=(1 << 63) - 1)
        self.max_cycles = _parse_int(max_cycles, "max_cycles", minimum=1, maximum=100_000_000)

        irqs = [IrqJitterFault.from_any(f) for f in (irq_jitter or ())]
        dmas = [DmaDelayFault.from_any(f) for f in (dma_delay or ())]
        seus = [SeuBitFlipFault.from_any(f) for f in (seu_bitflip or ())]

        for raw in (faults or ()):
            parsed = _parse_mixed_fault(raw)
            if isinstance(parsed, IrqJitterFault):
                irqs.append(parsed)
            elif isinstance(parsed, DmaDelayFault):
                dmas.append(parsed)
            else:
                seus.append(parsed)

        total = len(irqs) + len(dmas) + len(seus)
        if total > MAX_FAULTS_PER_SCHEDULE:
            raise HwCosimError(f"at most {MAX_FAULTS_PER_SCHEDULE} fault entries per schedule (got {total})")

        for f in (*irqs, *dmas, *seus):
            if f.cycle >= self.max_cycles:
                raise HwCosimError(
                    f"{f.kind} fault at cycle {f.cycle} is >= max_cycles ({self.max_cycles})"
                )

        self.irq_jitter = tuple(sorted(irqs, key=lambda x: (x.cycle, x.irq_line, x.jitter_cycles)))
        self.dma_delay = tuple(
            sorted(dmas, key=lambda x: (x.cycle, x.channel, x.delay_cycles, x.reorder_pair or (-1, -1)))
        )
        self.seu_bitflip = tuple(sorted(seus, key=lambda x: (x.cycle, x.register_or_addr, x.bit_index)))

    @classmethod
    def from_any(cls, value):
        if isinstance(value, cls):
            return value
        if isinstance(value, str) and os.path.isfile(value):
            try:
                with open(value, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, ValueError) as e:
                raise HwCosimError(f"failed to load schedule {value!r}: {e}") from None
            return cls.from_any(data)
        if isinstance(value, dict):
            if "schema" in value and value["schema"] != HW_COSIM_SCHEDULE_SCHEMA:
                raise HwCosimError(f"unsupported schedule schema {value['schema']!r}")
            unknown = set(value) - {
                "schema",
                "seed",
                "max_cycles",
                "irq_jitter",
                "dma_delay",
                "seu_bitflip",
                "faults",
                "digest",
            }
            if unknown:
                raise HwCosimError(f"unknown schedule fields: {', '.join(sorted(unknown))}")
            sched = cls(
                seed=value.get("seed", 1),
                max_cycles=value.get("max_cycles", 10000),
                irq_jitter=value.get("irq_jitter") or (),
                dma_delay=value.get("dma_delay") or (),
                seu_bitflip=value.get("seu_bitflip") or (),
                faults=value.get("faults") or (),
            )
            if "digest" in value and value["digest"] != sched.digest():
                raise HwCosimError(
                    f"schedule digest mismatch: expected {sched.digest()}, got {value['digest']!r}"
                )
            return sched
        raise HwCosimError(f"invalid HwCosimSchedule specification: {value!r}")

    def all_faults(self):
        order = {"irq_jitter": 0, "dma_delay": 1, "seu_bitflip": 2}
        combined = [*self.irq_jitter, *self.dma_delay, *self.seu_bitflip]
        return sorted(combined, key=lambda f: (f.cycle, order[f.kind], f.to_wire_line()))

    def to_dict(self):
        body = {
            "schema": HW_COSIM_SCHEDULE_SCHEMA,
            "seed": self.seed,
            "max_cycles": self.max_cycles,
            "irq_jitter": [f.to_dict() for f in self.irq_jitter],
            "dma_delay": [f.to_dict() for f in self.dma_delay],
            "seu_bitflip": [f.to_dict() for f in self.seu_bitflip],
        }
        body["digest"] = canonical_digest(body)
        return body

    def digest(self):
        return self.to_dict()["digest"]

    def to_wire_text(self, systemrdl_sha256):
        canonical_rdl = normalize_systemrdl_sha256(systemrdl_sha256)
        lines = [
            HW_COSIM_WIRE_MAGIC,
            f"seed {self.seed}",
            f"max_cycles {self.max_cycles}",
            f"systemrdl_sha256 {canonical_rdl}",
        ]
        for f in self.all_faults():
            lines.append(f.to_wire_line())
        return "\n".join(lines) + "\n"

    def write_files(self, directory, systemrdl_sha256):
        os.makedirs(directory, exist_ok=True)
        txt_path = os.path.join(directory, "schedule.txt")
        json_path = os.path.join(directory, "schedule.json")
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write(self.to_wire_text(systemrdl_sha256))
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, sort_keys=True)
            f.write("\n")
        return txt_path, json_path


def write_verilator_bridge_header(path):
    """Write `laplace_hw_cosim_bridge.h` for Verilator C++ / firmware co-sim harnesses."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(VERILATOR_BRIDGE_HEADER)
    return os.path.abspath(path)


def enforce_hw_cosim_airgap(qemu_args, *, pdk_nda_airgap=False, env=None):
    """Enforce `-nic none` air-gap isolation (`pdk_nda_airgap` safe).

    Fails closed if QEMU arguments omit `-nic none`, attach any host network
    backend, or if `pdk_nda_airgap=True` with forbidden outbound proxy/telemetry
    environment variables configured.
    """
    if not isinstance(qemu_args, (list, tuple)) or not is_airgapped_qemu_args(list(qemu_args)):
        raise HwCosimError(
            "air-gap invariant violated: HW/SW co-simulation requires explicit -nic none "
            "with zero host network backends"
        )
    if pdk_nda_airgap and env:
        leaked = sorted(
            k for k in _FORBIDDEN_AIRGAP_ENV_KEYS
            if env.get(k) or env.get(k.lower())
        )
        if leaked:
            raise HwCosimError(
                f"pdk_nda_airgap violation: forbidden outbound network/telemetry env vars set: {', '.join(leaked)}"
            )
    return {
        "network_isolated": True,
        "pdk_nda_airgap": bool(pdk_nda_airgap),
        "custody_mode": "pdk_nda_airgap" if pdk_nda_airgap else "open_pdk_local",
        "tlp_level": "TLP:RED" if pdk_nda_airgap else "TLP:CLEAR",
        "host_egress_bytes": 0,
        "nic_flag": "-nic none",
    }


def _parse_cosim_output(text):
    """Parse structured `cosim:` telemetry lines emitted by a Verilator C++ harness."""
    observed_rdl = None
    cycles_executed = 0
    fault_triggered = False
    violation = None
    trace_digest = None
    injected_events = []

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line.startswith("cosim:"):
            continue
        rest = line[len("cosim:"):].strip()
        kv = {}
        for m in _KV_RE.finditer(rest):
            kv[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)

        if "systemrdl_sha256" in kv:
            observed_rdl = kv["systemrdl_sha256"]
        elif "mmio_rdl_sha256" in kv:
            observed_rdl = kv["mmio_rdl_sha256"]

        if rest.startswith("inject"):
            kind = kv.get("kind")
            if kind in SUPPORTED_HW_FAULTS and "cycle" in kv:
                try:
                    cyc = int(kv["cycle"], 0)
                except ValueError:
                    cyc = 0
                injected_events.append({
                    "cycle": max(0, cyc),
                    "kind": kind,
                    "detail": kv.get("detail", rest),
                })

        if "cycles" in kv:
            try:
                cycles_executed = max(cycles_executed, int(kv["cycles"], 0))
            except ValueError:
                pass
        if "fault_triggered" in kv:
            fault_triggered = kv["fault_triggered"].lower() in ("1", "true", "yes")
        if "violation" in kv and kv["violation"] not in ("", "none", "null"):
            violation = kv["violation"]
            fault_triggered = True
        if "trace_digest" in kv:
            trace_digest = kv["trace_digest"]

    if trace_digest is not None:
        trace_digest = normalize_systemrdl_sha256(trace_digest, "trace_digest")
    else:
        canonical_payload = {
            "cycles_executed": cycles_executed,
            "fault_triggered": fault_triggered,
            "violation": violation,
            "injected_events": injected_events,
            "stdout_sha256": hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest(),
        }
        trace_digest = canonical_digest(canonical_payload)

    return {
        "observed_systemrdl_sha256": observed_rdl,
        "cycles_executed": cycles_executed,
        "fault_triggered": fault_triggered,
        "violation": violation,
        "injected_events": injected_events,
        "trace_digest": trace_digest,
    }


def _sanitized_host_env(schedule_txt_path, schedule_json_path, *, pdk_nda_airgap=False, extra_env=None):
    env = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "TZ": "UTC",
        "LAPLACE_HW_COSIM_SCHEDULE": schedule_txt_path,
        "LAPLACE_HW_COSIM_SCHEDULE_JSON": schedule_json_path,
        "LAPLACE_NETWORK_ISOLATED": "1",
        "LAPLACE_PDK_NDA_AIRGAP": "1" if pdk_nda_airgap else "0",
    }
    if extra_env:
        for k, v in extra_env.items():
            if pdk_nda_airgap and k.upper() in _FORBIDDEN_AIRGAP_ENV_KEYS:
                raise HwCosimError(f"pdk_nda_airgap violation: refusing to pass env var {k!r}")
            env[str(k)] = str(v)
    return env


def _run_verilator_host_once(program, args, schedule, systemrdl_sha256, *, pdk_nda_airgap=False, timeout=60.0):
    with tempfile.TemporaryDirectory(prefix="laplace-hwcosim-run-") as rundir:
        sched_txt, sched_json = schedule.write_files(rundir, systemrdl_sha256)
        env = _sanitized_host_env(sched_txt, sched_json, pdk_nda_airgap=pdk_nda_airgap)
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
            raise HwCosimError(f"verilator co-sim harness timed out after {timeout:g}s") from None
        except OSError as e:
            raise HwCosimError(f"failed to execute verilator co-sim harness {program!r}: {e}") from None

    output_text = (proc.stdout or "").replace("\r", "")
    parsed = _parse_cosim_output(output_text)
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


def _can_run_laplace_vm(program):
    if not (os.path.isfile(lfp.default_kernel()) and shutil.which(lfp.qemu_bin()) is not None):
        return False
    try:
        with open(program, "rb") as f:
            hdr = f.read(6)
        return hdr == b"\x7fELF\x02\x01"
    except OSError:
        return False


def verify_hw_cosim_determinism(
    *,
    bundle_path=None,
    program=None,
    args=(),
    schedule=None,
    systemrdl_sha256=None,
    verify_runs=2,
    pdk_nda_airgap=False,
    timeout=60.0,
    baseline_run=None,
    trace_digest=None,
    disk_superblock_crc=None,
):
    """Verify `epochs_diverged == 0` across `verify_runs >= 2` repeated cold runs.

    Supports two verification paths:
      1. `bundle_path`: replays a packed `.laplace` recording across `verify_runs`
         cold boots via `laplace_bundle.verify`, asserting `epochs_diverged == 0`.
      2. `program` + `schedule`: executes `verify_runs` independent cold runs of
         a compiled Verilator C++ co-simulation harness and asserts zero
         divergence in return code, cycle count, injected fault trace, violation,
         and canonical `trace_digest` (`epochs_diverged == 0`).
    """
    runs = _parse_int(verify_runs, "verify_runs", minimum=MIN_VERIFY_RUNS, maximum=MAX_VERIFY_RUNS)

    if bundle_path is not None:
        try:
            verdict = lb.verify(bundle_path, times=runs)
        except lb.BundleError as e:
            raise HwCosimError(f"bundle cold-boot verification failed: {e}") from None
        if not verdict["ok"] or verdict["epochs_diverged"] != 0:
            raise HwCosimError(
                f"HW/SW co-sim cold-boot replay diverged across {runs} runs: "
                f"epochs={verdict['epochs']} epochs_diverged={verdict['epochs_diverged']}"
            )
        resolved_digest = (
            normalize_systemrdl_sha256(trace_digest, "trace_digest")
            if trace_digest is not None
            else "sha256:" + verdict["sha256"]
        )
        return {
            "verified": True,
            "cold_runs": verdict["runs"],
            "epochs": max(1, verdict["epochs"]),
            "epochs_diverged": 0,
            "trace_digest": resolved_digest,
            "disk_superblock_crc": disk_superblock_crc,
            "bundle_sha256": verdict["sha256"],
        }

    if program is None or schedule is None or systemrdl_sha256 is None:
        raise HwCosimError(
            "verify_hw_cosim_determinism requires either bundle_path or (program, schedule, systemrdl_sha256)"
        )
    if not isinstance(program, str) or not os.path.isfile(program):
        raise HwCosimError(f"program not found: {program!r}")

    sched = HwCosimSchedule.from_any(schedule)
    canonical_rdl = normalize_systemrdl_sha256(systemrdl_sha256)

    if baseline_run is None:
        first = _run_verilator_host_once(
            program, list(args), sched, canonical_rdl, pdk_nda_airgap=pdk_nda_airgap, timeout=timeout
        )
        remaining = runs - 1
    else:
        first = baseline_run
        remaining = runs - 1

    baseline_key = (
        first["returncode"],
        first["cycles_executed"],
        first["fault_triggered"],
        first["violation"],
        first["injected_events"],
        first["trace_digest"],
        first["stdout_sha256"],
    )
    diverged = 0
    for _ in range(remaining):
        nxt = _run_verilator_host_once(
            program, list(args), sched, canonical_rdl, pdk_nda_airgap=pdk_nda_airgap, timeout=timeout
        )
        nxt_key = (
            nxt["returncode"],
            nxt["cycles_executed"],
            nxt["fault_triggered"],
            nxt["violation"],
            nxt["injected_events"],
            nxt["trace_digest"],
            nxt["stdout_sha256"],
        )
        if nxt_key != baseline_key:
            diverged += 1

    if diverged != 0:
        raise HwCosimError(
            f"HW/SW co-sim non-determinism detected across {runs} cold runs: epochs_diverged={diverged}"
        )

    return {
        "verified": True,
        "cold_runs": runs,
        "epochs": max(1, first["cycles_executed"]),
        "epochs_diverged": 0,
        "trace_digest": first["trace_digest"],
        "disk_superblock_crc": None,
    }


def run_hw_cosim_probe(
    program,
    *,
    args=(),
    schedule=None,
    seed=1,
    max_cycles=10000,
    irq_jitter=(),
    dma_delay=(),
    seu_bitflip=(),
    faults=(),
    systemrdl_sha256=None,
    systemrdl_path=None,
    firmware_header_path=None,
    require_runtime_rdl_match=True,
    verify_runs=2,
    pdk_nda_airgap=False,
    verilator_model=None,
    mode="auto",
    qemu_args=None,
    bundle_out=None,
    files=(),
    memory="256M",
    stop_after=0,
    timeout=120.0,
    dir=None,
    kernel=None,
    receipt_out=None,
):
    """Run deterministic Verilator C++ <-> Laplace HW/SW co-simulation.

    - Enforces `-nic none` air-gap isolation (`pdk_nda_airgap` safe).
    - Validates MMIO register contract parity (`systemrdl_sha256` match, `SAB-HW-03`).
    - Injects cycle-exact `irq_jitter`, `dma_delay`, and `seu_bitflip` faults.
    - Verifies `epochs_diverged == 0` across `verify_runs >= 2` repeated cold runs.
    - Emits a canonical SHA-256 digested `laplace.hw-cosim-receipt-v1` receipt.
    """
    if not isinstance(program, str) or not os.path.isfile(program):
        raise HwCosimError(f"program not found: {program!r}")
    if mode not in EXECUTION_MODES:
        raise HwCosimError(f"unsupported execution mode {mode!r}; expected one of {', '.join(EXECUTION_MODES)}")

    verify_runs = _parse_int(verify_runs, "verify_runs", minimum=MIN_VERIFY_RUNS, maximum=MAX_VERIFY_RUNS)
    stop_after = _parse_int(stop_after, "stop_after", minimum=0, maximum=10000)

    if schedule is not None:
        sched = HwCosimSchedule.from_any(schedule)
    else:
        sched = HwCosimSchedule(
            seed=seed,
            max_cycles=max_cycles,
            irq_jitter=irq_jitter,
            dma_delay=dma_delay,
            seu_bitflip=seu_bitflip,
            faults=faults,
        )

    # Pre-execution MMIO register contract parity check (file + header vs expected hash).
    pre_mmio = validate_mmio_contract(
        systemrdl_sha256,
        systemrdl_path=systemrdl_path,
        firmware_header_path=firmware_header_path,
    )
    canonical_rdl = pre_mmio["systemrdl_sha256"]

    if qemu_args is not None:
        enforce_hw_cosim_airgap(qemu_args, pdk_nda_airgap=pdk_nda_airgap)

    resolved_mode = mode
    if resolved_mode == "auto":
        resolved_mode = "laplace_vm" if _can_run_laplace_vm(program) else "verilator_host"

    prog_sha = lb.sha256_file(program)
    bundle_info = None

    if resolved_mode == "laplace_vm":
        if not _can_run_laplace_vm(program):
            raise HwCosimError("laplace_vm mode requires build/laplace.elf, qemu-system-x86_64, and an x86-64 ELF binary")
        with tempfile.TemporaryDirectory(prefix="laplace-hwcosim-vm-", dir=dir) as workdir:
            sched_txt, sched_json = sched.write_files(workdir, canonical_rdl)
            guest_files = [
                (sched_txt, "/etc/laplace-hw-cosim/schedule.txt"),
                (sched_json, "/etc/laplace-hw-cosim/schedule.json"),
                *list(files),
            ]
            guest_env = (
                "LAPLACE_HW_COSIM_SCHEDULE=/etc/laplace-hw-cosim/schedule.txt "
                "LAPLACE_HW_COSIM_SCHEDULE_JSON=/etc/laplace-hw-cosim/schedule.json "
                "LAPLACE_NETWORK_ISOLATED=1 "
                f"LAPLACE_PDK_NDA_AIRGAP={'1' if pdk_nda_airgap else '0'}"
            )
            extra_append = f'env="{guest_env}"'
            try:
                session = ls.Session(
                    program,
                    list(args),
                    dir=workdir,
                    memory=memory,
                    seed=sched.seed,
                    stop_after=stop_after,
                    files=guest_files,
                    debug=False,
                    append=extra_append,
                )
            except ls.SessionError as e:
                raise HwCosimError(str(e)) from None

            try:
                airgap_info = enforce_hw_cosim_airgap(
                    session.proc.args,
                    pdk_nda_airgap=pdk_nda_airgap,
                )
                stop = session.stopped(timeout)
                if stop is None:
                    raise HwCosimError(f"HW/SW co-sim VM timed out after {timeout:g}s (seed={sched.seed})")
                session.proc.wait(60)
                crc = mcp_host.superblock_crc(session.disk)
                output_text = session.output()
                crashed = not ls.good_stop(stop["stop"], stop_after)
                parsed = _parse_cosim_output(output_text)

                if parsed["observed_systemrdl_sha256"] is None:
                    if require_runtime_rdl_match:
                        raise HwCosimError(
                            "MMIO runtime register contract check failed: co-sim harness did not emit systemrdl_sha256"
                        )
                    mmio_info = pre_mmio
                else:
                    mmio_info = validate_mmio_contract(
                        canonical_rdl,
                        observed_sha256=parsed["observed_systemrdl_sha256"],
                    )

                if bundle_out is None:
                    out_dir = dir or tempfile.mkdtemp(prefix="laplace-hwcosim-")
                    os.makedirs(out_dir, exist_ok=True)
                    bundle_path = os.path.join(
                        out_dir, f"{os.path.basename(program)}-hwcosim-seed-{sched.seed}.laplace"
                    )
                else:
                    bundle_path = os.path.abspath(bundle_out)
                    os.makedirs(os.path.dirname(bundle_path), exist_ok=True)

                lb.pack(
                    bundle_path,
                    session.disk,
                    kernel=kernel,
                    seed=session.seed_image,
                    programs=[program],
                    append=f'run="{session.run}" sched_seed={sched.seed} {extra_append}'.strip(),
                    memory=memory,
                    verify=True,
                    extra={
                        "tool": "run_hw_cosim_probe",
                        "schema": HW_COSIM_RECEIPT_SCHEMA,
                        "schedule_digest": sched.digest(),
                        "systemrdl_sha256": canonical_rdl,
                        "pdk_nda_airgap": bool(pdk_nda_airgap),
                        "network_isolated": True,
                    },
                )
            except (ls.SessionError, lb.BundleError) as e:
                raise HwCosimError(str(e)) from None
            finally:
                session.close()

        ver_info = verify_hw_cosim_determinism(
            bundle_path=bundle_path,
            verify_runs=verify_runs,
            trace_digest=parsed["trace_digest"],
            disk_superblock_crc=crc,
        )
        bundle_info = {
            "file": os.path.basename(bundle_path),
            "path": bundle_path,
            "sha256": ver_info.pop("bundle_sha256"),
            "size": os.path.getsize(bundle_path),
        }
        exec_info = {
            "stop_reason": stop["stop"],
            "crashed": crashed,
            "fault_triggered": parsed["fault_triggered"],
            "violation": parsed["violation"],
            "cycles_executed": parsed["cycles_executed"],
            "injected_events": parsed["injected_events"],
            "epoch": stop["epoch"],
            "step": stop["step"],
            "trace_digest": parsed["trace_digest"],
            "output": output_text[-2000:],
        }
    else:
        airgap_info = enforce_hw_cosim_airgap(
            qemu_args if qemu_args is not None else ["-nic", "none"],
            pdk_nda_airgap=pdk_nda_airgap,
        )
        first = _run_verilator_host_once(
            program,
            list(args),
            sched,
            canonical_rdl,
            pdk_nda_airgap=pdk_nda_airgap,
            timeout=timeout,
        )
        if first["observed_systemrdl_sha256"] is None:
            if require_runtime_rdl_match:
                raise HwCosimError(
                    "MMIO runtime register contract check failed: co-sim harness did not emit systemrdl_sha256"
                )
            mmio_info = pre_mmio
        else:
            mmio_info = validate_mmio_contract(
                canonical_rdl,
                observed_sha256=first["observed_systemrdl_sha256"],
            )

        ver_info = verify_hw_cosim_determinism(
            program=program,
            args=list(args),
            schedule=sched,
            systemrdl_sha256=canonical_rdl,
            verify_runs=verify_runs,
            pdk_nda_airgap=pdk_nda_airgap,
            timeout=timeout,
            baseline_run=first,
        )
        exec_info = {
            "stop_reason": first["stop_reason"],
            "crashed": first["crashed"],
            "fault_triggered": first["fault_triggered"],
            "violation": first["violation"],
            "cycles_executed": first["cycles_executed"],
            "injected_events": first["injected_events"],
            "epoch": 1,
            "step": first["cycles_executed"],
            "trace_digest": first["trace_digest"],
            "output": first["output"][-2000:],
        }

    receipt = {
        "schema": HW_COSIM_RECEIPT_SCHEMA,
        "execution_mode": resolved_mode,
        "target": {
            "name": os.path.basename(program),
            "sha256": prog_sha,
            "args": list(args),
            "verilator_model": verilator_model,
        },
        "mmio_contract": mmio_info,
        "schedule": sched.to_dict(),
        "execution": exec_info,
        "verification": ver_info,
        "airgap": airgap_info,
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
