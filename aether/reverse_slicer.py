"""ADR-0022 Plane 4: Radix Dirty-Word Reverse Watchpoint Index & Sub-2 KiB
`laplace.slice-v1` Causal Slicer (`LAPLACE-305`, `LAPLACE-312`, `SAB-LAPLACE-04`).

  strip_ansi_and_control     strips all ANSI CSI/OSC/DCS/ESC terminal escapes,
                             BiDi overrides, and unsafe control bytes.
  wrap_untrusted_target_code fences sanitized target code/logs inside
                             `<untrusted_target_code sha256="...">...</untrusted_target_code>`.
  DirtyWordEpochIndex        two-level page/register radix index supporting
                             O(log N) binary-search `watch_last_write(addr_or_reg,
                             before_epoch)` across CoW snapshot epochs.
  laplace_trace_inspect      collapses arbitrarily large `laplace.transcript-v1`
                             traces into a strictly `< 2,048` byte `laplace.slice-v1`
                             backward causal cone with `spill_transcript_uri`.

Standard library only.
"""

import hashlib
import json
import os
import re
from bisect import bisect_right
from dataclasses import dataclass, field

from .canary_determinism import SLICE_SCHEMA, TRANSCRIPT_SCHEMA
from .probe import canonical_digest

MAX_SLICE_BYTES = 2047

ALLOWED_HOP_KINDS = (
    "last_memory_write",
    "aliasing_free",
    "missed_barrier",
    "irq_preemption",
    "syscall_fault",
    "dma_mmio_read",
    "x_scramble_divergence",
    "hook_egress",
)

# ANSI CSI, OSC, DCS/PM/APC/SOS, 2-byte ESC sequences, C0/C1 control bytes, and Unicode BiDi overrides
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_DCS_APC_RE = re.compile(r"\x1b[PX^_][^\x1b]*\x1b\\")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ESC_OTHER_RE = re.compile(r"\x1b[@-Z\\-_]")
_C0_C1_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")


class ReverseSlicerError(Exception):
    """Fail-closed exception for Plane 4 reverse watchpoint & slicer errors."""


def strip_ansi_and_control(text: str) -> tuple[str, int]:
    """Strip ANSI CSI/OSC/DCS/ESC terminal-escape prompt-injection bytes, C0/C1
    controls (preserving `\\n` and `\\t`), and Unicode BiDi overrides.

    Returns `(sanitized_text, bytes_removed)`.
    """
    if not isinstance(text, str):
        text = str(text)
    raw_len = len(text.encode("utf-8", errors="replace"))
    cleaned = _OSC_RE.sub("", text)
    cleaned = _DCS_APC_RE.sub("", cleaned)
    cleaned = _CSI_RE.sub("", cleaned)
    cleaned = _ESC_OTHER_RE.sub("", cleaned)
    cleaned = _C0_C1_RE.sub("", cleaned)
    cleaned = _BIDI_RE.sub("", cleaned)
    clean_len = len(cleaned.encode("utf-8", errors="replace"))
    return cleaned, max(0, raw_len - clean_len)


def wrap_untrusted_target_code(text: str, *, max_chars: int | None = None) -> str:
    """Strip unsafe terminal/control sequences and wrap target output inside
    `<untrusted_target_code sha256="...">...</untrusted_target_code>`."""
    cleaned, _ = strip_ansi_and_control(text)
    # Neutralize any embedded closing tag attempt inside untrusted target bytes
    cleaned = cleaned.replace("</untrusted_target_code>", "<\\/untrusted_target_code>")
    if max_chars is not None and len(cleaned) > max_chars:
        cleaned = cleaned[: max(0, max_chars - 3)] + "..."
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
    return f'<untrusted_target_code sha256="{digest}">{cleaned}</untrusted_target_code>'


def _normalize_addr_or_reg(addr_or_reg) -> tuple[str, int | None, int | None]:
    """Normalize an address or register name to `(canonical_key, page_num, page_off)`."""
    if isinstance(addr_or_reg, int) and not isinstance(addr_or_reg, bool):
        if addr_or_reg < 0:
            raise ReverseSlicerError("address must be non-negative")
        key = f"0x{addr_or_reg:x}"
        return key, addr_or_reg >> 12, addr_or_reg & 0xFFF
    if not isinstance(addr_or_reg, str) or not addr_or_reg.strip():
        raise ReverseSlicerError("addr_or_reg must be a non-empty string or non-negative int")
    raw = addr_or_reg.strip()
    if raw.lower().startswith("0x"):
        val = int(raw, 16)
        key = f"0x{val:x}"
        return key, val >> 12, val & 0xFFF
    return raw.lower(), None, None


def _fmt_pc(pc) -> str:
    if isinstance(pc, int) and not isinstance(pc, bool):
        return f"0x{pc:x}"
    s = str(pc or "0x0").strip()
    return s if s else "0x0"


@dataclass(frozen=True)
class DirtyWordWrite:
    epoch: int
    insn: int
    pc: str
    symbol: str
    file_line: str
    addr_or_reg: str
    old_value: str
    new_value: str
    tid: int = 1
    hop_kind: str = "last_memory_write"
    registers: dict = field(default_factory=dict)
    call_stack: tuple = ()
    source_snippet: str = ""

    def sort_key(self) -> tuple[int, int]:
        return (self.epoch, self.insn)

    def to_dict(self) -> dict:
        return {
            "epoch": self.epoch,
            "insn": self.insn,
            "pc": self.pc,
            "symbol": self.symbol,
            "file_line": self.file_line,
            "addr_or_reg": self.addr_or_reg,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "tid": self.tid,
            "hop_kind": self.hop_kind,
            "registers": dict(self.registers),
            "call_stack": list(self.call_stack),
            "source_snippet": self.source_snippet,
        }


class DirtyWordEpochIndex:
    """Radix dirty-word epoch index (`page_num -> offset -> sorted writes`) and
    register write log supporting binary search `watch_last_write` over CoW epochs."""

    def __init__(self):
        # Two-level radix for memory addresses: page_num -> offset -> (keys[], writes[])
        self._page_radix: dict[int, dict[int, tuple[list[tuple[int, int]], list[DirtyWordWrite]]]] = {}
        # Register / named MMIO bucket: name -> (keys[], writes[])
        self._reg_index: dict[str, tuple[list[tuple[int, int]], list[DirtyWordWrite]]] = {}

    def record_write(
        self,
        *,
        epoch: int,
        insn: int,
        pc,
        symbol: str,
        file_line: str = "",
        addr_or_reg,
        old_value: str = "0x0",
        new_value: str = "0x0",
        tid: int = 1,
        hop_kind: str = "last_memory_write",
        registers: dict | None = None,
        call_stack: list[str] | tuple[str, ...] = (),
        source_snippet: str = "",
    ) -> DirtyWordWrite:
        if epoch < 0 or insn < 0:
            raise ReverseSlicerError("epoch and insn must be >= 0")
        key, page_num, page_off = _normalize_addr_or_reg(addr_or_reg)
        hop = hop_kind if hop_kind in ALLOWED_HOP_KINDS else "last_memory_write"
        entry = DirtyWordWrite(
            epoch=int(epoch),
            insn=int(insn),
            pc=_fmt_pc(pc),
            symbol=str(symbol or "<unknown>"),
            file_line=str(file_line or ""),
            addr_or_reg=key,
            old_value=str(old_value),
            new_value=str(new_value),
            tid=int(tid),
            hop_kind=hop,
            registers=dict(registers or {}),
            call_stack=tuple(str(f) for f in call_stack),
            source_snippet=str(source_snippet or ""),
        )
        if page_num is not None and page_off is not None:
            page_bucket = self._page_radix.setdefault(page_num, {})
            keys, writes = page_bucket.setdefault(page_off, ([], []))
        else:
            keys, writes = self._reg_index.setdefault(key, ([], []))

        sk = entry.sort_key()
        pos = bisect_right(keys, sk)
        keys.insert(pos, sk)
        writes.insert(pos, entry)
        return entry

    def _bucket_for(self, addr_or_reg):
        key, page_num, page_off = _normalize_addr_or_reg(addr_or_reg)
        if page_num is not None and page_off is not None:
            page_bucket = self._page_radix.get(page_num)
            if not page_bucket:
                return None
            return page_bucket.get(page_off)
        return self._reg_index.get(key)

    def watch_last_write(
        self,
        addr_or_reg,
        before_epoch: int,
        *,
        before_insn: int | None = None,
    ) -> DirtyWordWrite | None:
        """Resolve the exact corrupting write to `addr_or_reg` strictly at or
        before `(before_epoch, before_insn)` via O(log N) binary search over CoW epochs."""
        if before_epoch < 0:
            raise ReverseSlicerError("before_epoch must be >= 0")
        bucket = self._bucket_for(addr_or_reg)
        if not bucket:
            return None
        keys, writes = bucket
        bound_insn = (1 << 62) if before_insn is None else int(before_insn)
        pos = bisect_right(keys, (int(before_epoch), bound_insn))
        if pos == 0:
            return None
        return writes[pos - 1]

    def writes_in_range(self, addr_or_reg, start_epoch: int, end_epoch: int) -> list[DirtyWordWrite]:
        bucket = self._bucket_for(addr_or_reg)
        if not bucket:
            return []
        keys, writes = bucket
        lo = bisect_right(keys, (int(start_epoch) - 1, 1 << 62))
        hi = bisect_right(keys, (int(end_epoch), 1 << 62))
        return writes[lo:hi]

    def all_writes(self) -> list[DirtyWordWrite]:
        out: list[DirtyWordWrite] = []
        for page_num in sorted(self._page_radix):
            for page_off in sorted(self._page_radix[page_num]):
                out.extend(self._page_radix[page_num][page_off][1])
        for key in sorted(self._reg_index):
            out.extend(self._reg_index[key][1])
        out.sort(key=lambda w: (w.epoch, w.insn, w.addr_or_reg))
        return out

    def merkle_sha256(self) -> str:
        raw = json.dumps(
            [w.to_dict() for w in self.all_writes()],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    @classmethod
    def from_transcript(cls, transcript: dict) -> "DirtyWordEpochIndex":
        idx = cls()
        for rec in transcript.get("dirty_word_writes", ()):
            if not isinstance(rec, dict):
                continue
            idx.record_write(
                epoch=int(rec["epoch"]),
                insn=int(rec.get("insn", 0)),
                pc=rec.get("pc", "0x0"),
                symbol=rec.get("symbol", "<unknown>"),
                file_line=rec.get("file_line", ""),
                addr_or_reg=rec["addr_or_reg"],
                old_value=rec.get("old_value", "0x0"),
                new_value=rec.get("new_value", "0x0"),
                tid=int(rec.get("tid", 1)),
                hop_kind=rec.get("hop_kind", "last_memory_write"),
                registers=rec.get("registers"),
                call_stack=rec.get("call_stack", ()),
                source_snippet=rec.get("source_snippet", ""),
            )
        return idx


def build_transcript_v1(
    transcript_id: str,
    schedule: dict,
    events_log: list[dict],
    dirty_index: DirtyWordEpochIndex,
    *,
    root_snapshot_sha256: str,
    target_sha256: str | None = None,
    trap_site: dict | None = None,
    archive_format: str = "tar.zst",
    metadata: dict | None = None,
) -> dict:
    """Build a canonical `laplace.transcript-v1` document."""
    writes = [w.to_dict() for w in dirty_index.all_writes()]
    max_epoch = 0
    for ev in events_log:
        max_epoch = max(max_epoch, int(ev.get("epoch", 0)))
    for w in writes:
        max_epoch = max(max_epoch, int(w["epoch"]))
    if trap_site:
        max_epoch = max(max_epoch, int(trap_site.get("epoch", 0)))

    doc = {
        "schema": TRANSCRIPT_SCHEMA,
        "transcript_id": str(transcript_id),
        "archive_format": archive_format,
        "root_snapshot_sha256": root_snapshot_sha256,
        "schedule_sha256": canonical_digest(schedule),
        "schedule": schedule,
        "events_log": list(events_log),
        "dirty_word_index_sha256": dirty_index.merkle_sha256(),
        "dirty_word_writes": writes,
        "trap_site": trap_site,
        "epochs_total": max_epoch + 1,
        "spill_uri": None,
    }
    if target_sha256 is not None:
        doc["target_sha256"] = target_sha256
    if metadata is not None:
        doc["metadata"] = dict(metadata)
    doc["digest"] = canonical_digest(doc)
    doc["spill_uri"] = f"artifact://{doc['digest']}"
    return doc


def _serialize_compact(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _clean_field(text: str, max_len: int = 120) -> str:
    cleaned, _ = strip_ansi_and_control(text or "")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(0, max_len - 3)] + "..."
    return cleaned


def laplace_trace_inspect(
    transcript: dict,
    trap_epoch: int,
    *,
    watch_addrs: list | tuple | None = None,
    dirty_index: DirtyWordEpochIndex | None = None,
    spill_dir: str | None = None,
    max_bytes: int = MAX_SLICE_BYTES,
) -> dict:
    """Collapse a potentially large `laplace.transcript-v1` into a strictly
    `< 2,048` byte `laplace.slice-v1` backward causal slice, stripping ANSI/CSI/OSC
    escape bytes and wrapping target code frames in `<untrusted_target_code sha256="...">`."""
    if not isinstance(transcript, dict):
        raise ReverseSlicerError("transcript must be a dict")
    if isinstance(trap_epoch, bool) or not isinstance(trap_epoch, int) or trap_epoch < 0:
        raise ReverseSlicerError("trap_epoch must be a non-negative integer")
    budget = min(int(max_bytes), MAX_SLICE_BYTES)
    if budget < 256:
        raise ReverseSlicerError("max_bytes too small for a valid laplace.slice-v1")

    full_bytes = _serialize_compact(transcript)
    transcript_sha = hashlib.sha256(full_bytes).hexdigest()
    spill_uri = f"artifact://sha256:{transcript_sha}"

    if spill_dir:
        os.makedirs(spill_dir, exist_ok=True)
        spill_path = os.path.join(spill_dir, f"{transcript_sha}.transcript.json")
        with open(spill_path, "wb") as f:
            f.write(full_bytes)

    idx = dirty_index if dirty_index is not None else DirtyWordEpochIndex.from_transcript(transcript)

    raw_trap = transcript.get("trap_site") or {}
    trap_site = {
        "epoch": int(raw_trap.get("epoch", trap_epoch)),
        "pc": _clean_field(_fmt_pc(raw_trap.get("pc", "0x0")), 32),
        "symbol": _clean_field(raw_trap.get("symbol", "<trap>"), 64),
        "file_line": _clean_field(raw_trap.get("file_line", ""), 64),
        "signal_or_assertion": _clean_field(
            raw_trap.get("signal_or_assertion", "SIGSEGV"), 64
        ),
    }

    # Build backward causal hops (newest -> oldest) from watch_last_write + events_log
    hops: list[dict] = []
    seen_keys: set[tuple] = set()

    target_addrs = list(watch_addrs or ())
    if not target_addrs:
        # Derive watched addresses/regs from most recent dirty writes at or before trap_epoch
        recent = [w for w in idx.all_writes() if w.epoch <= trap_epoch]
        for w in reversed(recent):
            if w.addr_or_reg not in target_addrs:
                target_addrs.append(w.addr_or_reg)
            if len(target_addrs) >= 4:
                break

    for addr in target_addrs:
        hit = idx.watch_last_write(addr, before_epoch=trap_epoch)
        if hit is None:
            continue
        dedup = (hit.epoch, hit.pc, hit.addr_or_reg)
        if dedup in seen_keys:
            continue
        seen_keys.add(dedup)
        hop = {
            "hop_kind": hit.hop_kind if hit.hop_kind in ALLOWED_HOP_KINDS else "last_memory_write",
            "epoch": hit.epoch,
            "pc": _clean_field(hit.pc, 32),
            "symbol": _clean_field(hit.symbol, 48),
            "file_line": _clean_field(hit.file_line, 48),
            "addr_or_reg": _clean_field(hit.addr_or_reg, 32),
            "detail": _clean_field(f"{hit.old_value}->{hit.new_value}", 64),
        }
        if hit.source_snippet:
            hop["code_fence"] = wrap_untrusted_target_code(hit.source_snippet, max_chars=96)
        hops.append(hop)

    # Supplement with causal events (missed_barrier, syscall_fault, irq_preemption, hook_egress, etc.)
    for ev in reversed(transcript.get("events_log", ())):
        if not isinstance(ev, dict):
            continue
        ev_epoch = int(ev.get("epoch", 0))
        if ev_epoch > trap_epoch:
            continue
        kind = str(ev.get("kind", ""))
        hop_kind = kind if kind in ALLOWED_HOP_KINDS else None
        if hop_kind is None:
            if "barrier" in kind or "power_cut" in kind:
                hop_kind = "missed_barrier"
            elif "irq" in kind:
                hop_kind = "irq_preemption"
            elif "syscall" in kind or "fault" in kind:
                hop_kind = "syscall_fault"
            elif "dma" in kind or "mmio" in kind:
                hop_kind = "dma_mmio_read"
            elif "hook" in kind or "egress" in kind:
                hop_kind = "hook_egress"
            else:
                continue
        addr_or_reg = _clean_field(str(ev.get("addr_or_reg") or ev.get("syscall") or kind), 32)
        pc = _clean_field(_fmt_pc(ev.get("pc", "0x0")), 32)
        dedup = (ev_epoch, pc, addr_or_reg)
        if dedup in seen_keys:
            continue
        seen_keys.add(dedup)
        hop = {
            "hop_kind": hop_kind,
            "epoch": ev_epoch,
            "pc": pc,
            "symbol": _clean_field(str(ev.get("symbol") or kind), 48),
            "file_line": _clean_field(str(ev.get("file_line") or ""), 48),
            "addr_or_reg": addr_or_reg,
            "detail": _clean_field(str(ev.get("detail") or kind), 80),
        }
        if ev.get("code_snippet"):
            hop["code_fence"] = wrap_untrusted_target_code(str(ev["code_snippet"]), max_chars=96)
        hops.append(hop)
        if len(hops) >= 8:
            break

    hops.sort(key=lambda h: h["epoch"], reverse=True)

    truncated = False

    def _assemble(chain, is_trunc):
        doc = {
            "schema": SLICE_SCHEMA,
            "trap_site": trap_site,
            "causal_chain": chain,
            "spill_transcript_uri": spill_uri,
            "sanitized": True,
            "truncated": is_trunc,
            "byte_length": 1,
        }
        # Stabilize byte_length to exact serialized UTF-8 byte length (including digest)
        doc["digest"] = canonical_digest(doc)
        for _ in range(4):
            cur = len(_serialize_compact(doc))
            if doc["byte_length"] == cur:
                break
            doc["byte_length"] = cur
            doc["digest"] = canonical_digest(doc)
        return doc

    # Phase 1: shrink code_fence payloads if over budget
    working_hops = [dict(h) for h in hops]
    slice_doc = _assemble(working_hops, truncated)
    if slice_doc["byte_length"] > budget:
        truncated = True
        for snippet_cap in (64, 32):
            for h in working_hops:
                if "code_fence" in h:
                    # Extract body and re-fence shorter
                    m = re.match(r'^<untrusted_target_code sha256="[0-9a-f]{64}">([\s\S]*)</untrusted_target_code>$', h["code_fence"])
                    if m:
                        h["code_fence"] = wrap_untrusted_target_code(m.group(1), max_chars=snippet_cap)
            slice_doc = _assemble(working_hops, truncated)
            if slice_doc["byte_length"] <= budget:
                break

    # Phase 2: trim oldest hops while keeping newest primary causal hops
    while slice_doc["byte_length"] > budget and len(working_hops) > 1:
        truncated = True
        working_hops.pop()
        slice_doc = _assemble(working_hops, truncated)

    # Phase 3: drop code_fence on last remaining hop only if still above budget
    if slice_doc["byte_length"] > budget and working_hops:
        truncated = True
        working_hops[0].pop("code_fence", None)
        slice_doc = _assemble(working_hops, truncated)

    if slice_doc["byte_length"] >= 2048:
        raise ReverseSlicerError(
            f"laplace.slice-v1 exceeded strict 2048-byte ceiling ({slice_doc['byte_length']} bytes)"
        )

    return slice_doc
