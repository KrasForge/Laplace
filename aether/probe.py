"""ADR-0015 BASANOS-244: trace inspection and deterministic fault/schedule probing.

  laplace_trace_inspect   wraps backward memory watchpoints (`watch_last_write`)
                          and `import_logos_counterexample` to map crash addresses
                          and model counterexamples back to the writing
                          instruction, epoch, and fault schedule.
  fault_schedule_probe    runs a program under a deterministic thread-yield
                          schedule (`schedule_seed`) and deterministic syscall/IO
                          fault injection (`EINTR`, `partial_read`,
                          `dropped_fsync`), packing and cold-boot verifying a
                          `.laplace` proof bundle (`epochs_diverged == 0`).

Standard library only.
"""

import hashlib
import json
import os
import re
import tempfile

import laplace_bundle as lb
import laplace_mcp_host as mcp_host
import laplace_session as ls

from . import logos, sandbox, transcript

TRACE_INSPECT_SCHEMA = "laplace.trace-inspect-v1"
FAULT_PROBE_SCHEMA = "laplace.fault-probe-receipt-v1"

SUPPORTED_FAULTS = ("EINTR", "partial_read", "dropped_fsync")
WATCH_LENGTHS = (1, 2, 4, 8)

SYSCALL_NUMBERS = {
    "read": 0,
    "write": 1,
    "open": 2,
    "close": 3,
    "poll": 7,
    "pread64": 17,
    "pwrite64": 18,
    "readv": 19,
    "writev": 20,
    "select": 23,
    "nanosleep": 35,
    "socket": 41,
    "connect": 42,
    "accept": 43,
    "sendto": 44,
    "recvfrom": 45,
    "sendmsg": 46,
    "recvmsg": 47,
    "wait4": 61,
    "fsync": 74,
    "fdatasync": 75,
    "futex": 202,
    "clock_nanosleep": 230,
    "openat": 257,
}
SYSCALL_NAMES = {v: k for k, v in SYSCALL_NUMBERS.items()}


class ProbeError(Exception):
    pass


def is_airgapped_qemu_args(args, require_unplugged_e1000=False):
    """True iff QEMU argv explicitly disables the default NIC (`-nic none`) and
    attaches no host network backend (`LAPLACE-302`)."""
    args = [a for a in args if a != ""]
    has_nic_none = False
    has_unplugged_e1000 = False
    i = 0
    while i < len(args):
        flag = args[i]
        if flag == "-nic":
            if i + 1 >= len(args) or args[i + 1] != "none":
                return False
            has_nic_none = True
            i += 2
            continue
        if flag.startswith("-nic="):
            if flag != "-nic=none":
                return False
            has_nic_none = True
            i += 1
            continue
        if flag in ("-net", "-netdev") or flag.startswith(("-net=", "-netdev=")):
            return False
        if flag == "-device" and i + 1 < len(args):
            dev = args[i + 1]
            if any(tok in dev for tok in ("netdev=", "vlan=", "hostfwd=")):
                return False
            if dev == "e1000":
                has_unplugged_e1000 = True
            i += 2
            continue
        if flag.startswith("-device="):
            dev = flag.split("=", 1)[1]
            if any(tok in dev for tok in ("netdev=", "vlan=", "hostfwd=")):
                return False
            if dev == "e1000":
                has_unplugged_e1000 = True
        i += 1
    if not has_nic_none:
        return False
    return not (require_unplugged_e1000 and not has_unplugged_e1000)


def canonical_digest(body):
    data = {k: v for k, v in body.items() if k != "digest"}
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _parse_int(value, name, minimum=0, maximum=(1 << 64) - 1):
    if isinstance(value, bool):
        raise ProbeError(f"{name}: integer required")
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError:
            raise ProbeError(f"{name}: invalid integer {value!r}") from None
    if not isinstance(value, int) or not (minimum <= value <= maximum):
        raise ProbeError(f"{name}: must be an integer in [{minimum}, {maximum}]")
    return value


class FaultSpec:
    """One deterministic syscall/IO fault injection rule (`EINTR`,
    `partial_read`, or `dropped_fsync`)."""

    def __init__(self, kind, nth=1, syscall=None, nr=None, max_bytes=None, errno=None):
        if kind not in SUPPORTED_FAULTS:
            raise ProbeError(f"unsupported fault kind {kind!r}; expected one of {', '.join(SUPPORTED_FAULTS)}")
        self.kind = kind
        self.nth = _parse_int(nth, "nth", minimum=1, maximum=1000000)
        self.syscall = None
        self.nr = None
        self.max_bytes = None
        self.errno = None

        if kind == "EINTR":
            if nr is not None:
                self.nr = _parse_int(nr, "nr", minimum=0, maximum=511)
                self.syscall = SYSCALL_NAMES.get(self.nr)
            else:
                name = "read" if syscall is None else str(syscall)
                if name in SYSCALL_NUMBERS:
                    self.syscall = name
                    self.nr = SYSCALL_NUMBERS[name]
                else:
                    self.nr = _parse_int(name, "syscall", minimum=0, maximum=511)
                    self.syscall = SYSCALL_NAMES.get(self.nr)
            self.errno = 4
        elif kind == "partial_read":
            self.syscall = "read"
            self.nr = SYSCALL_NUMBERS["read"]
            self.max_bytes = _parse_int(1 if max_bytes is None else max_bytes, "max_bytes", minimum=1, maximum=1 << 20)
        elif kind == "dropped_fsync":
            self.syscall = "fsync"
            self.nr = SYSCALL_NUMBERS["fsync"]
            self.errno = _parse_int(0 if errno is None else errno, "errno", minimum=0, maximum=255)

    @classmethod
    def from_any(cls, spec):
        if isinstance(spec, cls):
            return spec
        if isinstance(spec, dict):
            unknown = set(spec) - {"kind", "nth", "syscall", "nr", "max_bytes", "errno"}
            if unknown:
                raise ProbeError(f"unknown fault fields: {', '.join(sorted(unknown))}")
            return cls(
                kind=spec.get("kind"),
                nth=spec.get("nth", 1),
                syscall=spec.get("syscall"),
                nr=spec.get("nr"),
                max_bytes=spec.get("max_bytes"),
                errno=spec.get("errno"),
            )
        if isinstance(spec, str):
            text = spec.strip()
            if text in SUPPORTED_FAULTS:
                return cls(text)
            parts = text.split(":")
            head = parts[0].lower()
            if head == "eintr" and len(parts) == 3:
                return cls("EINTR", syscall=parts[1], nth=parts[2])
            if head == "partial_read" and len(parts) == 3:
                return cls("partial_read", nth=parts[1], max_bytes=parts[2])
            if head == "dropped_fsync" and len(parts) in (2, 3):
                return cls("dropped_fsync", nth=parts[1], errno=parts[2] if len(parts) == 3 else 0)
        raise ProbeError(f"invalid fault spec: {spec!r}")

    def to_kernel_arg(self):
        if self.kind == "EINTR":
            return f"io_fault=eintr:{self.nr}:{self.nth}"
        if self.kind == "partial_read":
            return f"io_fault=partial_read:{self.nth}:{self.max_bytes}"
        return f"io_fault=dropped_fsync:{self.nth}:{self.errno}"

    def to_dict(self):
        return {
            "kind": self.kind,
            "nth": self.nth,
            "syscall": self.syscall,
            "nr": self.nr,
            "max_bytes": self.max_bytes,
            "errno": self.errno,
        }


def parse_where(text):
    """Parse the kernel MCP `where` / `watch_last_write` position line."""
    line = (text or "").splitlines()[0] if text else ""
    fields = {k: int(v, 0) for k, v in re.findall(r"\b(epoch|offset|step|insn|pid|rip)=(0x[0-9a-fA-F]+|\d+)", line)}
    stop = re.search(r"\bstop=(.*?)(?: \(end of the recording\))?$", line)
    step = fields.get("offset", fields.get("step"))
    rip = fields.get("rip")
    return {
        "pid": fields.get("pid"),
        "epoch": fields.get("epoch"),
        "step": step,
        "insn": fields.get("insn"),
        "rip": f"{rip:#x}" if rip is not None else None,
        "stop_reason": stop.group(1) if stop else None,
    }


def _inspect_watch(host, addr_int, pid, length, include_backtrace, include_registers):
    crash_where = parse_where(host.ask_kernel("where"))
    target_pid = pid if pid is not None else crash_where["pid"]
    if target_pid is None:
        raise ProbeError("could not determine current pid from machine state")

    val_crash = None
    try:
        val_crash = host.ask_kernel("read_memory", pid=target_pid, addr=addr_int, len=length)
    except mcp_host.ToolError:
        val_crash = None

    raw_watch = host.ask_kernel("watch_last_write", pid=target_pid, addr=addr_int, len=length)
    unchanged = "unchanged within the retained window" in raw_watch or "no write found" in raw_watch
    found = ("last write at" in raw_watch) and not unchanged

    landed = parse_where(raw_watch)
    try:
        now_where = parse_where(host.ask_kernel("where"))
    except mcp_host.ToolError:
        now_where = landed
    for key in ("pid", "epoch", "step", "insn", "rip"):
        if landed.get(key) is None:
            landed[key] = now_where.get(key)

    writing_pid = landed["pid"] if landed["pid"] is not None else target_pid
    val_write = None
    try:
        val_write = host.ask_kernel("read_memory", pid=writing_pid, addr=addr_int, len=length)
    except mcp_host.ToolError:
        val_write = None

    regs_hash = None
    if include_registers:
        try:
            regs = host.ask_kernel("get_registers", pid=writing_pid)
            regs_hash = hashlib.sha256(regs.encode()).hexdigest()
        except mcp_host.ToolError:
            regs_hash = None

    backtrace = None
    if include_backtrace and getattr(host, "gdb_port", None):
        try:
            backtrace = host.tool_inspect_backtrace({"pid": writing_pid, "frames": 8})
        except mcp_host.ToolError:
            backtrace = None

    watch = {
        "pid": target_pid,
        "addr": f"{addr_int:#x}",
        "len": length,
        "found": found,
        "writing_pid": writing_pid if found else None,
        "writing_epoch": landed["epoch"] if found else None,
        "writing_step": landed["step"] if found else None,
        "writing_insn": landed["insn"] if found else None,
        "writing_rip": landed["rip"] if found else None,
        "value_at_crash": val_crash,
        "value_at_write": val_write,
        "registers_sha256": regs_hash,
        "backtrace": backtrace,
        "raw_response": raw_watch,
    }
    return crash_where, watch


def _inspect_logos(path, seed, run, replay_logos, out_dir):
    try:
        ce = logos.load(path)
        scn, t = logos.as_transcript(ce, seed=seed, commands=run)
    except (sandbox.SimError, OSError, ValueError) as e:
        raise ProbeError(str(e)) from None

    replayed_violation = None
    if replay_logos:
        try:
            r, _ = transcript.replay(t, scn, seeds=0)
            if r.violation:
                t["violation"] = r.violation
                t["digest"] = transcript.digest(t)
                replayed_violation = r.violation
        except (sandbox.SimError, OSError, ValueError) as e:
            raise ProbeError(str(e)) from None

    t_path = None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        t_path = os.path.join(out_dir, f"{ce['model']}-{ce['property']}.transcript.json")
        transcript.save(t, t_path)

    return {
        "model": ce["model"],
        "property": ce["property"],
        "digest": ce["digest"],
        "scenario": scn.name,
        "actions": [s["action"] for s in ce["steps"] if s.get("action")],
        "fault_steps": list(t["steps"]),
        "expected_violation": dict(t["violation"]),
        "replayed_violation": replayed_violation,
        "transcript_digest": t["digest"],
        "transcript_path": t_path,
    }


def laplace_trace_inspect(
    *,
    host=None,
    bundle_path=None,
    addr=None,
    pid=None,
    length=4,
    logos_counterexample=None,
    seed=1,
    run=None,
    replay_logos=False,
    include_backtrace=True,
    include_registers=True,
    out_dir=None,
):
    """Map crash addresses (via backward `watch_last_write`) and/or Logos
    counterexamples (via `import_logos_counterexample`) back to the writing
    instruction, epoch, and fault steps."""
    if addr is None and logos_counterexample is None:
        raise ProbeError("at least one of addr or logos_counterexample is required")

    addr_int = None
    if addr is not None:
        addr_int = _parse_int(addr, "addr")
        length = _parse_int(length, "len", minimum=1, maximum=8)
        if length not in WATCH_LENGTHS:
            raise ProbeError("len: must be 1, 2, 4, or 8")
        if pid is not None:
            pid = _parse_int(pid, "pid", minimum=1, maximum=(1 << 31) - 1)

    seed = _parse_int(seed, "seed", minimum=0, maximum=(1 << 31) - 1)

    crash_state = None
    watch_result = None
    owned_host = None
    loaded_bundle = os.path.basename(bundle_path) if bundle_path else (
        os.path.basename(host.machine.path) if host and host.machine and host.machine.path else None
    )

    try:
        if addr_int is not None:
            active_host = host
            if active_host is None:
                if not bundle_path:
                    raise ProbeError("addr requires an active machine (host) or a bundle_path")
                owned_host = mcp_host.Host()
                owned_host.tool_load_bundle({"path": bundle_path})
                active_host = owned_host
            elif bundle_path and not active_host.link:
                active_host.tool_load_bundle({"path": bundle_path})
            elif not active_host.link:
                raise ProbeError("no machine is loaded: pass bundle_path or call load_bundle first")
            crash_state, watch_result = _inspect_watch(
                active_host, addr_int, pid, length, include_backtrace, include_registers
            )
    except (mcp_host.ToolError, lb.BundleError) as e:
        raise ProbeError(str(e)) from None
    finally:
        if owned_host is not None:
            owned_host.close()

    logos_result = None
    if logos_counterexample is not None:
        logos_result = _inspect_logos(logos_counterexample, seed, run, replay_logos, out_dir)

    return {
        "schema": TRACE_INSPECT_SCHEMA,
        "bundle": loaded_bundle,
        "crash_state": crash_state,
        "watch": watch_result,
        "logos_counterexample": logos_result,
    }


def fault_schedule_probe(
    program,
    *,
    args=(),
    schedule_seed=1,
    sched_quantum=None,
    faults=(),
    bundle_out=None,
    verify_runs=1,
    files=(),
    beside=(),
    memory="256M",
    stop_after=0,
    timeout=120.0,
    env="",
    append="",
    dir=None,
    kernel=None,
    receipt_out=None,
):
    """Run `program` under deterministic thread-yield schedule (`schedule_seed`)
    and deterministic syscall/IO fault injection (`EINTR`, `partial_read`,
    `dropped_fsync`), pack a `.laplace` proof bundle, and verify it across
    `verify_runs` cold boots with `epochs_diverged == 0`."""
    if not isinstance(program, str) or not os.path.isfile(program):
        raise ProbeError(f"program not found: {program!r}")
    schedule_seed = _parse_int(schedule_seed, "schedule_seed", minimum=0, maximum=(1 << 63) - 1)
    if sched_quantum is not None:
        sched_quantum = _parse_int(sched_quantum, "sched_quantum", minimum=1, maximum=10_000_000)
    verify_runs = _parse_int(verify_runs, "verify_runs", minimum=1, maximum=100)
    stop_after = _parse_int(stop_after, "stop_after", minimum=0, maximum=10000)

    parsed_faults = [FaultSpec.from_any(f) for f in (faults or ())]
    if len(parsed_faults) > 32:
        raise ProbeError("at most 32 fault specifications per probe")

    append_parts = []
    if sched_quantum is not None:
        append_parts.append(f"sched_quantum={sched_quantum}")
    for f in parsed_faults:
        append_parts.append(f.to_kernel_arg())
    if env:
        if '"' in env or "\n" in env or "\r" in env:
            raise ProbeError("env may not contain quotes or newlines")
        append_parts.append(f'env="{env}"')
    if append:
        append_parts.append(append)
    extra_append = " ".join(append_parts)

    if bundle_out is None:
        out_dir = dir or tempfile.mkdtemp(prefix="laplace-probe-")
        os.makedirs(out_dir, exist_ok=True)
        bundle_path = os.path.join(out_dir, f"{os.path.basename(program)}-seed-{schedule_seed}.laplace")
    else:
        bundle_path = os.path.abspath(bundle_out)
        os.makedirs(os.path.dirname(bundle_path), exist_ok=True)

    try:
        session = ls.Session(
            program,
            list(args),
            dir=dir,
            memory=memory,
            seed=schedule_seed,
            stop_after=stop_after,
            beside=list(beside),
            files=list(files),
            debug=False,
            append=extra_append,
        )
    except ls.SessionError as e:
        raise ProbeError(str(e)) from None

    try:
        if not is_airgapped_qemu_args(session.proc.args):
            raise ProbeError("air-gap invariant violated: QEMU launched without -nic none")
        stop = session.stopped(timeout)
        if stop is None:
            raise ProbeError(f"probe timed out after {timeout:g}s (schedule_seed={schedule_seed})")
        session.proc.wait(60)
        crc = mcp_host.superblock_crc(session.disk)
        output_text = session.output()
        crashed = not ls.good_stop(stop["stop"], stop_after)

        origin = {
            "tool": "fault_schedule_probe",
            "schedule_seed": schedule_seed,
            "sched_quantum": sched_quantum,
            "faults": [f.to_dict() for f in parsed_faults],
        }
        lb.pack(
            bundle_path,
            session.disk,
            kernel=kernel,
            seed=session.seed_image,
            programs=[program],
            append=f'run="{session.run}" sched_seed={schedule_seed} {extra_append}'.strip(),
            memory=memory,
            verify=True,
            extra=origin,
        )
    except (ls.SessionError, lb.BundleError) as e:
        raise ProbeError(str(e)) from None
    finally:
        session.close()

    verdict = lb.verify(bundle_path, times=verify_runs)
    if not verdict["ok"] or verdict["epochs_diverged"] != 0:
        raise ProbeError(
            f"cold-boot verification failed across {verify_runs} runs: "
            f"epochs={verdict['epochs']} epochs_diverged={verdict['epochs_diverged']}"
        )

    receipt = {
        "schema": FAULT_PROBE_SCHEMA,
        "program": {
            "name": os.path.basename(program),
            "sha256": lb.sha256_file(program),
            "args": list(args),
        },
        "schedule": {
            "schedule_seed": schedule_seed,
            "sched_quantum": sched_quantum,
        },
        "faults": [f.to_dict() for f in parsed_faults],
        "execution": {
            "stop_reason": stop["stop"],
            "crashed": crashed,
            "epoch": stop["epoch"],
            "step": stop["step"],
            "output": output_text[-2000:],
        },
        "verification": {
            "verified": True,
            "cold_runs": verdict["runs"],
            "epochs": verdict["epochs"],
            "epochs_diverged": 0,
            "disk_superblock_crc": crc,
        },
        "bundle": {
            "file": os.path.basename(bundle_path),
            "path": bundle_path,
            "sha256": verdict["sha256"],
            "size": os.path.getsize(bundle_path),
        },
        "network_isolated": True,
    }
    receipt["digest"] = canonical_digest(receipt)

    if receipt_out:
        os.makedirs(os.path.dirname(os.path.abspath(receipt_out)), exist_ok=True)
        with open(receipt_out, "w") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
            f.write("\n")
    return receipt
