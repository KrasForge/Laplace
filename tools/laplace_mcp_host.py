"""The host's half of Laplace's MCP server (#285).

The kernel answers MCP on its third serial port (kernel/mcp.c). This sits in
front of it, for tools/laplace-mcp (stdio) and tools/laplace-gateway (HTTPS):

  - it relays the kernel's tools;
  - it adds the tools that need files or symbols on the host: load_bundle,
    verify_bundle_determinism, continue_reverse, inspect_backtrace,
    evaluate, read_memory_and_regs, export_replay_receipt, read_spill;
  - no result is larger than LIMIT bytes. A longer one goes to a file, and the
    client gets its beginning and an id to read the rest with, in pages.

A bundle is untrusted input. Its hashes are checked, its files are extracted
under a private directory, its kernel runs in QEMU without a network, its
ports are on 127.0.0.1, and gdb loads no scripts from it.
"""

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import laplace_bundle as lb
import laplace_fuzz_proto as lfp

LIMIT = 2048            # bytes of a tool result's text
HEAD = 1500             # of a spilled one's, that the client sees at once
GDB_TIMEOUT = 1800      # a search back single-steps where there is no instruction counter

NUM = {"type": ["integer", "string"], "description": 'a number or "0x..."'}
EXPRESSION = re.compile(r"\A[A-Za-z0-9_.,:<>\[\]*&()+\-/%|^~ ]{1,300}\Z")       # no $, quotes, =, or commands
START = re.compile("Reached end of recorded history|No more reverse-execution history")      # gdb 16, gdb 15
LOCATION = re.compile(r"\A[A-Za-z0-9_:~<>.,*&()/+\- ]{1,200}\Z")


# This computer's libstdc++ helpers for gdb, if it has them: containers print as what they hold, and
# v[i], *p and p->x of vectors and smart pointers work in expressions without calling the program's code.
LIBSTDCXX = """
import glob, sys
for d in sorted(glob.glob("/usr/share/gcc*/python"), reverse=True)[:1]:
    sys.path.insert(0, d)
    sys.dont_write_bytecode = True
    try:
        from libstdcxx.v6 import register_libstdcxx_printers
        register_libstdcxx_printers(None)
    except Exception:
        pass
"""


class ToolError(Exception):
    pass


CRC32C = []
for _n in range(256):
    for _ in range(8):
        _n = _n >> 1 ^ (0x82F63B78 if _n & 1 else 0)
    CRC32C.append(_n)


def crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc = crc >> 8 ^ CRC32C[(crc ^ b) & 0xFF]
    return crc ^ 0xFFFFFFFF


def newest_superblock(disk):
    """(epoch, checksum) of the superblock of the newest keyframe on a recording's disk, or None. The label in
    sector 0 (tt_label_t) gives the layout; each keyframe's region starts with two copies of its superblock, of
    which the valid one with the higher number counts (include/ab_superblock.h, include/snapshot_store.h)."""
    def word(data, at, size=4):
        return int.from_bytes(data[at:at + size], "little")
    with open(disk, "rb") as f:
        label, found = f.read(512), []
        if label[:8] != b"LLAPACE1" or not 1 <= word(label, 12) <= 4096:
            return None
        base, step = word(label, 24) + 4, 2 + 2 * word(label, 16)       # KF_INDEX_SECTORS, region_sectors
        for i in range(word(label, 12)):
            f.seek((base + i * step) * 512)
            both = f.read(1024)
            good = [c for c in (both[:512], both[512:]) if c[504:508] == b"LAB2" and word(c, 508) == crc32c(c[:508])]
            if good:
                now = max(good, key=lambda c: word(c, 496, 8))
                if word(now, 12) <= 1:                                  # active_slot: it holds a keyframe
                    found.append((word(now, 16, 8), f"{word(now, 508):#010x}"))
    return max(found) if found else None


def superblock_crc(disk):
    newest = newest_superblock(disk)
    return newest and newest[1]


def schema(required=(), **props):
    return {"type": "object", "properties": props, "required": list(required)}


def number(args, key, default=None):
    v = args.get(key, default)
    try:
        v = int(v, 0) if isinstance(v, str) else v
    except ValueError:
        v = None
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < 1 << 64:
        raise ToolError(f"{key}: a number is needed")
    return v


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def connect(host, port):
    if port is not None:
        return socket.create_connection((host, port), 10)
    s = socket.socket(socket.AF_UNIX)
    try:
        s.settimeout(10)
        s.connect(host)
    except BaseException:
        s.close()
        raise
    return s


class Link:
    """The kernel's MCP port: one request at a time. With port None, host is the path of a Unix socket."""

    def __init__(self, host, port, timeout=1800.0, wait=10.0):
        deadline = time.monotonic() + wait
        while True:
            try:
                self.sock = connect(host, port)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.25)
        self.sock.settimeout(timeout)
        self.lines = self.sock.makefile("rb")
        self.n = 0

    def ask(self, method, params=None, sent=lambda: None):
        self.n += 1
        ident = f"host-{self.n}"
        msg = {"jsonrpc": "2.0", "id": ident, "method": method}
        if params is not None:
            msg["params"] = params
        self.sock.sendall(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
        sent()
        while True:
            line = self.lines.readline()
            if not line:
                raise ConnectionError("the machine closed its MCP port")
            try:
                reply = json.loads(line)
            except ValueError:
                continue                    # a serial line: not everything on it is a reply
            if isinstance(reply, dict) and reply.get("id") == ident:
                return reply

    def poke(self):
        """Stop a machine that runs live, as any request does. ask() skips the answer."""
        self.sock.sendall(b'{"jsonrpc":"2.0","id":"poke","method":"ping"}\n')

    def close(self):
        self.lines.close()
        self.sock.close()


class Machine:
    """A bundle's recording, stopped at its end in a QEMU of our own."""

    def __init__(self, path, workdir, timeout=300.0):
        self.path = path
        self.dir = tempfile.mkdtemp(prefix="bundle-", dir=workdir)
        self.qemu = None
        try:
            self.manifest, self.files = lb.unpack(path, self.dir)
            self.sysroot = os.path.join(self.dir, "sysroot")
            self._extract_seed()
            self.gdb_port, self.mcp_port = free_ports(2)
            console = os.path.join(self.dir, "console.log")
            seed = ["-initrd", self.files["seed"]] if self.files["seed"] else []
            self.qemu = subprocess.Popen(
                [lfp.qemu_bin(), *lfp.accel_args(self.manifest["machine"]["accel"]), "-m", self.manifest["machine"]["memory"], "-display", "none",
                 "-no-reboot", "-kernel", self.files["kernel"], *seed, "-append", "inspect", *lfp.NO_NETWORK,
                 "-drive", f"file={self.files['disk']},format=raw,if=ide,index=0",
                 "-serial", f"file:{console}",
                 "-serial", f"tcp:127.0.0.1:{self.gdb_port},server=on,wait=off,nodelay=on",
                 "-serial", f"tcp:127.0.0.1:{self.mcp_port},server=on,wait=off,nodelay=on"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + timeout
            while True:
                if os.path.exists(console):
                    with open(console, errors="replace") as cf:
                        text = cf.read()
                else:
                    text = ""
                if "monitor: " in text:
                    break
                if "inspect: no recording" in text:
                    if self.manifest["machine"]["accel"] == "kvm" and not lfp.accel_args("kvm"):
                        raise ToolError("the bundle was recorded under KVM and needs it to replay: no KVM here "
                                        "(/dev/kvm, QEMU_ACCEL)")
                    raise ToolError("the bundle's recording does not replay on this computer:\n" + text[-400:])
                if self.qemu.poll() is not None or time.monotonic() > deadline:
                    raise ToolError("the bundle's machine did not come up:\n" + text[-800:])
                time.sleep(0.05)
            self.console = text.replace("\r", "")
        except BaseException:
            self.close()
            raise

    def _extract_seed(self):
        """The seed's files, where gdb looks for programs and libraries."""
        os.makedirs(self.sysroot)
        if not self.files["seed"]:
            return
        with open(self.files["seed"], "rb") as f:
            data = f.read()
        for name, content in lb.cpio_files(data):
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts or "\0" in name:
                continue
            to = os.path.join(self.sysroot, *parts)
            try:
                os.makedirs(os.path.dirname(to), exist_ok=True)
                with open(to, "xb") as f:
                    f.write(content)
            except OSError:
                continue                    # a file where another needs a directory

    def close(self):
        if self.qemu is not None:
            self.qemu.kill()
            self.qemu.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


class Opened:
    """A program recorded in a machine of its own, stopped where it faulted or ended."""
    path = None                                             # no bundle

    def __init__(self, session, stop, seed, bad, alone):
        self.session, self.stop, self.seed, self.bad = session, stop, seed, bad
        self.gdb_port, self.files, self.sysroot = session.gdb, {"disk": session.disk, "programs": []}, None
        if alone:                                           # otherwise gdb asks the machine for each program's files
            self.sysroot = session.sysroot()
            self.files["programs"] = [self.sysroot + session.files[0][1]]

    def close(self):
        self.session.close()


HOST_TOOLS = [
    ("open_program",
     ("Record a program of the workspace in a machine of its own until it faults or exits, and stop there. "
      "All other tools then work on that recording. With seeds, it runs under one thread schedule after another until one "
      "breaks it: the same seed gives the same run."),
     schema(["path"], path={"type": "string", "description": "an x86-64 Linux program, relative to the workspace; build it with -g"},
            args={"type": "array", "items": {"type": "string"}},
            files={"type": "object", "description": "files for it: path in the workspace -> absolute path in the machine",
                   "additionalProperties": {"type": "string"}},
            seeds={"type": "array", "items": {"type": "integer"}, "minItems": 2, "maxItems": 2, "description": "[first, last], at most 64"},
            beside={"type": "array", "items": {"type": "string"}, "description": "programs of Laplace to run at the same time, such as noise"},
            stop_after={"type": "integer", "description": "end the recording after so many keyframes: for a program that never ends"},
            seconds={"type": "integer", "description": "for each run, 1 to 600; default 60"})),
    ("load_bundle",
     ("Open a .laplace bundle (a recorded crash or run, from laplace-bundle or laplace-fuzz): its hashes "
      "are checked and its machine starts, stopped at the end of the recording. All other tools then work on it."),
     schema(["path"], path={"type": "string", "description": "the bundle's file name"})),
    ("verify_bundle_determinism",
     ("Replay a bundle's whole recording from cold boots and compare every epoch with what was "
      "recorded. epochs_diverged=0 means byte-exact."),
     schema(path={"type": "string", "description": "default: the loaded one"},
            times={"type": "integer", "minimum": 1, "maximum": 100})),
    ("continue_reverse",
     ("Run backward to the last time a breakpoint was reached (break: a function, file:line, or "
      "*0xADDRESS) or a value was written (watch: an address, len 1, 2, 4 or 8), before the current position; "
      "without either, to the start of the recording. Says where that is, with the source line and three frames."),
     schema(**{"break": {"type": "string"}, "watch": NUM, "len": {"type": "integer"}})),
    ("inspect_backtrace",
     ("The call stack at the current position, with functions, arguments and source lines; "
      "locals=true adds the local variables of one frame."),
     schema(pid={"type": "integer", "description": "a thread id; default: the current one"},
            frames={"type": "integer", "minimum": 1, "maximum": 64}, locals={"type": "boolean"},
            frame={"type": "integer", "description": "whose locals (default 0)"})),
    ("evaluate",
     ("The value of a C or C++ expression in a frame at the current position, e.g. this->parts_[i] or "
      "&p->next. It reads variables and memory; it calls no functions and changes nothing."),
     schema(["expression"], expression={"type": "string"}, frame={"type": "integer"}, pid={"type": "integer"})),
    ("read_memory_and_regs",
     ("A thread's general registers and, with addr, up to 256 bytes of its memory, at the current "
      "position."), schema(pid={"type": "integer", "description": "a thread id; default: the current one"}, addr=NUM,
                           len={"type": "integer"})),
    ("export_replay_receipt",
     ("A receipt of the recording as JSON, for a validator: where the machine is and why it "
      "stopped, a hash of the current thread's registers, how many epochs replay byte-exact (all are replayed), and the "
      "checksum of the newest keyframe's superblock on the disk (null where this server does not have the disk)."), schema()),
    ("laplace_trace_inspect",
     ("Map crash addresses (via backward watch_last_write) and/or a logos.counterexample-v1 "
      "(via import_logos_counterexample) back to the writing instruction, epoch, and fault steps."),
     schema(addr=NUM, pid={"type": "integer"}, len={"type": "integer", "enum": [1, 2, 4, 8]},
            bundle={"type": "string"}, logos_counterexample={"type": "string"},
            seed={"type": "integer"}, run={"type": "array", "items": {"type": "string"}},
            include_backtrace={"type": "boolean"}, include_registers={"type": "boolean"})),
    ("run_hw_cosim_probe",
     ("Run a deterministic Verilator C++ <-> Laplace HW/SW co-simulation with cycle-exact "
      "IRQ jitter, DMA delay/reordering, and SEU bit-flip fault injection, enforcing -nic none air-gap isolation "
      "(pdk_nda_airgap safe), validating SystemRDL MMIO contract parity (systemrdl_sha256), and emitting a canonical "
      "SHA-256 digested laplace.hw-cosim-receipt-v1 receipt verified across verify_runs >= 2 cold runs (epochs_diverged=0)."),
     schema(["program"],
            program={"type": "string"},
            args={"type": "array", "items": {"type": "string"}},
            schedule={"type": ["object", "string"]},
            seed={"type": "integer", "minimum": 0},
            max_cycles={"type": "integer", "minimum": 1},
            irq_jitter={"type": "array", "items": {"type": ["object", "string"]}},
            dma_delay={"type": "array", "items": {"type": ["object", "string"]}},
            seu_bitflip={"type": "array", "items": {"type": ["object", "string"]}},
            faults={"type": "array", "items": {"type": ["object", "string"]}},
            systemrdl_sha256={"type": "string"},
            systemrdl_path={"type": "string"},
            firmware_header_path={"type": "string"},
            require_runtime_rdl_match={"type": "boolean"},
            verify_runs={"type": "integer", "minimum": 2, "maximum": 100},
            pdk_nda_airgap={"type": "boolean"},
            verilator_model={"type": "string"},
            mode={"type": "string", "enum": ["auto", "laplace_vm", "verilator_host"]},
            stop_after={"type": "integer", "minimum": 0},
            timeout={"type": "number"},
            memory={"type": "string"},
            bundle={"type": "string"})),
    ("replay_chora_des_witness",
     ("Translate a Chora chora.witness-v1 DES race witness into a deterministic Laplace fault_schedule_probe "
      "schedule (--schedule-seed, EINTR/fsync delay injection), replay it on a compiled x86-64 binary verifying "
      "epochs_diverged=0 across verify_runs>=2 cold runs, and emit a canonical SHA-256 digested "
      "laplace.chora-des-replay-v1 receipt."),
     schema(["program", "witness"],
            program={"type": "string"},
            witness={"type": ["object", "string"]},
            args={"type": "array", "items": {"type": "string"}},
            base_seed={"type": "integer", "minimum": 0},
            verify_runs={"type": "integer", "minimum": 2, "maximum": 100},
            mode={"type": "string", "enum": ["auto", "laplace_vm", "native_host"]},
            stop_after={"type": "integer", "minimum": 0},
            timeout={"type": "number"},
            memory={"type": "string"},
            bundle={"type": "string"})),
    ("import_logos_counterexample",
     ("Ingest a normalized logos.witness-v1 state_trace counterexample, rebind SuperblockRecovery post-PR#301 "
      "transitions to deterministic Laplace fault schedules (--schedule-seed, dropped_fsync, EINTR, power-loss "
      "barrier faults), replay across cold_runs >= 2 verifying epochs_diverged=0, and emit a canonical SHA-256 "
      "digested laplace.logos-replay-v1 receipt."),
     schema(witness={"type": ["object", "string"]},
            path={"type": "string"},
            binary_path={"type": "string"},
            program={"type": "string"},
            args={"type": "array", "items": {"type": "string"}},
            mode={"type": "string", "enum": ["auto", "laplace_vm", "native_host"]},
            cold_runs={"type": "integer", "minimum": 2, "maximum": 100},
            schedule_seed={"type": "integer", "minimum": 0},
            sched_quantum={"type": "integer", "minimum": 1},
            bundle={"type": "string"},
            memory={"type": "string"},
            stop_after={"type": "integer", "minimum": 0},
            timeout={"type": "number"},
            seed={"type": "integer"},
            run={"type": "array", "items": {"type": "string"}})),
    ("inspect_slice",
     ("ADR-0022 Plane 4: collapse a laplace.transcript-v1 into a strictly <2 KiB sanitized laplace.slice-v1 "
      "reverse-watchpoint causal cone with <untrusted_target_code> fencing and spill_transcript_uri."),
     schema(["transcript"],
            transcript={"type": ["object", "string"]},
            trap_epoch={"type": "integer", "minimum": 0},
            watch_addrs={"type": "array", "items": {"type": ["string", "integer"]}},
            max_bytes={"type": "integer", "minimum": 256, "maximum": 2047})),
    ("probe_fault_schedule",
     ("ADR-0022 Plane 1/2: execute a laplace.schedule-v1 under Canary Double-Run determinism verification "
      "and Two-Lane Oikos scheduling (optional ddmin minimization), returning a laplace.receipt-v1."),
     schema(["schedule"],
            schedule={"type": ["object", "string"]},
            superblock_barrier_enabled={"type": "boolean"},
            minimize={"type": "boolean"},
            lane={"type": "string", "enum": ["fast", "heavy"]},
            traceparent={"type": "string"})),
    ("replay_bundle",
     ("ADR-0022 Plane 1: deterministically replay a .laplace bundle or laplace.transcript-v1 under "
      "Canary Double-Run cold-boot verification on the Fast Lane, returning a laplace.receipt-v1."),
     schema(path={"type": "string"},
            transcript={"type": ["object", "string"]},
            verify_runs={"type": "integer", "minimum": 2, "maximum": 100},
            traceparent={"type": "string"})),
    ("run_hw_cosim",
     ("ADR-0022 Plane 3: run dual-seed 2-state 'X-scrambling (seed vs ~seed) HW/SW co-simulation with "
      "isolated DPI hardware faults (irq_jitter, dma_reorder, seu_bitflip, voltage_glitch_skip, clock_glitch_skip)."),
     schema(seed={"type": "integer", "minimum": 0},
            max_cycles={"type": "integer", "minimum": 1},
            dpi_faults={"type": "array", "items": {"type": "object"}},
            bug_read_before_reset={"type": "boolean"},
            reset_cycles={"type": "integer", "minimum": 1},
            dma_read_cycle={"type": "integer", "minimum": 0},
            brownout_cycle={"type": ["integer", "null"]},
            traceparent={"type": "string"})),
    ("read_spill", "More of a result that was too long to return: a page of it, from a byte offset.",
     schema(["id"], id={"type": "string"}, offset={"type": "integer"})),
]


class Host:
    """An MCP server. handle(message) gives the reply, or None."""

    def __init__(self, link=None, gdb=None, bundles=None, notify=None, extra=(), disk=None, workspace=None):
        """link: a machine that runs already, gdb: its gdb port or Unix socket, disk: its disk image.
        workspace: the directory open_program takes programs from (None: it is off). bundles:
        the only directory bundles are read from (None: any path; "" : none,
        load_bundle is off). notify(message): sends one to the client. extra:
        more tools, as (name, description, schema, function(host, args))."""
        self.link, self.gdb_port, self.bundles, self.notify = link, gdb, bundles, notify
        self.disk, self.workspace = disk, workspace
        self.dir = tempfile.mkdtemp(prefix="laplace-mcp-")
        self.machine = None
        self.spills = 0
        self.forms = None           # tool name -> its arguments' schema
        self.broken = None          # why the machine's port failed, in the last request
        self.lock = threading.RLock()
        self.mail, self.waiting, self.live = threading.Lock(), 0, None   # see arrived()
        self.extra = {t[0]: t for t in extra}

    def close(self):
        with self.lock:
            if self.link:
                self.link.close()
                self.link = None
            if self.machine:
                self.machine.close()
                self.machine = None
            shutil.rmtree(self.dir, ignore_errors=True)

    # ---- Protocol ----

    # `resume` is answered when the machine stops again, and the next request is
    # what stops it. So whoever reads the requests says so when one arrives,
    # before the one being handled is done, and again when its turn comes.

    @staticmethod
    def _stops(msg):
        return "id" in msg or msg.get("method") == "notifications/cancelled"

    def arrived(self, msg):
        with self.mail:
            if self._stops(msg):
                self.waiting += 1
                self._poke()

    def started(self, msg):
        with self.mail:
            self.waiting -= self._stops(msg)

    def _poke(self):
        if self.live:
            try:
                self.live.poke()
            except OSError:
                pass                        # whoever waits for its answer sees that too
            self.live = None

    def _resume(self, args):
        """The kernel's `resume`, open to being stopped."""
        def sent():
            with self.mail:
                self.live = self.link
                if self.waiting:
                    self._poke()
        try:
            return self.link.ask("tools/call", {"name": "resume", "arguments": args}, sent)
        finally:
            with self.mail:
                self.live = None

    def handle(self, msg):
        ident, method = msg.get("id"), msg.get("method")
        self.broken = None
        if "id" not in msg:
            return None
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        def ok(result):
            return {"jsonrpc": "2.0", "id": ident, "result": result}

        if method == "initialize":
            asked = params.get("protocolVersion")
            return ok({"protocolVersion": asked if isinstance(asked, str) else "2024-11-05",
                       "capabilities": {"tools": {"listChanged": True}},
                       "serverInfo": {"name": "laplace", "version": "3"}})
        if method == "ping":
            return ok({})
        if method == "tools/list":
            with self.lock:
                return ok({"tools": self._tools()})
        if method != "tools/call":
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "method not found"}}
        name, args = params.get("name"), params.get("arguments")
        args = args if isinstance(args, dict) else {}
        try:
            with self.lock:
                text, bad = self._call(name, args)
        except (ToolError, lb.BundleError) as e:
            text, bad = str(e), True
        except (OSError, subprocess.SubprocessError) as e:
            text, bad = f"{name}: {e}", True
            if isinstance(e, (ConnectionError, TimeoutError)):
                self.broken = str(e)
        return ok({"content": [{"type": "text", "text": self.bounded(text)}], "isError": bad})

    def _tools(self):
        if self.link:
            tools = self.link.ask("tools/list").get("result", {}).get("tools", [])
        else:
            # What the machine will have once a bundle is open. Not every client asks again after
            # tools/list_changed (Techne reads the list once), and then would never find them.
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "laplace_mcp_tools.json")) as f:
                tools = json.load(f)
        seen = {t["name"] for t in tools}
        for name, about, form in HOST_TOOLS:
            if (name == "load_bundle" and self.bundles == "") or (name == "open_program" and self.workspace is None):
                continue
            if name not in seen:
                tools.append({"name": name, "description": about, "inputSchema": form})
                seen.add(name)
        for n, a, s, _ in self.extra.values():
            if n not in seen:
                tools.append({"name": n, "description": a, "inputSchema": s})
                seen.add(n)
        return tools

    def bounded(self, text):
        data = text.encode()
        if len(data) <= LIMIT:
            return text
        self.spills += 1
        name = f"spill-{self.spills}"
        with open(os.path.join(self.dir, name), "wb") as f:
            f.write(data)
        head = data[:HEAD].decode(errors="ignore")
        return f"{head}\n[{len(data)} bytes in all; the rest: read_spill(id=\"{name}\", offset={len(head.encode())})]"

    # ---- Tools ----

    def _check_names(self, name, args):
        """A model that got a name wrong has to hear which: "missing" alone makes it try the same again."""
        if self.forms is None or name not in self.forms:
            self.forms = {t["name"]: t.get("inputSchema", {}) for t in self._tools()}
        form = self.forms.get(name)
        if form is None:
            return                  # the machine says that it has no such tool
        takes, needs = form.get("properties", {}), form.get("required", [])
        missing, unknown = [k for k in needs if k not in args], [str(k)[:40] for k in args if k not in takes]
        if missing or unknown:
            raise ToolError("; ".join([f"missing: {', '.join(missing)}"] * bool(missing) +
                                      [f"unknown: {', '.join(unknown[:8])}"] * bool(unknown) +
                                      [f"{name} takes " + (", ".join(k + ("" if k in needs else " (optional)")
                                                                     for k in takes) or "no arguments")]))

    def _call(self, name, args):
        if name in self.extra:
            return self.extra[name][3](self, args), False
        if any(name == t[0] for t in HOST_TOOLS):
            self._check_names(name, args)
            return getattr(self, "tool_" + name)(args), False
        if self.link:
            if args.get("pid") is None and (name in ("get_registers", "read_memory") or args.get("addr") is not None):
                args = {**args, "pid": self._where("pid")}         # the current one
            self._check_names(name, args)
        if self.link and name == "verify_replay":
            before = self.ask_kernel("where")         # it ends at the recording's end: back to where the client is
            result = self.kernel(name, args)
            if self.ask_kernel("where") != before:
                self._go_back(before)
            return result
        return self.kernel(name, args)

    def kernel(self, name, args):
        if not self.link:
            raise ToolError("no machine: load_bundle opens a recording")
        reply = self._resume(args) if name == "resume" else self.link.ask("tools/call", {"name": name, "arguments": args})
        if "error" in reply:
            raise ToolError(str(reply["error"].get("message", "error")))
        r = reply["result"]
        return "\n".join(c.get("text", "") for c in r.get("content", [])), bool(r.get("isError"))

    def ask_kernel(self, name, **args):
        text, bad = self.kernel(name, args)
        if bad:
            raise ToolError(text)
        return text.strip()

    def bundle_path(self, path):
        if not isinstance(path, str) or not path:
            raise ToolError("path: the bundle's file name is needed")
        if self.bundles is None:
            return os.path.realpath(path)
        if self.bundles == "":
            raise ToolError("this server opens no bundles")
        base = os.path.realpath(self.bundles)
        full = os.path.realpath(os.path.join(base, path))
        if os.path.commonpath([base, full]) != base:
            raise ToolError("path: not in this server's bundle directory")
        return full

    def tool_load_bundle(self, args):
        path = self.bundle_path(args.get("path"))
        new = Machine(path, self.dir)
        try:
            link = Link("127.0.0.1", new.mcp_port)
        except OSError:
            new.close()
            raise
        self._switch(new, link)
        man = new.manifest
        v = man.get("verify")
        names = [p["file"][9:] for p in man["programs"]]
        return "\n".join([
            f"loaded {os.path.basename(path)}: " + (f"{v['epochs']} epochs, replayed byte-exact when it was packed" if v
                                                    else "not verified when it was packed"),
            f"command line: {man['machine'].get('append') or '(not recorded)'}",
            f"programs: {', '.join(names) or 'in the seed image or the kernel'}",
            self.ask_kernel("where"), self.ask_kernel("list_checkpoints")])

    def _switch(self, new, link):
        if self.link:
            self.link.close()
        if self.machine:
            self.machine.close()
        self.machine, self.link, self.gdb_port, self.disk = new, link, new.gdb_port, new.files["disk"]
        if self.notify:
            self.notify({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

    def tool_open_program(self, args):
        if self.workspace is None:
            raise ToolError("open_program is off (laplace-mcp --workspace DIR)")
        words, files, seeds, beside = (args.get(k) or d for k, d in (("args", []), ("files", {}), ("seeds", None), ("beside", [])))
        after, seconds = number(args, "stop_after", 0), number(args, "seconds", 60)
        if not all(isinstance(x, list) and all(isinstance(w, str) for w in x) for x in (words, beside)) \
                or not isinstance(files, dict) or not all(isinstance(to, str) for to in files.values()):
            raise ToolError("args and beside are arrays of strings, files is an object of strings")
        if seeds is not None and (not isinstance(seeds, list) or len(seeds) != 2 or any(type(s) is not int for s in seeds)
                                  or not 0 <= seeds[0] <= seeds[1] < seeds[0] + 64):
            raise ToolError("seeds: [first, last], at most 64")
        if not 1 <= seconds <= 600 or after < 0:
            raise ToolError("seconds: 1 to 600; stop_after: 0 or more")
        import laplace_session as ls
        with tempfile.TemporaryDirectory(prefix="copy-", dir=self.dir) as copy:
            try:
                new = self._record(ls, copy, args.get("path"), words, files, seeds, beside, after, seconds)
                try:
                    link = Link(new.session.mcp, None)
                except OSError:
                    new.close()
                    raise
            except ls.SessionError as e:
                raise ToolError(str(e)) from None
        self._switch(new, link)
        tried = "" if seeds is None else f" with schedule seed {new.seed}" + ("" if new.bad else f"; none of {seeds[0]} to {seeds[1]} broke it")
        return "\n".join([f"recorded {args['path']}{tried}: {'it failed' if new.bad else 'a good end'} ({new.stop['stop']})",
                          "it printed: " + (new.session.output()[-600:] or "nothing"),
                          self.ask_kernel("where"), self.ask_kernel("list_checkpoints")])

    def _record(self, ls, copy, path, words, files, seeds, beside, after, seconds):
        os.mkdir(os.path.join(copy, "program"))
        program = os.path.join(copy, "program", os.path.basename(path) if isinstance(path, str) and os.path.basename(path) else "x")
        ls.copy_from(self.workspace, path, program)
        given = []
        for i, (here, to) in enumerate(files.items()):
            ls.copy_from(self.workspace, here, os.path.join(copy, str(i)))
            given.append((os.path.join(copy, str(i)), to))
        for seed in range(seeds[0], seeds[1] + 1) if seeds else [None]:
            session = ls.Session(program, words, dir=self.dir, seed=seed, stop_after=after, beside=beside, files=given)
            try:
                stop = session.stopped(seconds)
                if stop is None:
                    raise ls.SessionError(f"the program has not stopped after {seconds} s{'' if seed is None else f' (seed {seed})'}: "
                                          "it hangs, or needs stop_after")
                bad = not ls.good_stop(stop["stop"], after)
                if bad or seeds is None or seed == seeds[1]:
                    return Opened(session, stop, seed, bad, not beside)
            except BaseException:
                session.close()
                raise
            session.close()

    def tool_verify_bundle_determinism(self, args):
        times = number(args, "times", 1)
        if not 1 <= times <= 100:
            raise ToolError("times: 1 to 100")
        if args.get("path"):
            path = self.bundle_path(args["path"])
        elif self.machine and self.machine.path:
            path = self.machine.path
        else:
            raise ToolError("no bundle is loaded: give its path")
        r = lb.verify(path, times)
        text = (f"{'byte-exact' if r['ok'] else 'DIVERGED'}: runs={r['runs']} epochs={r['epochs']} "
                f"epochs_diverged={r['epochs_diverged']} sha256={r['sha256']}")
        return text if r["ok"] else text + "\n" + r["log"][-1000:]

    def gdb(self, *commands):
        """Run commands in gdb at the current position; the text they print."""
        if not self.gdb_port:
            raise ToolError("no gdb port to this machine (laplace-mcp --gdb-port)")
        argv = ["gdb", "-nx", "-batch", "-iex", "set auto-load off", "-iex", "set debuginfod enabled off",
                "-iex", f"set remotetimeout {GDB_TIMEOUT}", "-iex", "set may-call-functions off", "-iex", "set width 0", "-iex", "set height 0",
                "-iex", "set print elements 64", "-iex", "set print repeats 8"]
        if self.machine and self.machine.sysroot:
            argv += ["-iex", f"set sysroot {self.machine.sysroot}"]
            if len(self.machine.files["programs"]) == 1:
                argv.append(self.machine.files["programs"][0])
        argv += ["-ex", f"python exec({LIBSTDCXX!r})"]
        argv += ["-ex", "target remote " + (self.gdb_port if isinstance(self.gdb_port, str) else f"127.0.0.1:{self.gdb_port}"),
                 "-ex", "echo \\n@@@\\n"]
        for c in commands:
            argv += ["-ex", c]
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=GDB_TIMEOUT, cwd=self.dir, check=False)
        out = r.stdout.decode(errors="replace")
        if self.machine and self.machine.sysroot:
            out = out.replace(self.machine.sysroot, "")
        if "@@@" not in out:
            raise ToolError("gdb could not attach: " + out[-600:])
        lines = out.split("@@@", 1)[1].splitlines()
        noise = re.compile(r"^\[Inferior|^\[Switching|^warning: |^\s*$|^\d+\tin |No such file or directory\.$|"
                           r"^(Hardware watchpoint|Breakpoint) \d+(: | at )")
        return "\n".join(x for x in lines if not noise.search(x)).strip()

    def tool_continue_reverse(self, args):
        at, watch = args.get("break"), args.get("watch")
        if at is not None and watch is not None:
            raise ToolError("break or watch, not both")
        if at is not None:
            if not isinstance(at, str) or not LOCATION.match(at) or re.search(r"(^|\s)(if|thread|task|-)", at):
                raise ToolError("break: a function, file:line, or *0xADDRESS")
            arm = f"break {at}"
        elif watch is not None:
            size = {1: "char", 2: "short", 4: "int", 8: "long"}.get(number(args, "len", 4))
            if not size:
                raise ToolError("len: 1, 2, 4 or 8")
            arm = f"watch *({size}*){number(args, 'watch'):#x}"
        elif args.get("len") is not None:
            raise ToolError("len goes with watch: the address whose last write is wanted")
        else:
            arm = "echo"
        before = self.ask_kernel("where")
        # A breakpoint that gdb refuses must not run the machine back to the start.
        script = f"""
try:
    gdb.execute({arm!r})
    if {arm != "echo"} and not gdb.breakpoints():
        raise gdb.error("no such place in the program")
    gdb.execute("reverse-continue")
except gdb.error as e:
    print("@@refused", e)
"""
        out = self.gdb(f"python exec({script!r})", "echo @@frames\\n", "backtrace 3")
        if "@@refused" in out:
            raise ToolError(out.split("@@refused", 1)[1].split("@@frames")[0].strip() + "; the position is unchanged")
        if arm != "echo" and START.search(out):
            self._go_back(before)
            raise ToolError(f"{at if at is not None else 'that write'}: not reached between the start of the recording "
                            "and the current position, which is unchanged: " + before.splitlines()[0])
        text = out.replace("@@frames", "").replace("\n\n", "\n").strip() + "\n" + self.ask_kernel("where")
        if self.machine and START.search(out):
            text += "\nback to the end: rewind_to epoch={epoch} offset={step}".format(**self.machine.manifest["verify"]["end"])
        return text

    def _where(self, key):
        m = re.search(rf"\b{key}=(\d+)", self.ask_kernel("where"))
        if not m:
            raise ToolError(f"{key}: a number is needed")
        return int(m.group(1))

    def _go_back(self, where):
        at = {k: int(v) for k, v in re.findall(r"\b(epoch|offset|insn)=(\d+)", where)}
        self.ask_kernel("rewind_to", **at)

    @staticmethod
    def thread(args):
        if args.get("pid") is None:
            return []
        pid = number(args, "pid")
        return [f"python [t.switch() for t in gdb.selected_inferior().threads() if {pid} in t.ptid[1:]]"]

    def tool_evaluate(self, args):
        what = args.get("expression")
        if not isinstance(what, str) or not EXPRESSION.match(what) or what.lstrip().startswith(("-", "/")):
            raise ToolError("expression: a C expression without strings, assignments, or $ names")
        return self.gdb(*self.thread(args), f"frame {number(args, 'frame', 0)}", "echo @@v\\n",
                        f"print {what}").split("@@v")[-1].strip()

    def tool_inspect_backtrace(self, args):
        frames = number(args, "frames", 12)
        if not 1 <= frames <= 64:
            raise ToolError("frames: 1 to 64")
        cmds = [*self.thread(args), f"backtrace {frames}"]
        if args.get("locals"):
            cmds += [f"frame {number(args, 'frame', 0)}", "info args", "info locals"]
        return self.gdb(*cmds)

    def tool_read_memory_and_regs(self, args):
        pid = number(args, "pid") if args.get("pid") is not None else self._where("pid")
        regs = re.sub(r"\s*\b(xmm\d+|mxcsr)=\S+", "", self.ask_kernel("get_registers", pid=pid))
        if args.get("addr") is None:
            return regs
        n = number(args, "len", 64)
        if not 1 <= n <= 256:
            raise ToolError("len: 1 to 256")
        return regs + "\n" + self.ask_kernel("read_memory", pid=pid, addr=number(args, "addr"), len=n)

    def tool_export_replay_receipt(self, args):
        at = self.ask_kernel("where")
        here = {k: int(v, 0) for k, v in re.findall(r"\b(epoch|offset|insn|pid|rip)=(0x[0-9a-f]+|\d+)", at)}
        stop = re.search(r"\bstop=(.*?)(?: \(end of the recording\))?$", at.splitlines()[0])
        regs = self.ask_kernel("get_registers", pid=here["pid"]) if here.get("pid") else None
        text, _ = self._call("verify_replay", {})
        verdict = re.search(r"epochs_checked=(\d+) epochs_diverged=(\d+)", text)
        if not verdict:
            raise ToolError(text)
        return json.dumps({
            "schema": "laplace.replay-receipt-v1", "stop_reason": stop[1] if stop else None, "pid": here.get("pid"),
            "epoch": here["epoch"], "step": here["offset"], "insn": here["insn"], "rip": f"{here.get('rip', 0):#x}",
            "registers_hash": hashlib.sha256(regs.encode()).hexdigest() if regs is not None else None,
            "epochs_checked": int(verdict[1]), "epochs_diverged": int(verdict[2]),
            "disk_superblock_crc": superblock_crc(self.disk) if self.disk else None}, indent=1)

    def tool_laplace_trace_inspect(self, args):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if repo_root not in sys.path:
            sys.path.insert(1, repo_root)
        from aether import probe
        bundle_arg = self.bundle_path(args["bundle"]) if args.get("bundle") else None
        logos_arg = self.bundle_path(args["logos_counterexample"]) if args.get("logos_counterexample") else None
        try:
            res = probe.laplace_trace_inspect(
                host=self,
                bundle_path=bundle_arg,
                addr=args.get("addr"),
                pid=args.get("pid"),
                length=args.get("len", 4),
                logos_counterexample=logos_arg,
                seed=args.get("seed", 1),
                run=args.get("run"),
                include_backtrace=bool(args.get("include_backtrace", True)),
                include_registers=bool(args.get("include_registers", True)),
            )
        except probe.ProbeError as e:
            raise ToolError(str(e)) from None
        return json.dumps(res, indent=1, sort_keys=True)

    def tool_run_hw_cosim_probe(self, args):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if repo_root not in sys.path:
            sys.path.insert(1, repo_root)
        from aether import hw_cosim
        program = self.bundle_path(args.get("program"))
        out = os.path.join(self.bundles or self.dir, "hw_cosim")
        os.makedirs(out, exist_ok=True)
        bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
        systemrdl_path = self.bundle_path(args["systemrdl_path"]) if args.get("systemrdl_path") else None
        firmware_header_path = self.bundle_path(args["firmware_header_path"]) if args.get("firmware_header_path") else None
        schedule = args.get("schedule")
        if isinstance(schedule, str):
            schedule = self.bundle_path(schedule)
        try:
            res = hw_cosim.run_hw_cosim_probe(
                program,
                args=args.get("args") or (),
                schedule=schedule,
                seed=args.get("seed", 1),
                max_cycles=args.get("max_cycles", 10000),
                irq_jitter=args.get("irq_jitter") or (),
                dma_delay=args.get("dma_delay") or (),
                seu_bitflip=args.get("seu_bitflip") or (),
                faults=args.get("faults") or (),
                systemrdl_sha256=args.get("systemrdl_sha256"),
                systemrdl_path=systemrdl_path,
                firmware_header_path=firmware_header_path,
                require_runtime_rdl_match=bool(args.get("require_runtime_rdl_match", True)),
                verify_runs=args.get("verify_runs", 2),
                pdk_nda_airgap=bool(args.get("pdk_nda_airgap", False)),
                verilator_model=args.get("verilator_model"),
                mode=args.get("mode", "auto"),
                bundle_out=bundle_out,
                memory=args.get("memory", "256M"),
                stop_after=args.get("stop_after", 0),
                timeout=float(args.get("timeout", 120.0)),
                dir=out,
            )
        except hw_cosim.HwCosimError as e:
            raise ToolError(str(e)) from None
        return json.dumps(res, sort_keys=True, separators=(",", ":"))

    def tool_replay_chora_des_witness(self, args):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if repo_root not in sys.path:
            sys.path.insert(1, repo_root)
        from aether import chora_des_bridge
        program = self.bundle_path(args.get("program"))
        out = os.path.join(self.bundles or self.dir, "chora_des")
        os.makedirs(out, exist_ok=True)
        bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
        witness = args.get("witness")
        if isinstance(witness, str):
            witness = self.bundle_path(witness)
        try:
            res = chora_des_bridge.replay_chora_witness_on_binary(
                program,
                witness,
                args=args.get("args") or (),
                base_seed=args.get("base_seed"),
                verify_runs=args.get("verify_runs", 2),
                mode=args.get("mode", "auto"),
                bundle_out=bundle_out,
                memory=args.get("memory", "256M"),
                stop_after=args.get("stop_after", 0),
                timeout=float(args.get("timeout", 120.0)),
                dir=out,
            )
        except chora_des_bridge.ChoraDesBridgeError as e:
            raise ToolError(str(e)) from None
        return json.dumps(res, sort_keys=True, separators=(",", ":"))

    def tool_import_logos_counterexample(self, args):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if repo_root not in sys.path:
            sys.path.insert(1, repo_root)
        from aether import logos_witness
        witness = args.get("witness")
        if witness is None and args.get("path") is not None:
            witness = self.bundle_path(args.get("path"))
        elif isinstance(witness, str):
            witness = self.bundle_path(witness)
        if witness is None:
            raise ToolError("witness or path is required")
        bin_raw = args.get("binary_path") or args.get("program")
        binary_path = self.bundle_path(bin_raw) if bin_raw else None
        out = os.path.join(self.bundles or self.dir, "logos_witness")
        os.makedirs(out, exist_ok=True)
        bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
        try:
            res = logos_witness.import_logos_counterexample(
                witness,
                binary_path=binary_path,
                mode=args.get("mode", "auto"),
                cold_runs=args.get("cold_runs", logos_witness.DEFAULT_COLD_RUNS),
                args=args.get("args") or (),
                schedule_seed=args.get("schedule_seed"),
                sched_quantum=args.get("sched_quantum"),
                bundle_out=bundle_out,
                memory=args.get("memory", "256M"),
                stop_after=args.get("stop_after", 0),
                timeout=float(args.get("timeout", 120.0)),
                dir=out,
            )
        except logos_witness.LogosWitnessError as e:
            raise ToolError(str(e)) from None
        return json.dumps(res, sort_keys=True, separators=(",", ":"))

    def _adr0022_mcp_module(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if repo_root not in sys.path:
            sys.path.insert(1, repo_root)
        from aether import mcp_tools
        return mcp_tools

    def tool_inspect_slice(self, args):
        mt = self._adr0022_mcp_module()
        try:
            return mt.inspect_slice_tool(self, args)
        except Exception as e:
            if isinstance(e, ToolError):
                raise
            raise ToolError(str(e)) from None

    def tool_probe_fault_schedule(self, args):
        mt = self._adr0022_mcp_module()
        try:
            return mt.probe_fault_schedule_tool(self, args)
        except Exception as e:
            if isinstance(e, ToolError):
                raise
            raise ToolError(str(e)) from None

    def tool_replay_bundle(self, args):
        mt = self._adr0022_mcp_module()
        try:
            return mt.replay_bundle_tool(self, args)
        except Exception as e:
            if isinstance(e, ToolError):
                raise
            raise ToolError(str(e)) from None

    def tool_run_hw_cosim(self, args):
        mt = self._adr0022_mcp_module()
        try:
            return mt.run_hw_cosim_tool(self, args)
        except Exception as e:
            if isinstance(e, ToolError):
                raise
            raise ToolError(str(e)) from None

    def tool_read_spill(self, args):
        name = args.get("id")
        if not isinstance(name, str) or not re.fullmatch(r"spill-[0-9]+", name):
            raise ToolError("id: as in the shortened result")
        try:
            with open(os.path.join(self.dir, name), "rb") as f:
                data = f.read()
        except FileNotFoundError:
            raise ToolError("no such result") from None
        at = number(args, "offset", 0)
        page = data[at:at + HEAD].decode(errors="ignore")
        end = at + len(page.encode())
        return page + (f"\n[to {end} of {len(data)} bytes]" if end < len(data) else "\n[the end]")
