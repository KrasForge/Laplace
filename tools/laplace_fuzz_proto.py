"""Laplace's fuzzing transport, the host's side (#268).

The same formats as include/fuzz_proto.h: the shared region's control header,
fuzz-case.v1, the coverage map, and the crash metadata; plus launching a
Laplace machine with the region attached (ivshmem-plain), running test cases
on it, and the replay gate every candidate crash must pass:

    verify_replay(disk_image) boots the image cold (`inspect verify`) and
    re-executes every recorded epoch. A crash whose image does not replay
    byte-exact (epochs_diverged > 0, or no verdict) is quarantined as
    non_reproducible_fuzz_case and never reported as verified.

Standard library only.
"""

import ctypes
import errno
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

FZ_MAGIC = 0x5A46504C
FZ_VERSION = 1
FZ_SHM_SIZE = 2 << 20
FZ_CTRL_OFF = 0x00000
FZ_INPUT_OFF = 0x01000
FZ_INPUT_MAX = 0x20000
FZ_COV_OFF = 0x21000
FZ_COV_SIZE = 0x10000
FZ_CRASH_OFF = 0x31000

EXIT_OK, EXIT_CRASH, EXIT_ASSERT, EXIT_TIMEOUT, EXIT_DIVERGENCE, EXIT_PROTOCOL = range(6)
EXIT_NAMES = {EXIT_OK: "ok", EXIT_CRASH: "crash", EXIT_ASSERT: "assert", EXIT_TIMEOUT: "timeout",
              EXIT_DIVERGENCE: "divergence", EXIT_PROTOCOL: "protocol_error"}
ERR_NAMES = {0: "ok", -1: "magic", -2: "version", -3: "stale run_seq", -4: "length", -5: "crc", -6: "case"}
CMD_RUN, CMD_STOP = 0, 1

# fz_ctrl_t: field -> (offset, struct format)
CTRL = {
    "magic": (0, "<I"), "version": (4, "<I"), "guest_magic": (8, "<I"), "guest_version": (12, "<I"),
    "run_seq": (16, "<Q"), "done_seq": (24, "<Q"), "input_len": (32, "<I"), "host_cmd": (36, "<I"),
    "exit_reason": (40, "<I"), "flush_disk_flag": (44, "<I"), "error": (48, "<i"), "edges": (52, "<I"),
    "execs": (56, "<Q"), "reset_ns": (64, "<Q"), "pinned_epoch": (72, "<Q"), "base_checksum": (80, "<I"),
}
CRASH_FMT = "<QIIQQQQQII"
CRASH_FIELDS = ("run_seq", "pid", "signal", "rip", "addr", "epoch", "step", "insn", "base_checksum",
                "exit_reason")

CASE_MAGIC = 0x31304346
CASE_VERSION = 1
CASE_MAX_OVERRIDES = 256
CASE_HDR = "<IIIIHHHHII"          # 32 bytes


def _pad8(n):
    return (n + 7) & ~7


class FuzzCase:
    """A fuzz-case.v1: payload bytes plus journal overrides."""

    def __init__(self, payload=b"", preempt=(), clock=(), entropy=(), faults=()):
        self.payload = bytes(payload)
        self.preempt = [int(x) for x in preempt]          # entries before each preemption
        self.clock = [int(x) for x in clock]              # deltas added to the 1st, 2nd, ... clock read
        self.entropy = [int(x) for x in entropy]          # values for the 1st, 2nd, ... entropy read
        self.faults = [tuple(int(v) for v in f) for f in faults]   # (nr, nth, errno)

    def __eq__(self, other):
        return isinstance(other, FuzzCase) and self.encode() == other.encode()

    def __repr__(self):
        return (f"FuzzCase(payload={self.payload[:32]!r}{'...' if len(self.payload) > 32 else ''}, "
                f"preempt={self.preempt}, clock={self.clock}, entropy={self.entropy}, faults={self.faults})")

    def encode(self):
        for name in ("preempt", "clock", "entropy", "faults"):
            if len(getattr(self, name)) > CASE_MAX_OVERRIDES:
                raise ValueError(f"too many {name} overrides")
        body = bytearray()
        body += self.payload + b"\0" * (_pad8(len(self.payload)) - len(self.payload))
        pre = b"".join(struct.pack("<I", x & 0xFFFFFFFF) for x in self.preempt)
        body += pre + b"\0" * (_pad8(len(pre)) - len(pre))
        body += b"".join(struct.pack("<q", x) for x in self.clock)
        body += b"".join(struct.pack("<Q", x & 0xFFFFFFFFFFFFFFFF) for x in self.entropy)
        body += b"".join(struct.pack("<IIiI", nr, nth, err, 0) for nr, nth, err in self.faults)
        total = struct.calcsize(CASE_HDR) + len(body)
        hdr = struct.pack(CASE_HDR, CASE_MAGIC, CASE_VERSION, total, len(self.payload), len(self.preempt),
                          len(self.clock), len(self.entropy), len(self.faults), 0, 0)
        crc = zlib.crc32(hdr + bytes(body)) & 0xFFFFFFFF
        hdr = hdr[:24] + struct.pack("<I", crc) + hdr[28:]
        return hdr + bytes(body)

    @classmethod
    def decode(cls, data):
        data = bytes(data)
        hs = struct.calcsize(CASE_HDR)
        if len(data) < hs:
            raise ValueError("short case")
        magic, ver, total, plen, npre, nclk, nent, nflt, crc, _ = struct.unpack(CASE_HDR, data[:hs])
        if magic != CASE_MAGIC or ver != CASE_VERSION or total != len(data):
            raise ValueError("bad case header")
        z = data[:24] + b"\0\0\0\0" + data[28:]
        if zlib.crc32(z) & 0xFFFFFFFF != crc:
            raise ValueError("bad case crc")
        off = hs
        payload = data[off:off + plen]
        off += _pad8(plen)
        pre = [struct.unpack_from("<I", data, off + 4 * i)[0] for i in range(npre)]
        off += _pad8(4 * npre)
        clk = [struct.unpack_from("<q", data, off + 8 * i)[0] for i in range(nclk)]
        off += 8 * nclk
        ent = [struct.unpack_from("<Q", data, off + 8 * i)[0] for i in range(nent)]
        off += 8 * nent
        flt = [struct.unpack_from("<IIi", data, off + 16 * i) for i in range(nflt)]
        return cls(payload, pre, clk, ent, flt)


class Shm:
    """The shared region, as a file the host and QEMU both map."""

    def __init__(self, path, create=True):
        self.path = path
        if create:
            with open(path, "wb") as f:
                f.truncate(FZ_SHM_SIZE)
        self.f = open(path, "r+b")
        self.m = mmap.mmap(self.f.fileno(), FZ_SHM_SIZE)
        if create:
            self.set("magic", FZ_MAGIC)
            self.set("version", FZ_VERSION)

    _CT = {"<I": ctypes.c_uint32, "<i": ctypes.c_int32, "<Q": ctypes.c_uint64}

    def _word(self, field):
        off, fmt = CTRL[field]
        return self._CT[fmt].from_buffer(self.m, FZ_CTRL_OFF + off)

    def get(self, field):
        # One aligned load or store per field (ctypes), never a byte at a
        # time: the guest polls run_seq while the host writes it.
        return self._word(field).value

    def set(self, field, value):
        self._word(field).value = value

    def coverage(self):
        return bytes(self.m[FZ_COV_OFF:FZ_COV_OFF + FZ_COV_SIZE])

    def crash(self):
        vals = struct.unpack_from(CRASH_FMT, self.m, FZ_CRASH_OFF)
        return dict(zip(CRASH_FIELDS, vals))

    def guest_ready(self):
        return self.get("guest_magic") == FZ_MAGIC

    def publish(self, raw, run_seq=None, version=None, input_len=None):
        """Write a test case (bytes of a fuzz-case.v1, or anything, for the
        malformed-header tests) and publish its run. Returns the run_seq."""
        if len(raw) > FZ_INPUT_MAX:
            raw = raw[:FZ_INPUT_MAX]
        self.m[FZ_INPUT_OFF:FZ_INPUT_OFF + len(raw)] = raw
        self.set("input_len", len(raw) if input_len is None else input_len)
        self.set("version", FZ_VERSION if version is None else version)
        seq = self.get("done_seq") + 1 if run_seq is None else run_seq
        self.set("run_seq", seq)          # last: the guest polls it
        return seq

    def wait_done(self, seq, timeout):
        # A short run is over within a sleep's own overhead: poll first,
        # unless this is the CPU the machine has to run on.
        t = time.perf_counter()
        spin, deadline = t + (0.002 if len(os.sched_getaffinity(0)) > 1 else 0), t + timeout
        word = self._word("done_seq")
        while word.value != seq:
            t = time.perf_counter()
            if t > deadline:
                return False
            if t > spin:
                time.sleep(0.0001)
        return True

    def result(self):
        r = {k: self.get(k) for k in ("exit_reason", "flush_disk_flag", "error", "edges", "execs",
                                      "reset_ns", "pinned_epoch", "base_checksum", "done_seq")}
        r["exit"] = EXIT_NAMES.get(r["exit_reason"], "?")
        if r["exit_reason"] in (EXIT_CRASH, EXIT_ASSERT, EXIT_TIMEOUT):
            r["crash"] = self.crash()
        return r

    def close(self):
        import gc
        gc.collect()          # ctypes views must be gone before the map closes
        try:
            self.m.close()
        except BufferError:
            pass
        self.f.close()


def qemu_bin():
    return os.environ.get("QEMU", "qemu-system-x86_64")


# For a recording, which may be a stranger's: a network card that is connected to nothing. Not "-nic none"
# alone: a program that used the network replays only on a machine that has a card.
NO_NETWORK = ["-nic", "none", "-device", "e1000"]


def accel_args(recorded=None):
    """QEMU_ACCEL decides. Without it, a recording made under KVM (`recorded`, from
    a bundle's manifest) gets KVM where there is one: its programs saw that CPU."""
    want = os.environ.get("QEMU_ACCEL") or (recorded if os.access("/dev/kvm", os.R_OK | os.W_OK) else None)
    return ["-enable-kvm", "-cpu", "host"] if want == "kvm" else []


class Machine:
    """A Laplace machine running a fuzz target, with the region attached."""

    def __init__(self, run, workdir=None, append="", kernel=None, disk_size=1 << 30, memory="256M",
                 log=None, initrd=None):
        self.dir = workdir or tempfile.mkdtemp(prefix="laplace-fuzz-")
        self.disk = os.path.join(self.dir, "disk.img")
        self.shm_path = os.path.join(self.dir, "fuzz.shm")
        self.log_path = log or os.path.join(self.dir, "console.log")
        with open(self.disk, "wb") as f:
            f.truncate(disk_size)
        self.shm = Shm(self.shm_path)
        kernel = kernel or default_kernel()
        initrd = initrd if initrd is not None else default_seed()
        args = [qemu_bin(), *accel_args(), "-m", memory, "-display", "none", "-no-reboot", "-nic", "none",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-kernel", kernel, "-append", f"run={run} {append} exit".strip(),
                *(["-initrd", initrd] if initrd else []),
                "-drive", f"file={self.disk},format=raw,if=ide,index=0",
                "-object", f"memory-backend-file,id=ivshmem,share=on,mem-path={self.shm_path},size=2M",
                "-device", "ivshmem-plain,memdev=ivshmem",
                "-serial", f"file:{self.log_path}", "-serial", "null", "-serial", "null"]
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.STDOUT,
                                     # A supervisor that kills our process group (a Praxis worker's hard
                                     # cancel, #272) asks for QEMU to stay in it.
                                     start_new_session=os.environ.get("LAPLACE_FUZZ_SAME_GROUP") != "1")

    def console(self):
        try:
            with open(self.log_path, "rb") as f:
                return f.read().decode(errors="replace").replace("\r", "")
        except OSError:
            return ""

    def wait_ready(self, timeout=300):
        deadline = time.time() + timeout
        while not self.shm.guest_ready():
            if self.proc.poll() is not None or time.time() > deadline:
                raise RuntimeError("the guest's fuzz transport did not come up\n" + self.console()[-3000:])
            time.sleep(0.01)

    def run(self, case, timeout=120, **raw):
        """Run one test case (a FuzzCase, or bytes with raw=... for the
        malformed tests); returns the result dict, with the coverage map."""
        data = case.encode() if isinstance(case, FuzzCase) else bytes(case)
        seq = self.shm.publish(data, **raw)
        if not self.shm.wait_done(seq, timeout):
            if self.proc.poll() is not None:
                raise RuntimeError("the machine stopped\n" + self.console()[-3000:])
            raise TimeoutError(f"run {seq}: no answer in {timeout} s\n" + self.console()[-3000:])
        r = self.shm.result()
        r["coverage"] = self.shm.coverage()
        r["run_seq"] = seq
        return r

    def snapshot_disk(self, dest):
        """Copy the disk image (after a run with flush_disk_flag: the pinned
        keyframe and that iteration's journal)."""
        copy_disk(self.disk, dest)
        return dest

    def stop(self, timeout=60):
        self.shm.set("host_cmd", CMD_STOP)
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.kill()
        return self.proc.returncode

    def kill(self):
        try:
            if os.environ.get("LAPLACE_FUZZ_SAME_GROUP") == "1":
                self.proc.kill()                 # QEMU is not a group leader then
            else:
                os.killpg(self.proc.pid, 9)
        except OSError:
            pass
        self.proc.wait()

    def close(self):
        if self.proc.poll() is None:
            self.kill()
        self.shm.close()


VERIFY_RE = re.compile(r"inspect: verify rc=(-?\d+): (\d+) epochs replayed, (\d+) diverged")
END_RE = re.compile(r"inspect: recording of epochs (\d+)\.\.(\d+), \d+ processes at its end \(epoch (\d+) step (\d+)\)")


def default_kernel():
    """A release has the kernel in boot/ and the seed in seed/; a source tree in build/."""
    kernel = os.path.join(ROOT, "boot", "laplace.elf")
    return kernel if os.path.exists(kernel) else os.path.join(ROOT, "build", "laplace.elf")


def default_seed():
    for seed in (os.path.join(ROOT, "seed", "rootfs.cpio"), os.path.join(ROOT, "build", "rootfs.cpio")):
        if os.path.exists(seed):
            return seed
    return None


def libraries(program):
    """{path: the file} of the loader and libraries a program of this computer needs."""
    listed = subprocess.run(["ldd", program], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
    return {p: os.path.realpath(p) for p in sorted(set(re.findall(r"(/\S+) \(0x", listed)))}


def program_seed(program, inside, out):
    """A seed image with one program of this computer at `inside`, and the
    loader and libraries it needs at their own paths."""
    adds = [f"{os.path.realpath(program)}:{inside}"] + [f"{v}:{k}" for k, v in libraries(program).items()]
    args = [sys.executable, os.path.join(ROOT, "tools", "mkcpio.py"), os.path.join(ROOT, "no-such-directory"), out]
    for a in adds:
        args += ["--add", a]
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
    return out


def copy_disk(src, dst):
    """Copy a disk image keeping its holes: shutil.copyfile fills them in on
    some filesystems, and a 1 GiB image holds a few MiB."""
    with open(src, "rb", buffering=0) as f, open(dst, "wb", buffering=0) as g:
        size = os.fstat(f.fileno()).st_size
        g.truncate(size)
        pos = 0
        while pos < size:
            try:
                start = os.lseek(f.fileno(), pos, os.SEEK_DATA)
            except OSError as e:
                if e.errno == errno.ENXIO:          # only a hole is left
                    break
                raise
            pos = os.lseek(f.fileno(), start, os.SEEK_HOLE)
            f.seek(start)
            g.seek(start)
            left = pos - start
            while left:
                b = f.read(min(left, 1 << 20))
                if not b:
                    raise OSError(errno.EIO, f"{src} shrank while it was copied")
                view = memoryview(b)
                while view:
                    view = view[g.write(view):]
                left -= len(b)
    return dst


def verify_replay(disk, kernel=None, timeout=900, initrd=None, memory="256M", recorded=None):
    """Boot `disk` cold and re-execute every recorded epoch byte-exact.
    Returns {"ok", "rc", "epochs", "epochs_diverged", "end"}: ok only when
    the verdict is there and nothing diverged. Works on a copy: replaying
    writes nothing, but the image stays as it was saved. The seed image
    (initrd) must be the one the recording ran with: it pins it by CRC."""
    initrd = initrd if initrd is not None else default_seed()
    kernel = kernel or default_kernel()
    with tempfile.TemporaryDirectory(prefix="laplace-verify-") as d:
        img = os.path.join(d, "disk.img")
        copy_disk(disk, img)
        args = [qemu_bin(), *accel_args(recorded), "-m", memory, "-display", "none", "-no-reboot", *NO_NETWORK,
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", kernel,
                "-append", "inspect verify exit", "-drive", f"file={img},format=raw,if=ide,index=0",
                *(["-initrd", initrd] if initrd else []),
                "-serial", "stdio", "-serial", "null", "-serial", "null"]
        try:
            out = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=timeout).stdout
        except subprocess.TimeoutExpired as e:
            out = e.output or b""
    text = out.decode(errors="replace").replace("\r", "")
    m = VERIFY_RE.search(text)
    e = END_RE.search(text)
    res = {"ok": False, "rc": None, "epochs": 0, "epochs_diverged": None, "end": None, "log": text[-4000:]}
    if e:
        res["end"] = {"epoch": int(e.group(3)), "step": int(e.group(4))}
    if m:
        res["rc"], res["epochs"], res["epochs_diverged"] = int(m.group(1)), int(m.group(2)), int(m.group(3))
        res["ok"] = res["rc"] == 0 and res["epochs"] > 0 and res["epochs_diverged"] == 0
    return res


class CrashStore:
    """raw_crashes/ -> verified_crashes/ or quarantine/ (non_reproducible_fuzz_case).

    Every candidate is saved with its fuzz-case.v1, disk image, and metadata,
    then verified cold; only one that replays byte-exact is promoted."""

    def __init__(self, root, verify=verify_replay):
        self.root = root
        self.verify = verify
        for d in ("raw_crashes", "verified_crashes", "quarantine"):
            os.makedirs(os.path.join(root, d), exist_ok=True)

    def promote(self, raw):
        """Verify a crash another tool saved in raw_crashes/NAME/ (case.fc1,
        disk.img, meta.json): move it to verified_crashes/ or quarantine/."""
        import json
        name = os.path.basename(raw.rstrip("/"))
        meta = {}
        if os.path.exists(os.path.join(raw, "meta.json")):
            with open(os.path.join(raw, "meta.json")) as f:
                meta = json.load(f)
        v = self.verify(os.path.join(raw, "disk.img")) if os.path.exists(os.path.join(raw, "disk.img")) \
            else {"ok": False}
        receipt = {"name": name, "meta": meta, "verify_replay": {k: v.get(k) for k in
                                                                ("ok", "rc", "epochs", "epochs_diverged", "end")},
                   "status": "verified" if v.get("ok") else "non_reproducible_fuzz_case"}
        with open(os.path.join(raw, "replay_receipt.json"), "w") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
        dest = os.path.join(self.root, "verified_crashes" if v.get("ok") else "quarantine", name)
        if os.path.exists(dest):
            shutil.rmtree(dest)
        shutil.move(raw, dest)
        receipt["path"] = dest
        return receipt

    def submit(self, name, case, disk, meta):
        import json
        raw = os.path.join(self.root, "raw_crashes", name)
        os.makedirs(raw, exist_ok=True)
        with open(os.path.join(raw, "case.fc1"), "wb") as f:
            f.write(case.encode() if isinstance(case, FuzzCase) else case)
        copy_disk(disk, os.path.join(raw, "disk.img"))
        v = self.verify(os.path.join(raw, "disk.img"))
        receipt = {"name": name, "meta": meta, "verify_replay": {k: v.get(k) for k in
                                                                ("ok", "rc", "epochs", "epochs_diverged", "end")}}
        if v.get("ok"):
            receipt["status"] = "verified"
            dest = os.path.join(self.root, "verified_crashes", name)
        else:
            receipt["status"] = "non_reproducible_fuzz_case"
            dest = os.path.join(self.root, "quarantine", name)
        with open(os.path.join(raw, "replay_receipt.json"), "w") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
        if os.path.exists(dest):
            shutil.rmtree(dest)
        shutil.move(raw, dest)
        receipt["path"] = dest
        return receipt
