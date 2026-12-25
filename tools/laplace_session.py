"""One program of this computer in a machine of its own (#265), for tools/laplace-session and
tools/laplace-check.

The program is not trusted: it is only read here, never started. So its libraries come from its ELF headers
and ldconfig's list, and not from ldd, which can run it. In QEMU it has no network.

Standard library only.
"""

import ctypes
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import laplace_fuzz_proto as lfp  # noqa: E402

STOP = re.compile(r"monitor: stopped \((.*)\) at epoch (\d+) step (\d+);")
WORD = re.compile(r"[^\s\",\x00-\x1f\x7f]+\Z")          # an argument on the kernel's command line: run="PROGRAM ARG,NEXT"
LOADERS = ("ld-linux-x86-64.so.2", "ld-musl-x86_64.so.1")
EXITED = re.compile(r"exit: pid \d+ is the last process and is exiting\Z")
SOCKET_MAX = 107                                          # sun_path, without its end


class SessionError(Exception):
    pass


def good_stop(stop, stop_after):
    """Whether a program that stopped like this did what it should: it ended with status 0, or it had no end
    and was still running after `stop_after` keyframes."""
    return bool(EXITED.match(stop) or (stop_after and stop.startswith("interrupt: ")))


def copy_from(workspace, name, to):
    """Copy a file out of a directory whose content is not trusted: no part of `name` may be a link."""
    parts = name.split("/") if isinstance(name, str) else []
    if not parts or "\0" in name or any(p in ("", ".", "..") for p in parts):
        raise SessionError(f"not a path in the workspace: {name!r}")
    at = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (0 if last else os.O_DIRECTORY)
            below = os.open(part, flags, dir_fd=at)
            os.close(at)
            at = below
        if not stat.S_ISREG(os.fstat(at).st_mode):
            raise SessionError(f"not a file: {name}")
        with open(at, "rb", closefd=False) as src, open(to, "xb") as dst:
            shutil.copyfileobj(src, dst)
    except OSError as e:
        raise SessionError(f"{name}: {e.strerror}") from None
    finally:
        os.close(at)


# ---- What a program needs ----

def _cstr(data, at):
    return data[at:data.index(b"\0", at)].decode()


def elf_needs(path):
    """(its loader or None, the names of its libraries) from an x86-64 ELF file's headers."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != 62:
            raise ValueError
        phoff, = struct.unpack_from("<Q", data, 32)
        size, count = struct.unpack_from("<HH", data, 54)
        heads = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * size) for i in range(count)]
        loader, names, strings, at = None, [], None, None
        for kind, _, off, _, _, filesz, _, _ in heads:
            if kind == 3:
                loader = _cstr(data, off)
            if kind == 2:
                at = [struct.unpack_from("<QQ", data, p) for p in range(off, off + filesz - 15, 16)]
        for tag, value in at or ():
            if tag == 0:
                break
            if tag == 1:
                names.append(value)
            if tag == 5:
                strings = next(off + value - vaddr for kind, _, off, vaddr, _, filesz, _, _ in heads
                               if kind == 1 and vaddr <= value < vaddr + filesz)
        return loader, [_cstr(data, strings + n) for n in names]
    except (ValueError, struct.error, StopIteration, TypeError, OverflowError):
        raise SessionError(f"{os.path.basename(path)}: not an x86-64 ELF program") from None


def installed_libraries():
    """{name: path} of the x86-64 libraries that the loader of this computer finds."""
    tool = shutil.which("ldconfig") or shutil.which("ldconfig", path="/usr/sbin:/sbin")
    text = subprocess.run([tool, "-p"], stdout=subprocess.PIPE, text=True, check=True).stdout if tool else ""
    found = {}
    for name, path in re.findall(r"^\s+(\S+) \([^)]*x86-64[^)]*\) => (/\S+)$", text, re.M):
        found.setdefault(name, path)
    return found


def closure(program):
    """[(file here, path in the machine)] of the loader and the libraries the program needs."""
    loader, names = elf_needs(program)
    if loader is None:
        return []
    if os.path.basename(loader) not in LOADERS or not os.path.isfile(loader):
        raise SessionError(f"{os.path.basename(program)} wants the loader {loader}, which is not this computer's")
    known, adds, seen = installed_libraries(), {loader: os.path.realpath(loader)}, set()
    while names:
        name = names.pop()
        if name in seen or name == os.path.basename(loader):
            continue
        seen.add(name)
        if name not in known:
            if "musl" in loader and name.startswith("libc."):
                continue                                  # musl's loader is its libc
            raise SessionError(f"{os.path.basename(program)} needs {name}, which is not installed")
        adds[known[name]] = os.path.realpath(known[name])
        names += elf_needs(known[name])[1]
    return [(here, inside) for inside, here in sorted(adds.items())]


# ---- The machine ----

def _end_with_parent():
    """In the child: a killed session leaves no machine behind."""
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)            # PR_SET_PDEATHSIG


class Session:
    """A machine that records PROGRAM until it stops. `dir` gets the seed image, the disk, the console,
    and with `debug` the sockets of gdb (COM2) and MCP (COM3)."""

    def __init__(self, program, args=(), dir=None, memory="256M", seed=None, stop_after=0, beside=(), files=(),
                 debug=True, append=""):
        inside = "/bin/" + re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(program))
        for word in args:
            if not WORD.match(word):
                raise SessionError(f"an argument cannot hold spaces, commas or quotes: {word!r}")
        for name in beside:
            if not re.fullmatch(r"[a-z0-9_]+", name):
                raise SessionError(f"not a program of Laplace's own: {name!r}")
        run = ",".join([" ".join([inside, *args]), *beside])
        if len(run) > 511:
            raise SessionError("the command line is longer than 511 bytes")
        for _, to in files:
            if not re.fullmatch(r"/[^:\0]+", to) or ".." in to.split("/"):
                raise SessionError(f"not a path in the machine: {to!r}")
        self.run, self.proc = run, None
        self.dir = tempfile.mkdtemp(prefix="laplace-session-", dir=dir)
        try:
            self.disk, self.seed_image, self.console = (self.path(n) for n in ("disk.img", "seed.cpio", "console.log"))
            self.gdb, self.mcp = self.path("gdb.sock"), self.path("mcp.sock")
            if debug and len(os.fsencode(self.mcp)) > SOCKET_MAX:
                raise SessionError(f"{self.dir}: too long a path for a Unix socket; choose a shorter --dir")
            self.files = [(program, inside), *closure(program), *files]
            self._image(self.files)
            with open(self.disk, "wb") as f:
                f.truncate(1 << 30)
            self.memory = memory
            options = [f'run="{run}"', append]
            if seed is not None:
                options.append(f"sched_seed={int(seed)}")
            if stop_after:
                options.append(f"stop_after={int(stop_after)}")
            lines = [f"unix:{s.replace(',', ',,')},server=on,wait=off" for s in (self.gdb, self.mcp)] if debug else ["null"] * 2
            if not debug:
                options.append("exit")
            self.proc = subprocess.Popen(
                [lfp.qemu_bin(), *lfp.accel_args(), "-m", memory, "-display", "none", "-no-reboot", "-nic", "none",
                 "-monitor", "none", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                 "-kernel", lfp.default_kernel(), "-initrd", self.seed_image, "-append", " ".join(x for x in options if x),
                 "-drive", f"file={self.disk.replace(',', ',,')},format=raw,if=ide,index=0",
                 "-serial", f"file:{self.console}", "-serial", lines[0], "-serial", lines[1]],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True, preexec_fn=_end_with_parent)
        except BaseException:
            self.close()
            raise

    def path(self, name):
        return os.path.join(self.dir, name)

    def _image(self, files):
        adds = []
        for i, (here, inside) in enumerate(files):
            if ":" in here:                               # mkcpio's separator
                here = shutil.copy(here, self.path(f"file-{i}"))
            adds += ["--add", f"{here}:{inside}"]
        made = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "mkcpio.py"),
                               self.path("none"), self.seed_image, *adds], stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, text=True)
        if made.returncode:
            raise SessionError("the seed image could not be made: " + made.stderr[-300:])

    def sysroot(self):
        """The machine's files again as a directory, for gdb: through the serial port, libc alone takes seconds."""
        root = self.path("sysroot")
        for here, inside in self.files:
            to = os.path.join(root, inside.lstrip("/"))
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copyfile(here, to)
        return root

    def text(self):
        try:
            with open(self.console, errors="replace") as f:
                return f.read().replace("\r", "")
        except FileNotFoundError:
            return ""

    def output(self):
        """What the program printed: the console without the machine's own lines."""
        return "\n".join(x for x in self.text().split("\n")
                         if x and not re.match(r"(boot|timetravel|monitor|det|files|Laplace|syscall)\b", x))

    def stopped(self, timeout):
        """{"stop", "epoch", "step"} once the machine has stopped, None when it still runs after `timeout` seconds."""
        deadline = time.monotonic() + timeout
        while True:
            ended = self.proc.poll() is not None
            m = STOP.search(self.text())
            if m:
                return {"stop": m[1], "epoch": int(m[2]), "step": int(m[3])}
            if ended:
                raise SessionError("the machine did not come up:\n" + self.text()[-800:])
            if time.monotonic() > deadline:
                return None
            time.sleep(0.02)

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        shutil.rmtree(self.dir, ignore_errors=True)
