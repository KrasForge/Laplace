"""A scenario, and one run of it.

A scenario (aether/scenarios/*.json) says what runs and what must hold:

  name      its name
  run       one command per node, from node 1
  end       when a run ends: "node 2", "fail", a time such as "1m"
  latency   the least and most time a message takes (default 500us 5ms)
  image     {path in the machine: file on this computer}: programs, data
  oracles   names from aether/oracles.py; "never": regular expressions that no
            line may match
  faults    what vnet.py and vdisk.py may draw: {"horizon": "20s",
            "net": [nodes], "disk": [nodes], "power": [nodes], "pause": [nodes],
            "slow": true}
  states    regular expressions for the lines that name a state of the protocol,
            for laplace-sim explore (aether/multiverse.py)
"""

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

from . import ROOT, oracles
import laplace_fuzz_proto as lfp

UNITS = {"h": 3600 * 10**9, "m": 60 * 10**9, "s": 10**9, "ms": 10**6, "us": 10**3, "ns": 1}
LINE = re.compile(r"^(\d+)\.(\d{9}) (sim|n(\d+))\| (.*)$")
STOP = re.compile(r"monitor: stopped \((.*)\) at epoch (\d+) step (\d+);")


class SimError(Exception):
    pass


def ns(text):
    m = re.fullmatch(r"(\d+)(h|m|s|ms|us|ns)", text)
    if not m:
        raise SimError(f"not a duration: {text!r}")
    return int(m[1]) * UNITS[m[2]]


def span(n):
    """Nanoseconds as plan text."""
    for u, k in UNITS.items():
        if n and n % k == 0:
            return f"{n // k}{u}"
    return "0ns"


class Scenario:
    def __init__(self, d, base=ROOT):
        known = {"name", "run", "end", "latency", "image", "oracles", "never", "faults", "env", "memory", "about", "states"}
        if not isinstance(d, dict) or set(d) - known or not d.get("run") or not d.get("name"):
            raise SimError(f"a scenario needs a name and run, and may have only: {', '.join(sorted(known))}")
        self.d, self.base = d, base
        self.name, self.run, self.end = d["name"], list(d["run"]), list(d.get("end", ["1m"]))
        self.latency, self.env = d.get("latency", "500us 5ms"), d.get("env", "")
        self.memory, self.image = d.get("memory", "256M"), dict(d.get("image", {}))
        self.oracles, self.never = list(d.get("oracles", ["healthy"])), list(d.get("never", []))
        self.faults, self.states = d.get("faults", {}), list(d.get("states", []))
        if any("," in r or '"' in r for r in self.run) or not any(re.fullmatch(r"\d+[a-z]+", e) for e in self.end):
            raise SimError("a command may not hold a comma or a quote, and `end` needs a time")
        oracles.check_names(self.oracles)

    @classmethod
    def load(cls, name):
        """By its name in aether/scenarios, or a file."""
        path = name if name.endswith(".json") else os.path.join(ROOT, "aether", "scenarios", name + ".json")
        try:
            with open(path) as f:
                return cls(json.load(f), os.path.dirname(os.path.abspath(path)) if name.endswith(".json") else ROOT)
        except FileNotFoundError:
            raise SimError(f"no scenario {name!r}") from None
        except ValueError as e:
            raise SimError(f"{path}: {e}") from None

    def variant(self, **change):
        return Scenario({**self.d, **change}, self.base)

    def files(self):
        """{path in the machine: file here}"""
        return {k: v if os.path.isabs(v) else os.path.join(self.base, v) for k, v in self.image.items()}

    def plan(self, steps):
        """steps: [{"when":, "do":}]"""
        head = [f"latency {self.latency}", *(f"end {e}" for e in self.end)]
        return "\n".join(head + [f"{s['when']}: {s['do']}" for s in steps]) + "\n"


class Run:
    """What a run did. lines: [(ns, node or 0 for the simulator, text)]."""

    def __init__(self, text, late):
        self.text = text
        self.lines = []
        for x in text.split("\n"):
            m = LINE.match(x)
            if m:
                self.lines.append((int(m[1]) * 10**9 + int(m[2]), int(m[4] or 0), m[5]))
        m = STOP.search(text)
        self.stop, self.epoch, self.step = (m[1], int(m[2]), int(m[3])) if m else (None, None, None)
        self.late = late
        self.violation = None            # {"oracle", "node", "at_ns", "text"}

    def log(self):
        return "\n".join(f"{t // 10**9}.{t % 10**9:09d} {'n%d' % n if n else 'sim'}| {x}" for t, n, x in self.lines)

    def digest(self):
        return hashlib.sha256(self.log().encode()).hexdigest()


def write_seed(scn, steps, directory):
    """The machine's seed image: the scenario's files, its libraries, and the plan."""
    plan = os.path.join(directory, "sim.plan")
    with open(plan, "w") as f:
        f.write(scn.plan(steps))
    add = {"/etc/sim.plan": plan}
    for inside, path in scn.files().items():
        if not os.path.isfile(path):
            raise SimError(f"{scn.name}: no file {path}")
        add[inside] = path
        add.update(lfp.libraries(path))
    out = os.path.join(directory, "seed.cpio")
    root = os.path.join(directory, "root")
    os.makedirs(root, exist_ok=True)
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "mkcpio.py"), root, out,
                    *(x for k, v in add.items() for x in ("--add", f"{v}:{k}"))], check=True, stdout=subprocess.DEVNULL)
    return out


def append_line(scn, seed, more=""):
    env = f' env="{scn.env}"' if scn.env else ""
    return f'nodes sim_seed={seed} run="{",".join(scn.run)}"{env} exit{" " + more if more else ""}'


def run(scn, seed, steps=(), kernel=None, timeout=60, disk=None, more="", keep_seed=None):
    """One run, judged by the scenario's oracles. disk: record to this file."""
    d = tempfile.mkdtemp(prefix="laplace-sim-")
    try:
        image = write_seed(scn, steps, d)
        args = [lfp.qemu_bin(), *lfp.accel_args(), "-m", scn.memory, "-display", "none", "-no-reboot", "-nic", "none",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-kernel", kernel or lfp.default_kernel(), "-initrd", image,
                "-append", append_line(scn, seed, more), "-serial", "stdio", "-serial", "null", "-serial", "null"]
        if disk:
            with open(disk, "wb") as f:
                f.truncate(1 << 30)
            args += ["-drive", f"file={disk},format=raw,if=ide,index=0,media=disk,cache=unsafe"]
        # The limit is on the time it computes: on a busy computer a good run can take long. (SIGXCPU ends it.)
        args = ["sh", "-c", f'ulimit -c 0; ulimit -S -t {int(timeout)}; exec "$@"', "sh", *args]
        try:
            p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=20 * timeout)
            out, late = p.stdout, p.returncode == -signal.SIGXCPU
        except subprocess.TimeoutExpired as e:
            out, late = e.stdout or b"", True
        r = Run(out.decode(errors="replace").replace("\r", ""), late)
        if not r.stop and not late:
            raise SimError(f"{scn.name}: the machine did not run:\n" + r.text[-1500:])
        r.violation = oracles.judge(scn, r)
        if keep_seed:
            shutil.copy(image, keep_seed)
        return r
    finally:
        shutil.rmtree(d, ignore_errors=True)
