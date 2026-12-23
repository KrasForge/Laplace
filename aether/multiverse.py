"""Many futures from deep states (#292).

A bug that takes four faults in the right order is hopeless for schedules drawn
from nothing: each run has to get all four right. Here one machine keeps states
in RAM (include/core/branch.h). Whenever a run gets to a protocol state not seen
before, that state is kept, and later runs go on from there: each fault needs
to be got right only once.

What a state is, is said by the scenario's `states`: regular expressions for the
lines that name one ("promised gen=2"). A state of the cluster is, for each
node, its last such line and what a fault does to it now; which node is which
does not matter, and numbers count from the largest.

Every state has the plan that leads to it, so what is found is an ordinary
transcript: it is run again from a cold boot before anybody hears of it.
"""

import os
import random
import re
import subprocess
import tempfile
import shutil

from . import ROOT, oracles, sandbox, transcript
from .sandbox import SimError, ns, span
import laplace_fuzz_proto as lfp

MS = 10**6


class Machine:
    """A machine that goes on from any state it has kept."""

    def __init__(self, scn, seed=1, kernel=None):
        self.scn, self.seed = scn, seed
        self.dir = tempfile.mkdtemp(prefix="laplace-explore-")
        image = sandbox.write_seed(scn, [], self.dir)
        disk, shm = os.path.join(self.dir, "disk.img"), os.path.join(self.dir, "shm")
        with open(disk, "wb") as f:
            f.truncate(1 << 30)
        self.shm = lfp.Shm(shm)
        self.log = open(os.path.join(self.dir, "console"), "w+b")
        self.proc = subprocess.Popen(
            [lfp.qemu_bin(), *lfp.accel_args(), "-m", "768M", "-display", "none", "-no-reboot", "-nic", "none",
             "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
             "-kernel", kernel or lfp.default_kernel(), "-initrd", image,
             "-append", sandbox.append_line(scn, seed, "explore"),
             "-drive", f"file={disk},format=raw,if=ide,index=0,media=disk,cache=unsafe",
             "-object", f"memory-backend-file,id=ivshmem,share=on,mem-path={shm},size=2M",
             "-device", "ivshmem-plain,memdev=ivshmem", "-serial", "stdio", "-serial", "null", "-serial", "null"],
            stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)

    def ask(self, text, timeout=60):
        seq = self.shm.publish(lfp.FuzzCase(text.encode()).encode())
        for _ in range(int(timeout)):
            if self.shm.wait_done(seq, 1):
                break
            if self.proc.poll() is not None:
                raise SimError("the machine stopped:\n" + self.console()[-2000:])
        else:
            raise SimError(f"no answer in {timeout} s:\n" + self.console()[-2000:])
        r = self.shm.result()
        if r["exit_reason"]:
            raise SimError("the machine refused: " + text.split("\n")[0] + "\n" + self.console()[-1000:])
        return r

    def console(self):
        self.log.flush()
        with open(self.log.name, "rb") as f:
            return f.read().decode(errors="replace").replace("\r", "")

    def go(self, base, until, steps, keep=False):
        """(what the nodes said from `base` on, the time it stopped, whether the
        plan's end was reached, the state kept or None)"""
        r = self.ask(f"{'keep' if keep else 'go'} {base} {until}\n" + self.scn.plan(steps))
        text = self.shm.coverage().split(b"\0", 1)[0].decode(errors="replace")
        return sandbox.Run(text, False), r["execs"], bool(r["base_checksum"]), r["pinned_epoch"] if keep else None

    def drop(self, base):
        self.ask(f"drop {base}\n")

    def close(self):
        self.shm.set("host_cmd", lfp.CMD_STOP)
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, 9)
        self.proc.wait()
        self.shm.close()
        self.log.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class State:
    def __init__(self, base, at, steps, lines):
        self.base, self.at, self.steps, self.lines, self.tries = base, at, steps, lines, 0


def signature(scn, lines, steps, at):
    """The cluster's state, as the scenario's `states` tell it."""
    last = {n: "" for n in range(1, len(scn.run) + 1)}
    for _, n, text in lines:
        for p in scn.states if n else ():
            m = re.search(p, text)
            if m:
                last[n] = m[0]
    top = max((int(x) for t in last.values() for x in re.findall(r"\d+", t)), default=0)
    under = {n: set() for n in last}
    for s in steps:
        what, *rest = s["do"].split()
        m = re.search(r" for (\d+[a-z]+)$", s["do"])
        if what in ("reseed", "heal") or not m or not s["when"].startswith("at "):
            continue
        # Its messages are late for as long as they were made late.
        late = re.search(r" by (\d+[a-z]+)", s["do"])
        if ns(s["when"][3:]) + ns(m[1]) + (ns(late[1]) if late else 0) > at:
            for n in re.findall(r"\d+", rest[0]):
                under[int(n)].add(what)
    return tuple(sorted((re.sub(r"\d+", lambda x: str(top - int(x[0])), last[n]), *sorted(under[n])) for n in last))


class Explorer:
    def __init__(self, scn, seed=1, kernel=None, most=400):
        if not scn.states:
            raise SimError(f"{scn.name}: its `states` must say which lines name a state")
        self.scn, self.seed, self.most, self.runs = scn, seed, most, 0
        self.rng = random.Random(f"laplace-explore-{seed}")
        self.end = min(ns(e) for e in scn.end if re.fullmatch(r"\d+[a-z]+", e))
        self.machine = Machine(scn, seed, kernel)
        root = State(0, 0, [], [])
        self.states, self.seen = [root], {signature(scn, [], [], 0)}

    def close(self):
        self.machine.close()

    def _fault(self, at):
        """One fault that begins at `at`."""
        spec, rng = self.scn.faults, self.rng
        long, n = span(int(200 * MS * 40 ** rng.random()) // MS * MS), None
        kinds = [k for k in ("power", "pause") if spec.get(k)] + ["slow", "cut", "cut"] * (len(self.scn.run) > 1)
        kind = rng.choice(kinds)
        n = rng.choice(spec.get(kind) or spec.get("net") or list(range(1, len(self.scn.run) + 1)))
        do = {"power": f"power {n} for {span(rng.choice([100, 300, 1000]) * MS)}",
              "pause": f"pause {n} for {long}", "slow": f"slow {n} by {long} for 1s",
              "cut": f"cut {n}-* for {long}"}[kind]
        return {"when": f"at {span(at)}", "do": do}

    def step(self):
        """One run from some state: the transcript's (steps, violation), or None."""
        rng = self.rng
        pool = rng.sample(self.states, min(8, len(self.states)))
        s = min(pool, key=lambda x: x.tries / (1 + len(x.steps)))
        s.tries += 1
        start, steps = s.at + MS, list(s.steps)
        for _ in range(rng.choice([0, 1, 1, 2])):
            steps.append(self._fault((start + int(rng.random() ** 2 * 1000 * MS)) // MS * MS + MS))
        if len(steps) > len(s.steps):
            steps.append({"when": f"at {span(start // MS * MS + MS)}", "do": f"reseed {rng.randrange(1, 1 << 32)}"})
        until = min(start + int(100 * MS * 30 ** rng.random()), self.end)
        run, at, ended, _ = self.machine.go(s.base, until, steps)
        self.runs += 1
        run.lines = s.lines + run.lines
        run.violation = oracles.judge(self.scn, run)
        if run.violation:
            return steps, run.violation
        sig = signature(self.scn, run.lines, steps, at)
        if ended or sig in self.seen or until >= self.end:
            return None
        self.seen.add(sig)
        run, at, ended, base = self.machine.go(s.base, until, steps, keep=True)
        self.runs += 1
        if not base:
            return None
        if len(self.states) >= self.most:
            old = max(self.states[1:], key=lambda x: x.tries)
            self.states.remove(old)
            self.machine.drop(old.base)
        self.states.append(State(base, at, steps, s.lines + run.lines))
        return None
