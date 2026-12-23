"""laplace.fault-transcript-v1: the faults that break a scenario (#290).

A seed alone does not survive a rebuild: the programs' work shifts, and the
seed's faults fall somewhere else. A transcript has the faults themselves, each
tied to what the programs do (the third rename, the 17th message from 1 to 2, a
line) or to the virtual clock, and only the ones that matter: shrink() removes
the rest.
"""

import concurrent.futures
import hashlib
import json
import os
import random
import re

from . import sandbox, vdisk, vnet
from .sandbox import SimError
import laplace_bundle as lb

SCHEMA = "laplace.fault-transcript-v1"


def draw(scn, seed, count):
    """`count` faults for the scenario: a function of the seed."""
    spec = {"horizon": "20s", "net": list(range(1, len(scn.run) + 1)), **scn.faults}
    rng = random.Random(f"laplace-faults-{seed}")
    kinds = [vnet.draw] * (len(spec["net"]) > 1) + [vdisk.draw] * bool(spec.get("power") or spec.get("pause"))
    if not kinds:
        raise SimError(f"{scn.name}: its `faults` leaves none to draw")
    return [rng.choice(kinds)(rng, spec) for _ in range(count)]


def same(a, b):
    """The same rule broken: what a shrunk run must still do."""
    return bool(a and b) and a["oracle"] == b["oracle"]


def anchor(step, lines):
    """A timed step tied to the line a node printed last before it instead, or
    None: the line comes when the program gets there, however long that takes
    after a rebuild."""
    if not step["when"].startswith("at "):
        return None
    before = [x for x in lines if x[1] and x[0] <= sandbox.ns(step["when"][3:])]
    if not before:
        return None
    _, node, text = before[-1]
    text = re.split(r'["\\]', text)[0][:47].rstrip()
    if len(text) < 4 or not text.isascii():
        return None
    nth = sum(x[1] == node and text in x[2] for x in before)
    return {"when": f'say {node} {nth} "{text}"', "do": step["do"]}


def shrink(scn, seed, steps, violation, pool, log=lambda s: None, **kw):
    """The fewest of `steps` that still break the same rule, by hierarchical
    delta debugging: whole kinds of fault first, then ever smaller runs of
    them, then each one's duration, then what it is tied to. Returns (steps, runs)."""
    runs = 0

    def fails(cand):
        return same(sandbox.run(scn, seed, cand, **kw).violation, violation)

    def first(cands):
        """The first candidate that fails; a batch runs side by side."""
        nonlocal runs
        width = pool._max_workers
        for i in range(0, len(cands), width):
            batch = cands[i:i + width]
            runs += len(batch)
            for c, bad in zip(batch, pool.map(fails, batch)):
                if bad:
                    return c
        return None

    def kind(s):
        return s["when"].split()[0], s["do"].split()[0]

    if first([[]]) is not None:
        return [], runs                          # the seed alone does it
    # Faults after the violation cannot matter.
    late = [s for s in steps if s["when"].startswith("at ") and sandbox.ns(s["when"][3:]) > violation["at_ns"]]
    if late:
        early = [s for s in steps if s not in late]
        steps = first([early]) or steps
    # Kinds, the most common first.
    for k in sorted({kind(s) for s in steps}, key=lambda k: -sum(kind(s) == k for s in steps)):
        rest = [s for s in steps if kind(s) != k]
        if len(rest) < len(steps):
            steps = first([rest]) or steps
    n = 2
    while len(steps) > 1:
        size = -(-len(steps) // n)
        parts = [steps[i:i + size] for i in range(0, len(steps), size)]
        cands = (parts if n == 2 or len(steps) > 64 else []) + \
            [[s for j, p in enumerate(parts) if j != i for s in p] for i in range(len(parts))]
        hit = first([c for c in cands if len(c) < len(steps)])
        if hit is not None:
            log(f"{len(hit)} faults still do it")
            n = 2 if len(hit) <= size else max(2, n - 1)
            steps = hit
        elif size == 1:
            break
        else:
            n = min(len(steps), n * 2)
    # Shorter faults, and rounder: each by itself, while it still fails.
    for i in range(len(steps)):
        cands = []
        for d in ("100ms", "1s", "5s"):
            do = re.sub(r"\bfor \d+[a-z]+$", f"for {d}", steps[i]["do"])
            if do != steps[i]["do"] and sandbox.ns(d) < sandbox.ns(steps[i]["do"].split()[-1]):
                cands.append(steps[:i] + [{**steps[i], "do": do}] + steps[i + 1:])
        steps = (first(cands) if cands else None) or steps
    for i in range(len(steps)):
        if steps[i]["when"].startswith("at "):
            runs += 1
            tied = anchor(steps[i], sandbox.run(scn, seed, steps, **kw).lines)
            steps = (first([steps[:i] + [tied] + steps[i + 1:]]) if tied else None) or steps
    return steps, runs


def programs(scn):
    return [{"path": k, "sha256": lb.sha256_file(v), "build_id": (lb.elf_info(open(v, "rb").read()) or {}).get("build_id")}
            for k, v in sorted(scn.files().items())]


def digest(t):
    body = {k: v for k, v in t.items() if k != "digest"}
    return "sha256:" + hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def make(scn, seed, steps, violation, **more):
    t = {"schema": SCHEMA, "scenario": scn.d, "seed": seed, "steps": list(steps), "violation": violation,
         "programs": programs(scn), **more}
    t["digest"] = digest(t)
    return t


WHEN = re.compile(r'(at \d+[a-z]+|msg \d+>\d+ \d+|disk \d+ (write|fsync|rename|create|unlink) \d+|say (\d+|\*) \d+ "[^"\n]{1,47}")\Z')
DO = re.compile(r"((cut|heal|power|kill|pause|skew|slow|delay|reseed) [-+*>0-9a-z ]{1,60}|drop|dup)\Z")


def load(path):
    try:
        with open(path) as f:
            t = json.load(f)
    except ValueError as e:
        raise SimError(f"{path}: {e}") from None
    if not isinstance(t, dict) or t.get("schema") != SCHEMA:
        raise SimError(f"{path} is not a {SCHEMA}")
    if t.get("digest") != digest(t):
        raise SimError(f"{path}: its digest does not match: it was changed or damaged")
    for s in t["steps"]:
        if set(s) != {"when", "do"} or not WHEN.match(s["when"]) or not DO.match(s["do"]):
            raise SimError(f"{path}: not a step: {s}")
    return t


def save(t, path):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(t, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def scenario(t, base=sandbox.ROOT, image=None):
    """The transcript's scenario; image: other files for its programs.

    A transcript may be a stranger's. A file of this computer that it names is
    taken only if it is the one the transcript was made with, by its hash;
    another one, such as the program built again, has to be named in `image`."""
    d = dict(t["scenario"])
    if image:
        d["image"] = {**d.get("image", {}), **image}
    scn = sandbox.Scenario(d, base)
    known = {p.get("path"): p.get("sha256") for p in t.get("programs", [])}
    for inside, path in scn.files().items():
        if inside not in (image or {}) and (not os.path.isfile(path) or lb.sha256_file(path) != known.get(inside)):
            raise SimError(f"{inside}: {path} is not the file this transcript was made with; "
                           f"--image {inside}=FILE says which one to use")
    return scn


def replay(t, scn, seeds=0, pool=None, **kw):
    """(the run with the transcript's seed, how many of `seeds` other seeds
    break the same rule too)."""
    r = sandbox.run(scn, t["seed"], t["steps"], **kw)
    others = 0
    if seeds:
        with concurrent.futures.ThreadPoolExecutor(1) if pool is None else _borrow(pool) as p:
            others = sum(same(x.violation, t["violation"])
                         for x in p.map(lambda s: sandbox.run(scn, s, t["steps"], **kw),
                                        range(t["seed"] + 1, t["seed"] + 1 + seeds)))
    return r, others


class _borrow:
    def __init__(self, pool):
        self.pool = pool

    def __enter__(self):
        return self.pool

    def __exit__(self, *a):
        return False


def record(t, scn, out, kernel=None, **kw):
    """Record the transcript's run and pack it into the bundle `out`, verified
    by a cold boot. Returns (run, the bundle's manifest)."""
    disk, seed = out + ".disk", out + ".seed"
    try:
        r = sandbox.run(scn, t["seed"], t["steps"], kernel=kernel, disk=disk, keep_seed=seed, **kw)
        if not same(r.violation, t["violation"]):
            raise SimError("the recorded run does not break the rule")
        man = lb.pack(out, disk, kernel=kernel, seed=seed, memory=scn.memory, append=sandbox.append_line(scn, t["seed"]),
                      extra={"tool": "laplace-sim", "transcript": t["digest"]})
        return r, man
    finally:
        for p in (disk, seed):
            if os.path.exists(p):
                os.unlink(p)
