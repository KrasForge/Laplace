"""Many runs of a scenario, and what is kept of the ones that break it."""

import concurrent.futures
import os
import time

from . import multiverse, sandbox, transcript
from .sandbox import SimError
import laplace_bundle as lb


def seeds(text):
    lo, _, hi = str(text).partition("-")
    try:
        r = range(int(lo), int(hi or lo) + 1)
    except ValueError:
        raise SimError(f"seeds: A-B, not {text!r}") from None
    if not r or len(r) > 1000000:
        raise SimError("seeds: A-B, at most a million")
    return r


def sweep(scn, which, faults, pool, found=lambda seed, v: None, **kw):
    """One run for each seed, with `faults` faults drawn from it.
    "broken": [(seed, steps, violation)]."""
    t0, broken, virtual = time.time(), [], 0

    def one(seed):
        steps = transcript.draw(scn, seed, faults)
        return seed, steps, sandbox.run(scn, seed, steps, **kw)

    for seed, steps, r in pool.map(one, which):
        virtual += r.lines[-1][0] if r.lines else 0
        if r.violation:
            broken.append((seed, steps, r.violation))
            found(seed, r.violation)
    return {"schedules": len(which), "virtual_s": virtual / 1e9, "wall_s": time.time() - t0, "broken": broken}


def _explore(d, base, seed, until, kernel):
    e = multiverse.Explorer(sandbox.Scenario(d, base), seed, kernel)
    try:
        while time.time() < until:
            hit = e.step()
            if hit:
                return e.runs, len(e.states), (seed, *hit)
        return e.runs, len(e.states), None
    finally:
        e.close()


def explore(scn, seed, seconds, jobs, kernel=None):
    """`jobs` explorers side by side, until one breaks a rule or time is up."""
    t0 = time.time()
    runs = states = 0
    broken = []
    with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
        for r, s, hit in pool.map(_explore, *zip(*((scn.d, scn.base, seed + i, t0 + seconds, kernel) for i in range(jobs)))):
            runs, states = runs + r, states + s
            if hit:
                broken.append(hit)
    return {"runs": runs, "states": states, "wall_s": time.time() - t0, "broken": broken}


def one_of_each(broken):
    """The first run for each rule broken; one that took too long is no finding."""
    rules = {}
    for b in broken:
        if b[2]["oracle"] != "timeout":
            rules.setdefault(b[2]["oracle"], b)
    return list(rules.values())


def keep(scn, seed, steps, violation, out, pool, bundle=True, others=8, **kw):
    """Shrink what broke `scn`, try it on other seeds, record it, and write it
    into the directory `out`. Returns (transcript, its path)."""
    os.makedirs(out, exist_ok=True)
    small, runs = transcript.shrink(scn, seed, steps, violation, pool, **kw)
    r = sandbox.run(scn, seed, small, **kw)
    if not transcript.same(r.violation, violation):
        raise SimError(f"seed {seed}: what broke {violation['oracle']} does not break it again")
    t = transcript.make(scn, seed, small, r.violation, shrunk={"from": len(steps), "runs": runs})
    t["other_seeds"] = {"tried": others, "broken": transcript.replay(t, scn, others, pool, **kw)[1]}
    t["digest"] = transcript.digest(t)
    name = f"{scn.name}-{violation['oracle']}-{seed}"
    if bundle:
        path = os.path.join(out, name + ".laplace")
        man = transcript.record(t, scn, path, **kw)[1]
        t["bundle"] = {"file": os.path.basename(path), "sha256": lb.sha256_file(path),
                       "epochs": man["verify"]["epochs"], "epochs_diverged": man["verify"]["epochs_diverged"]}
        t["digest"] = transcript.digest(t)
    path = os.path.join(out, name + ".transcript.json")
    transcript.save(t, path)
    return t, path
