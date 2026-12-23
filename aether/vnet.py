"""Network faults, drawn at random from a seeded generator.

They are explicit lines of the plan: a run's faults are known before it starts,
so what broke it can be shrunk and kept.
"""

from .sandbox import ns, span

MS = 10**6


def _for(rng, least=50 * MS, most=8000 * MS):
    """Short ones and long ones alike."""
    return span(int(least * (most / least) ** rng.random()) // MS * MS or MS)


def draw(rng, spec):
    """One fault among the nodes spec["net"]."""
    nodes, horizon = spec["net"], ns(spec["horizon"])
    a = rng.choice(nodes)
    b = rng.choice([n for n in nodes if n != a])
    at = f"at {span(rng.randrange(horizon) // MS * MS)}"
    msg = f"msg {a}>{b} {int(2 ** (rng.random() * 9))}"
    kind = rng.choice(["cut", "cut", "isolate", "drop", "delay", "dup", "slow"])
    if kind == "cut":
        return {"when": rng.choice([at, msg]), "do": f"cut {a}{rng.choice('>-')}{b} for {_for(rng)}"}
    if kind == "isolate":
        return {"when": at, "do": f"cut {a}{rng.choice('>-')}* for {_for(rng)}"}
    if kind == "slow" and spec.get("slow", True):
        return {"when": at, "do": f"slow {a} by {_for(rng)} for {_for(rng, 50 * MS, 1500 * MS)}"}
    if kind == "drop":
        return {"when": msg, "do": "drop"}
    if kind == "dup":
        return {"when": msg, "do": "dup"}
    return {"when": msg, "do": f"delay {_for(rng)}"}
