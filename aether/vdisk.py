"""Disk, power, and process faults, drawn at random from a seeded generator.

A power cut is most telling right after a disk operation, before the next one
makes it durable, so most are triggered by one."""

from .sandbox import ns, span
from .vnet import _for, MS


def draw(rng, spec):
    """One fault among the nodes spec["power"] and spec["pause"]."""
    power, pause = spec.get("power", []), spec.get("pause", [])
    at = f"at {span(rng.randrange(ns(spec['horizon'])) // MS * MS)}"
    if pause and (not power or rng.random() < 0.35):
        return {"when": at, "do": f"pause {rng.choice(pause)} for {_for(rng)}"}
    n = rng.choice(power)
    if rng.random() < 0.7:
        op = rng.choice(["write", "fsync", "rename", "rename", "create"])
        at = f"disk {n} {op} {int(2 ** (rng.random() * spec.get('ops', 6)))}"
    return {"when": at, "do": f"{rng.choice(['power', 'power', 'power', 'kill'])} {n} for {_for(rng, 50 * MS, 3000 * MS)}"}
