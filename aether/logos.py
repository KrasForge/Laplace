"""A counterexample of a Logos model as faults for the real programs (#290).

A logos.counterexample-v1 is a run of a model that breaks a property: a list of
actions and states. A binding (aether/bindings/MODEL.json) says what each action
is in a scenario:

  model, scenario   which belong together
  properties        {the model's property: the oracle that watches it here}
  run               the scenario's commands, if not its own
  actions           {action: null (the programs do it themselves) or a list of
                    steps {"when", "do"}}

In a step, {name} is a variable of the model's state after the action, {n} how
often the action has happened, {step} its index. The result is a transcript; what
the real programs make of it is for a run to tell: they hold where the model
broke, or they break the same way.
"""

import hashlib
import json
import os

from . import ROOT, sandbox, transcript
from .sandbox import SimError

CONTRACT = "logos.counterexample-v1"


def _digest(run):
    """As Logos computes it (logos/counterexample/__init__.py)."""
    body = {k: v for k, v in run.items() if k not in ("digest", "source", "minimal")}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def load(path):
    try:
        with open(path) as f:
            run = json.load(f)
    except ValueError as e:
        raise SimError(f"{path}: {e}") from None
    if isinstance(run, dict) and isinstance(run.get("counterexample"), dict):
        run = run["counterexample"]                       # inside a receipt
    if not isinstance(run, dict) or run.get("contract") != CONTRACT or not run.get("steps"):
        raise SimError(f"{path} is not a {CONTRACT}")
    if run.get("digest") != _digest(run):
        raise SimError(f"{path}: its digest does not match")
    return run


def binding(model):
    path = os.path.join(ROOT, "aether", "bindings", os.path.basename(model) + ".json")
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        raise SimError(f"no binding for the model {model!r} in aether/bindings") from None


def convert(run, bind=None, commands=None):
    """(scenario, steps, what the oracle would say if the programs broke too)"""
    bind = bind or binding(run["model"])
    if run["model"] != bind["model"]:
        raise SimError(f"the binding is for {bind['model']}, not {run['model']}")
    oracle = bind["properties"].get(run["property"])
    if not oracle:
        raise SimError(f"{bind['model']}: no oracle here watches {run['property']}")
    scn = sandbox.Scenario.load(bind["scenario"])
    if commands or bind.get("run"):
        scn = scn.variant(run=commands or bind["run"])
    steps, count = [], {}
    for s in run["steps"]:
        name = s["action"]
        if name is None:
            continue
        if name not in bind["actions"]:
            raise SimError(f"{bind['model']}: the binding does not know the action {name}")
        count[name] = count.get(name, 0) + 1
        for t in bind["actions"][name] or []:
            values = {**s["state"], "n": count[name], "step": s["index"]}
            try:
                step = {k: t[k].format(**values) for k in ("when", "do")}
            except KeyError as e:
                raise SimError(f"{bind['model']}: {name}: the state has no {e}") from None
            if step not in steps:
                steps.append(step)
    return scn, steps, {"oracle": oracle, "node": 0, "at_ns": 0, "text": f"{run['model']} breaks {run['property']}"}


def as_transcript(run, seed=1, bind=None, commands=None):
    scn, steps, expected = convert(run, bind, commands)
    return scn, transcript.make(scn, seed, steps, expected,
                                source={"counterexample": run["digest"], "model": run["model"], "property": run["property"]})
