"""The simulator's MCP tools (#293), for tools/laplace_mcp_host.py's Host."""

import concurrent.futures
import os

from . import campaign, logos, sandbox, transcript
import laplace_mcp_host as mcp

JOBS = max(1, min(8, (os.cpu_count() or 4) // 2))


def _need(cond, what):
    if not cond:
        raise mcp.ToolError(what)


def _say(v):
    return f"{v['oracle']}: node {v['node']} at {v['at_ns'] / 1e9:.6f}s: {v['text']}" if v else "every rule held"


def _steps(t):
    return "\n".join(f"  {s['when']}: {s['do']}" for s in t["steps"])


def _scenario(args):
    name = args.get("scenario")
    _need(isinstance(name, str) and name.replace("-", "").replace("_", "").isalnum(),
          "scenario: a name, one of " + ", ".join(names()))
    scn = sandbox.Scenario.load(name)
    if args.get("run"):
        _need(isinstance(args["run"], list) and all(isinstance(x, str) for x in args["run"]), "run: a list of commands")
        scn = scn.variant(run=args["run"])
    return scn


def names():
    d = os.path.join(sandbox.ROOT, "aether", "scenarios")
    return sorted(f[:-5] for f in os.listdir(d) if f.endswith(".json"))


def _guard(fn):
    def tool(host, args):
        try:
            with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
                return host.bounded(fn(host, args, pool))
        except (sandbox.SimError, ValueError) as e:
            raise mcp.ToolError(str(e)) from None
    return tool


def _out(host):
    """Where what is found goes: load_bundle must be able to open it."""
    d = os.path.join(host.bundles or host.dir, "dst")
    os.makedirs(d, exist_ok=True)
    return d


def _named(host, path):
    return os.path.relpath(path, host.bundles) if host.bundles else path


def run_dst_scenario(host, args, pool):
    scn = _scenario(args)
    which, faults = campaign.seeds(args.get("seeds", "1-50")), int(args.get("faults", 8))
    _need(len(which) <= 1000 and 0 <= faults <= 1000, "at most 1000 seeds, and 1000 faults each")
    if args.get("mode") == "explore":
        s = int(args.get("seconds", 20))
        _need(1 <= s <= 300, "seconds: 1 to 300")
        r = campaign.explore(scn, which[0], s, min(JOBS, 4))
        head = f"{scn.name}: {r['runs']} runs from {r['states']} states in {r['wall_s']:.1f}s"
    else:
        r = campaign.sweep(scn, which, faults, pool)
        head = (f"{scn.name}: {r['schedules']} schedules of {faults} faults, {r['virtual_s']:.0f} virtual seconds in "
                f"{r['wall_s']:.1f}s: {len(r['broken'])} broke a rule")
    if not r["broken"]:
        return head + ("" if "broke" in head else ": every rule held")
    parts = [head]
    for seed, steps, v in campaign.one_of_each(r["broken"]):
        t, path = campaign.keep(scn, seed, steps, v, _out(host), pool)
        parts.append(f"{_say(t['violation'])}\nshrunk from {len(steps)} faults to {len(t['steps'])} (seed {seed}; "
                     f"{t['other_seeds']['broken']} of {t['other_seeds']['tried']} other seeds break it too):\n{_steps(t)}\n"
                     f"transcript: {_named(host, path)}\n"
                     f"recording, {t['bundle']['epochs']} epochs, 0 diverged: load_bundle(path=\""
                     f"{_named(host, os.path.join(os.path.dirname(path), t['bundle']['file']))}\")")
    return "\n\n".join(parts)


def replay_fault_transcript(host, args, pool):
    t = transcript.load(host.bundle_path(args.get("path")))
    scn = transcript.scenario(t)
    if args.get("run"):
        scn = _scenario({"scenario": scn.name, "run": args["run"]}).variant(image=scn.image)
    others = int(args.get("other_seeds", 0))
    _need(0 <= others <= 100, "other_seeds: at most 100")
    r, broken = transcript.replay(t, scn, others, pool)
    text = f"{_steps(t)}\nwas: {_say(t['violation'])}\nnow: {_say(r.violation)}"
    if others:
        text += f"\n{broken} of {others} other seeds break it too"
    if args.get("log"):
        text += "\n" + r.log()
    return text


def import_logos_counterexample(host, args, pool):
    run = logos.load(host.bundle_path(args.get("path")))
    scn, t = logos.as_transcript(run, int(args.get("seed", 1)), commands=args.get("run"))
    r, broken = transcript.replay(t, scn, 8, pool)
    if r.violation:
        t["violation"] = r.violation
        t["digest"] = transcript.digest(t)
    path = os.path.join(_out(host), f"{run['model']}-{run['property']}.transcript.json")
    transcript.save(t, path)
    return (f"{run['model']} breaks {run['property']}: " + " -> ".join(s["action"] for s in run["steps"] if s["action"])
            + f"\nas faults for {scn.name} ({'; '.join(scn.run)}):\n{_steps(t)}\nthe real programs: "
            + (_say(r.violation) if r.violation else "they hold")
            + f"\n{broken} of 8 other seeds break the rule\ntranscript: {_named(host, path)}")


def _schema(required, **props):
    return {"type": "object", "properties": props, "required": required}


RUN = {"type": "array", "items": {"type": "string"}, "description": "the nodes' commands, instead of the scenario's"}
TOOLS = (
    ("run_dst_scenario",
     "Run a cluster of real programs under many seeded fault schedules. What breaks a rule comes back as the few faults "
     "that matter, with a recording for load_bundle.",
     _schema(["scenario"], scenario={"type": "string", "description": "one of: " + ", ".join(names())},
             seeds={"type": "string", "description": "A-B (default 1-50)"},
             faults={"type": "integer", "description": "per schedule (default 8)"},
             mode={"type": "string", "enum": ["sweep", "explore"], "description": "explore: branch from deep states"},
             seconds={"type": "integer", "description": "explore: at most so long (default 20)"}, run=RUN),
     _guard(run_dst_scenario)),
    ("replay_fault_transcript",
     "Run a laplace.fault-transcript-v1 again, on the programs as they are now: is the bug still there?",
     _schema(["path"], path={"type": "string"}, run=RUN, log={"type": "boolean", "description": "the nodes' output too"},
             other_seeds={"type": "integer", "description": "try so many more seeds"}),
     _guard(replay_fault_transcript)),
    ("import_logos_counterexample",
     "Drive the real programs along a logos.counterexample-v1 (or a receipt that has one): do they break as the model does?",
     _schema(["path"], path={"type": "string"}, seed={"type": "integer"}, run=RUN),
     _guard(import_logos_counterexample)),
)
