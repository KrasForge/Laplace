#!/usr/bin/env python3
"""Fault transcripts (#290) and the simulator's MCP tools (#293), booted.

  shrink    a failing run of 10,000 faults comes down to a handful, tied to what
            the programs do; the recording of it replays byte-exact
  rebuild   the same transcripts break the same rule after the program was
            changed (more logging, another layout) and compiled again
  logos     a model's counterexample: the correct programs hold, the
            sabotaged ones break
  mcp       an agent runs a scenario, opens the recording of what broke, finds
            the last write to a variable, and replays the transcript

  python3 tests/qemu/transcript_gate.py [CHECK...]   MUSL_CC (default musl-gcc)
"""

import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, ROOT)
from aether import campaign, logos, sandbox, transcript  # noqa: E402

JOBS = max(1, min(8, (os.cpu_count() or 2) // 2))
TORN = ["musl_ledger serve skip=file", "musl_ledger feed 40"]
UNFENCED = ["musl_lease skip=fence"] * 3
fails = []


def check(ok, what):
    print(f"[{'ok' if ok else 'FAIL'}] {what}", flush=True)
    if not ok:
        fails.append(what)


def show(t):
    for s in t["steps"]:
        print(f"       {s['when']}: {s['do']}")


def shrink(pool, d):
    scn = sandbox.Scenario.load("ledger").variant(run=[TORN[0], "musl_ledger feed 400"], end=["node 2", "fail", "1h"])
    scn.faults = dict(scn.faults, horizon="30m", ops=11)
    for seed in range(1, 20):
        steps = transcript.draw(scn, seed, 10000)
        r = sandbox.run(scn, seed, steps, timeout=120)
        if r.violation:
            break
    check(r.violation, f"10,000 faults, seed {seed}: {r.violation and r.violation['text']}, after "
          f"{sum(not x[1] for x in r.lines)} events")
    if not r.violation:
        return
    t, path = campaign.keep(scn, seed, steps, r.violation, d, pool)
    check(len(t["steps"]) <= 3, f"shrunk from {t['shrunk']['from']} to {len(t['steps'])} in {t['shrunk']['runs']} runs")
    show(t)
    check(t["bundle"]["epochs_diverged"] == 0, f"its recording: {t['bundle']['epochs']} epochs, 0 diverged")
    check(transcript.load(path)["digest"] == t["digest"], "the file is whole")


def build(source, out, edits):
    text = open(os.path.join(ROOT, "user", "linux", source)).read()
    for old, new in edits:
        if text.count(old) != 1:
            raise SystemExit(f"{source}: the edit does not apply: {old}")
        text = text.replace(old, new)
    changed = out + ".c"
    with open(changed, "w") as f:
        f.write(text)
    subprocess.run([os.environ.get("MUSL_CC", "musl-gcc"), "-static", "-O1", "-g", "-I", os.path.join(ROOT, "user", "linux"),
                    "-o", out, changed], check=True)


NOISE = """#include <stdio.h>
#include <string.h>
static char extra_state[70000];
static int noisy_main(int argc, char** argv);
int main(int argc, char** argv) {
    memset(extra_state, 1, sizeof(extra_state));
    for (int i = 0; i < 5; i++) printf("debug: starting, %d of 5, %s\\n", i, argv[argc - 1]);
    return noisy_main(argc, argv);
}
"""


def rebuild(pool, d):
    for name, runs, seeds, faults in (("ledger", TORN, 24, 6), ("lease", UNFENCED, 200, 8)):
        scn = sandbox.Scenario.load(name).variant(run=runs)
        r = campaign.sweep(scn, range(1, seeds + 1), faults, pool)
        t, _ = campaign.keep(scn, *r["broken"][0], d, pool, bundle=False)
        print(f"  {name}: {t['violation']['text']}")
        show(t)
        out = os.path.join(d, name)
        source = open(os.path.join(ROOT, "user", "linux", name + ".c")).read()
        main_line = re.search(r"^int main\([^)]*\)", source, re.M)[0]
        build(name + ".c", out, [(main_line, NOISE + main_line.replace("int main", "static int noisy_main"))])
        new = scn.variant(run=[r.replace("musl_" + name, "/bin/" + name) for r in runs], image={"/bin/" + name: out})
        now, others = transcript.replay(t, new, 16, pool)
        old = transcript.replay(t, scn, 16, pool)[1]
        check(now.lines != sandbox.run(scn, t["seed"], t["steps"]).lines, f"{name}, changed and compiled again, logs differently")
        check(transcript.same(now.violation, t["violation"]) or others >= max(1, old // 2),
              f"{name}: the transcript still breaks it: {now.violation and now.violation['text']} "
              f"(and {others} of 16 other seeds; before, {old})")


def counterexample(d, model, prop, steps):
    run = {"contract": logos.CONTRACT, "model": model, "property": prop, "kind": "invariant", "source": "tlc", "minimal": True,
           "loop_to": None, "steps": [{"index": i, "action": a, "state": s} for i, (a, s) in enumerate(steps)]}
    run["digest"] = logos._digest(run)
    path = os.path.join(d, model + ".json")
    with open(path, "w") as f:
        json.dump(run, f)
    return path


def fencing_trace(d):
    return counterexample(d, "GenerationFencing", "NoZombieCommit",
                          [(None, {"generation": 0}), ("Place", {"generation": 1}), ("DeclareLost", {"generation": 1}),
                           ("Place", {"generation": 2}), ("Deliver", {"generation": 2}), ("Commit", {"generation": 2})])


def bridge(pool, d):
    wap = counterexample(d, "WapAtomicCommit", "ReadersSeeAudited",
                         [(None, {"started": 0}), ("Start", {"started": 1}), ("Write", {"started": 1}), ("Publish", {"started": 1})])
    for path, bad in ((fencing_trace(d), UNFENCED), (wap, TORN)):
        run = logos.load(path)
        scn, t = logos.as_transcript(run)
        r, broken = transcript.replay(t, scn, 16, pool)
        check(not r.violation and not broken, f"{run['model']}: {scn.run[0]} holds along the counterexample")
        scn, t = logos.as_transcript(run, commands=bad)
        r, broken = transcript.replay(t, scn, 16, pool)
        check(r.violation or broken, f"{run['model']}: {scn.run[0]} breaks along it, on {broken + bool(r.violation)} of 17 seeds")


def mcp(pool, d):
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "tools", "laplace-mcp"), "--no-machine"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    ident = 0

    def ask(method, **params):
        nonlocal ident
        ident += 1
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params}) + "\n")
        p.stdin.flush()
        while True:
            m = json.loads(p.stdout.readline())
            if m.get("id") == ident:
                return m["result"]

    def call(name, **args):
        r = ask("tools/call", name=name, arguments=args)
        text = r["content"][0]["text"]
        if len(text.encode()) > 2048:
            fails.append(f"{name}: over 2 KiB")
        return text, r.get("isError")
    try:
        ask("initialize", protocolVersion="2024-11-05")
        tools = {t["name"] for t in ask("tools/list")["tools"]}
        check({"run_dst_scenario", "replay_fault_transcript", "import_logos_counterexample"} <= tools, "the tools are listed")
        text, bad = call("run_dst_scenario", scenario="ledger", seeds="1-12", faults=6)
        check(not bad and "0 broke a rule" in text, f"run_dst_scenario: {text}")
        text, bad = call("run_dst_scenario", scenario="ledger", seeds="1-12", faults=6, run=TORN)
        files = re.search(r"transcript: (\S+)\n.*load_bundle\(path=\"(.*?)\"\)", text)
        check(not bad and "TORN" in text and files, "... and with the sabotaged server:\n" + text)
        text, bad = call("replay_fault_transcript", path=files[1])
        check(not bad and re.search(r"now: wap: .*TORN", text), "replay_fault_transcript: it breaks again")
        text, bad = call("replay_fault_transcript", path=files[1], run=["musl_ledger serve", "musl_ledger feed 40"])
        check(not bad and "now: every rule held" in text, "... and with the fixed server it holds")
        text, bad = call("import_logos_counterexample", path=fencing_trace(d))
        check(not bad and "they hold" in text, "import_logos_counterexample: the lease holds")
        text, bad = call("run_dst_scenario", scenario="../../etc/passwd")
        check(bad, "a scenario is a name, not a path")
        text, bad = call("load_bundle", path=files[2])
        check(not bad, "load_bundle opens the recording")
        text, bad = call("verify_bundle_determinism")
        check(not bad and re.search(r"byte-exact.*epochs_diverged=0", text), "it replays byte-exact")
        text, bad = call("continue_reverse")
        check(not bad, "and runs backward: " + text.split("\n")[0][:120])
    finally:
        p.stdin.close()
        p.wait(30)


def main():
    every = {"shrink": shrink, "rebuild": rebuild, "logos": bridge, "mcp": mcp}
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool, tempfile.TemporaryDirectory(prefix="transcript-gate-") as d:
        for name in sys.argv[1:] or every:
            every[name](pool, d)
    print("FAILED" if fails else "PASSED")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
