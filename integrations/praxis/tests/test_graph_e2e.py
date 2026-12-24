"""EXEC-01 end to end (#272): a Praxis ProcessGraph runs on a Laplace worker.

  Stage 1 (laplace-fuzz): fuzz user/laplace/heisenbug.c under a Praxis budget
          (wall clock and test cases), and stage a verified disk.img.
  Stage 2 (laplace-inspect): boot that disk image stopped at the crash with
          Laplace MCP on a local port; the Techne fixture client finds the
          store at heisenbug.c:42 and confirms epochs_diverged=0.

The graph is Praxis's ProcessGraph: stage 2 runs only once stage 1 completes
(a SUCCESS dependency), and its input is stage 1's staged recording. A second
test hard-cancels a campaign from Praxis's control API and needs QEMU gone and
"cancelled" reported within 250 ms.
"""

import asyncio
import json
import subprocess
import time

from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.lifecycle import State

from harness import call, host_and_worker

FUZZ = {"objective": "fuzz the heisenbug inside Laplace", "executor": "laplace-fuzz",
        "inputs": {"laplace": {"mode": "fuzz", "driver": "laplace-fuzz", "run": "heisenbug,noise,noise",
                               "mutate": "schedule,entropy", "seed": 269, "stop_on_crash": True}},
        "budget": {"wall_milliseconds": 1_200_000, "tool_calls": 50_000},
        "contract": {"required_outputs": ["laplace/replay_receipt.json", "laplace/disk.img.lpz"]}}


def inspect_spec(sha):
    return {"objective": "diagnose the staged crash", "executor": "laplace-inspect",
            "inputs": {"laplace": {"mode": "inspect", "disk_sha256": sha, "diagnose": "techne-fixture"}},
            "contract": {"required_outputs": ["laplace/diagnosis.json"]}}


async def run_process(host, spec, timeout=1800):
    status, body = await call(host.app, "POST", "/v1/processes", spec)
    assert status == 202, body
    pid = body["process_id"]
    outcome = await asyncio.wait_for(host.remote.tasks[pid], timeout)
    status, view = await call(host.app, "GET", f"/v1/processes/{pid}")
    return pid, outcome, view


def test_a_two_stage_graph_fuzzes_then_diagnoses_the_heisenbug(tmp_path):
    async def go():
        host, worker = await host_and_worker(tmp_path)
        try:
            graph = ProcessGraph(frozenset({"fuzz", "diagnose"}), (Dependency("fuzz", "diagnose"),))
            states = {n: State.PENDING for n in graph.nodes}
            assert graph.resolve("diagnose", states).state == "blocked"
            results = {}
            for node in graph.topological():
                assert graph.resolve(node, states).state == "runnable", (node, states)
                spec = FUZZ if node == "fuzz" else inspect_spec(results["fuzz"]["disk_sha256"])
                pid, outcome, view = await run_process(host, spec)
                states[node] = State(view["state"])
                print(f"{node}: {view['state']} ({outcome.reason}), verification "
                      f"{(view['verification'] or {}).get('approved')}")
                if outcome.stderr:
                    print("stderr:", outcome.stderr[-3000:])
                results[node] = json.loads(outcome.stdout)
                assert view["state"] == "completed", (node, outcome, view["verification"])
                assert view["verification"]["approved"] is True and view["verification"]["missing_outputs"] == []
            fuzz, diag = results["fuzz"], results["diagnose"]
            print(json.dumps(diag, indent=2))
            assert fuzz["verify_replay"]["epochs_diverged"] == 0 and len(fuzz["disk_sha256"]) == 64
            assert diag["source_line"] == "heisenbug.c:42", diag
            assert diag["epochs_diverged"] == 0, diag
            assert set(diag["tools_found"]) >= {"watch_last_write", "reverse_stepi", "verify_replay"}
            usage = [e.event for e in host.store.read_events(pid_of(host, "laplace-fuzz"))
                     if e.event.type == "worker.usage"]
            assert usage, "the campaign streamed worker.usage events"
            assert usage[-1].payload["usage_id"].startswith("fuzz/v1;execs_total=")
        finally:
            await worker.stop()
            host.close()
    asyncio.run(go())


def pid_of(host, executor):
    for p in host.kernel.processes.values():
        if p.spec.executor == executor:
            return p.process_id
    raise KeyError(executor)


def test_a_hard_cancel_from_praxis_kills_qemu_and_reports_cancelled_within_250_ms(tmp_path):
    async def go():
        host, worker = await host_and_worker(tmp_path)
        try:
            spec = dict(FUZZ, inputs={"laplace": {"mode": "fuzz", "run": "musl_fuzzhttp", "mutate": "bytes",
                                                  "stop_on_crash": False}})
            status, body = await call(host.app, "POST", "/v1/processes", spec)
            pid = body["process_id"]
            ex = worker.laplace["laplace-fuzz"]
            for _ in range(1200):
                await asyncio.sleep(0.1)
                atts = list(ex.attempts.values())
                if atts and (atts[0].work / "stats.jsonl").exists():
                    break
            att = list(ex.attempts.values())[0]
            assert (att.work / "stats.jsonl").exists(), "the campaign never started"
            pgid = att.proc.pid
            status, view = await call(host.app, "GET", f"/v1/processes/{pid}")
            t0 = time.monotonic()
            status, reply = await call(host.app, "POST", f"/v1/processes/{pid}/control",
                                       {"operation": "cancel", "attempt_id": view["attempt_id"]})
            took = time.monotonic() - t0
            assert status == 200, reply
            print(f"cancel: {reply['control']} in {took * 1000:.0f} ms")
            assert took < 0.25, f"cancel took {took * 1000:.0f} ms"
            await asyncio.wait_for(host.remote.tasks[pid], 30)
            status, view = await call(host.app, "GET", f"/v1/processes/{pid}")
            assert view["state"] == "cancelled", view["state"]
            for _ in range(40):
                alive = subprocess.run(["pgrep", "-g", str(pgid)], capture_output=True, text=True).stdout.split()
                if not alive:
                    break
                await asyncio.sleep(0.05)
            assert alive == [], f"QEMU is still running: {alive}"
        finally:
            await worker.stop()
            host.close()
    asyncio.run(go())
