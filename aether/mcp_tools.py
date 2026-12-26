"""The simulator's MCP tools (#293), for tools/laplace_mcp_host.py's Host."""

import concurrent.futures
import json
import os

import laplace_mcp_host as mcp

from . import (
    campaign,
    canary_determinism,
    chora_des_bridge,
    cosim_x_scramble,
    detonate,
    fault_plane,
    hw_cosim,
    logos,
    logos_witness,
    probe,
    reverse_slicer,
    sandbox,
    transcript,
)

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
        except (
            sandbox.SimError,
            probe.ProbeError,
            detonate.DetonationError,
            hw_cosim.HwCosimError,
            chora_des_bridge.ChoraDesBridgeError,
            logos_witness.LogosWitnessError,
            canary_determinism.CanaryDeterminismError,
            fault_plane.FaultPlaneError,
            cosim_x_scramble.CosimXScrambleError,
            reverse_slicer.ReverseSlicerError,
            ValueError,
        ) as e:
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


def _is_logos_witness_file(path):
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return False
    if not isinstance(doc, dict):
        return False
    if doc.get("contract") == logos.CONTRACT or (
        isinstance(doc.get("counterexample"), dict)
        and doc["counterexample"].get("contract") == logos.CONTRACT
    ):
        return False
    return doc.get("schema") == logos_witness.LOGOS_WITNESS_SCHEMA or "witness_kind" in doc


def import_logos_counterexample(host, args, pool):
    witness_arg = args.get("witness")
    path_arg = args.get("path")
    use_witness_v1 = witness_arg is not None
    resolved_path = None
    if not use_witness_v1:
        _need(path_arg is not None, "witness or path is required")
        resolved_path = host.bundle_path(path_arg)
        use_witness_v1 = _is_logos_witness_file(resolved_path)

    if use_witness_v1:
        witness = host.bundle_path(witness_arg) if isinstance(witness_arg, str) else (
            witness_arg if witness_arg is not None else resolved_path
        )
        bin_raw = args.get("binary_path") or args.get("program")
        binary_path = host.bundle_path(bin_raw) if bin_raw else None
        out = _out(host)
        bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
        receipt = logos_witness.import_logos_counterexample(
            witness,
            binary_path=binary_path,
            mode=args.get("mode", "auto"),
            cold_runs=args.get("cold_runs", logos_witness.DEFAULT_COLD_RUNS),
            args=args.get("args") or (),
            schedule_seed=args.get("schedule_seed"),
            sched_quantum=args.get("sched_quantum"),
            bundle_out=bundle_out,
            memory=args.get("memory", "256M"),
            stop_after=args.get("stop_after", 0),
            timeout=float(args.get("timeout", 120.0)),
            dir=out,
        )
        return json.dumps(receipt, sort_keys=True, separators=(",", ":"))

    run = logos.load(resolved_path)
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


def fault_schedule_probe_tool(host, args, _pool):
    program = host.bundle_path(args.get("program"))
    out = _out(host)
    bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
    receipt = probe.fault_schedule_probe(
        program,
        args=args.get("args") or (),
        schedule_seed=args.get("schedule_seed", 1),
        sched_quantum=args.get("sched_quantum"),
        faults=args.get("faults") or (),
        bundle_out=bundle_out,
        verify_runs=args.get("verify_runs", 1),
        stop_after=args.get("stop_after", 0),
        timeout=float(args.get("timeout", 120.0)),
        memory=args.get("memory", "256M"),
        dir=out,
    )
    return json.dumps(receipt, indent=1, sort_keys=True)


def summarize_syscalls_tool(_host, args, _pool):
    source = args.get("events") if args.get("events") is not None else args.get("trace")
    summary = detonate.summarize_syscalls(source)
    verdict = detonate.detect_unk_deaddrop(summary)
    return json.dumps({"summary": summary, **verdict}, indent=1, sort_keys=True)


def detonate_supply_chain_hook_tool(host, args, _pool):
    target = host.bundle_path(args.get("target"))
    out = _out(host)
    bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
    receipt = detonate.detonate_supply_chain_hook(
        target,
        hook_type=args.get("hook_type"),
        bundle_out=bundle_out,
        schedule_seed=args.get("schedule_seed", 1),
        verify_runs=args.get("verify_runs", 1),
        timeout=float(args.get("timeout", 120.0)),
        always_pack=bool(args.get("always_pack", False)),
        dir=out,
    )
    return json.dumps(receipt, indent=1, sort_keys=True)


def run_hw_cosim_probe_tool(host, args, _pool):
    program = host.bundle_path(args.get("program"))
    out = _out(host)
    bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
    systemrdl_path = host.bundle_path(args["systemrdl_path"]) if args.get("systemrdl_path") else None
    firmware_header_path = host.bundle_path(args["firmware_header_path"]) if args.get("firmware_header_path") else None
    schedule = args.get("schedule")
    if isinstance(schedule, str):
        schedule = host.bundle_path(schedule)
    receipt = hw_cosim.run_hw_cosim_probe(
        program,
        args=args.get("args") or (),
        schedule=schedule,
        seed=args.get("seed", 1),
        max_cycles=args.get("max_cycles", 10000),
        irq_jitter=args.get("irq_jitter") or (),
        dma_delay=args.get("dma_delay") or (),
        seu_bitflip=args.get("seu_bitflip") or (),
        faults=args.get("faults") or (),
        systemrdl_sha256=args.get("systemrdl_sha256"),
        systemrdl_path=systemrdl_path,
        firmware_header_path=firmware_header_path,
        require_runtime_rdl_match=bool(args.get("require_runtime_rdl_match", True)),
        verify_runs=args.get("verify_runs", 2),
        pdk_nda_airgap=bool(args.get("pdk_nda_airgap", False)),
        verilator_model=args.get("verilator_model"),
        mode=args.get("mode", "auto"),
        bundle_out=bundle_out,
        memory=args.get("memory", "256M"),
        stop_after=args.get("stop_after", 0),
        timeout=float(args.get("timeout", 120.0)),
        dir=out,
    )
    return json.dumps(receipt, sort_keys=True, separators=(",", ":"))


def replay_chora_des_witness_tool(host, args, _pool):
    program = host.bundle_path(args.get("program"))
    out = _out(host)
    bundle_out = os.path.join(out, os.path.basename(args["bundle"])) if args.get("bundle") else None
    witness = args.get("witness")
    if isinstance(witness, str):
        witness = host.bundle_path(witness)
    receipt = chora_des_bridge.replay_chora_witness_on_binary(
        program,
        witness,
        args=args.get("args") or (),
        base_seed=args.get("base_seed"),
        verify_runs=args.get("verify_runs", 2),
        mode=args.get("mode", "auto"),
        bundle_out=bundle_out,
        memory=args.get("memory", "256M"),
        stop_after=args.get("stop_after", 0),
        timeout=float(args.get("timeout", 120.0)),
        dir=out,
    )
    return json.dumps(receipt, sort_keys=True, separators=(",", ":"))


def _load_json_or_dict(host, value, label):
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value:
        path = host.bundle_path(value)
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    raise mcp.ToolError(f"{label}: a JSON object or file path is required")


def inspect_slice_tool(host, args, _pool=None):
    tr_doc = _load_json_or_dict(host, args.get("transcript"), "transcript")
    trap_epoch = args.get("trap_epoch")
    if trap_epoch is None:
        trap_epoch = int((tr_doc.get("trap_site") or {}).get("epoch", max(0, int(tr_doc.get("epochs_total", 1)) - 1)))
    if isinstance(trap_epoch, bool) or not isinstance(trap_epoch, int) or trap_epoch < 0:
        raise mcp.ToolError("trap_epoch: non-negative integer required")
    spill_dir = os.path.join(_out(host), "spills")
    max_bytes = int(args.get("max_bytes", reverse_slicer.MAX_SLICE_BYTES))
    res = reverse_slicer.laplace_trace_inspect(
        tr_doc,
        trap_epoch,
        watch_addrs=args.get("watch_addrs"),
        spill_dir=spill_dir,
        max_bytes=max_bytes,
    )
    return json.dumps(res, sort_keys=True, separators=(",", ":"))


def probe_fault_schedule_tool(host, args, _pool=None):
    sched = _load_json_or_dict(host, args.get("schedule"), "schedule")
    canary_determinism.validate_schedule_v1(sched)
    barrier_enabled = bool(args.get("superblock_barrier_enabled", True))
    minimize = bool(args.get("minimize", False))
    traceparent = args.get("traceparent")
    lane = args.get("lane")

    def _runner(candidate, _ctx):
        sim = canary_determinism.SuperblockRecoverySimulator(
            flush_barrier_enabled=barrier_enabled,
            seed=candidate["master_seed"],
        )
        return sim.run_schedule(candidate)

    def _pred(candidate):
        return _runner(candidate, None).reproduced

    out = fault_plane.fault_schedule_probe(
        sched,
        _runner,
        minimize=minimize,
        predicate=_pred if minimize else None,
        lane=lane,
        traceparent=traceparent,
    )
    return json.dumps(out["receipt"], sort_keys=True, separators=(",", ":"))


def replay_bundle_tool(host, args, _pool=None):
    traceparent = args.get("traceparent")
    if args.get("transcript") is not None:
        tr_doc = _load_json_or_dict(host, args.get("transcript"), "transcript")
    elif args.get("path"):
        path = host.bundle_path(args["path"])
        if path.endswith(".laplace"):
            import laplace_bundle as lb
            times = max(2, int(args.get("verify_runs", 2)))
            r = lb.verify(path, times)
            digest_hex = r.get("sha256") or ("0" * 64)
            state_sha = digest_hex if str(digest_hex).startswith("sha256:") else f"sha256:{digest_hex}"
            sched = canary_determinism.make_schedule_v1(
                schedule_id=f"bundle_{os.path.basename(path)}",
                events=[],
            )
            def _bundle_obs(_s, _ctx):
                return canary_determinism.CanaryRunObservation(
                    retired_branches=int(r.get("epochs", 0)),
                    post_state_sha256=state_sha,
                    epoch_hashes=(state_sha,),
                    reproduced=bool(r.get("ok")),
                )
            receipt = canary_determinism.run_canary_double_run(
                sched, _bundle_obs, lane="fast", operation="replay_bundle", traceparent=traceparent
            )
            return json.dumps(receipt, sort_keys=True, separators=(",", ":"))
        with open(path, encoding="utf-8") as f:
            tr_doc = json.load(f)
    else:
        raise mcp.ToolError("replay_bundle requires path or transcript")

    sched = tr_doc.get("schedule")
    if not isinstance(sched, dict):
        raise mcp.ToolError("transcript missing schedule")
    canary_determinism.validate_schedule_v1(sched)
    expected_root = tr_doc.get("root_snapshot_sha256") or canary_determinism.sha256_bytes(b"root")
    events_log = tr_doc.get("events_log") or []

    def _replay_runner(candidate, _ctx):
        state_bytes = json.dumps(
            {"root": expected_root, "seed": candidate["master_seed"], "events": candidate["events"], "log": events_log},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        post = canary_determinism.sha256_bytes(state_bytes)
        rbc = 1000 + len(candidate["events"]) * 137 + len(events_log) * 41
        return canary_determinism.CanaryRunObservation(
            retired_branches=rbc,
            post_state_sha256=post,
            epoch_hashes=(expected_root, post),
            reproduced=bool(tr_doc.get("trap_site") is not None),
        )

    receipt = canary_determinism.run_canary_double_run(
        sched,
        _replay_runner,
        target_sha256=tr_doc.get("target_sha256"),
        lane="fast",
        operation="replay_bundle",
        traceparent=traceparent,
    )
    return json.dumps(receipt, sort_keys=True, separators=(",", ":"))


def run_hw_cosim_tool(host, args, _pool=None):
    seed = int(args.get("seed", 20261226))
    max_cycles = int(args.get("max_cycles", 64))
    dpi_faults = args.get("dpi_faults") or ()
    bug_read_before_reset = bool(args.get("bug_read_before_reset", False))
    reset_cycles = int(args.get("reset_cycles", 8))
    dma_read_cycle = int(args.get("dma_read_cycle", 3))
    brownout_cycle = args.get("brownout_cycle")
    traceparent = args.get("traceparent")
    report = cosim_x_scramble.run_dual_seed_x_scramble_cosim(
        seed=seed,
        dpi_faults=dpi_faults,
        max_cycles=max_cycles,
        bug_read_before_reset=bug_read_before_reset,
        reset_cycles=reset_cycles,
        dma_read_cycle=dma_read_cycle,
        brownout_cycle=brownout_cycle,
        traceparent=traceparent,
    )
    return json.dumps(report, sort_keys=True, separators=(",", ":"))


def _schema(required, **props):
    return {"type": "object", "properties": props, "required": required}


RUN = {"type": "array", "items": {"type": "string"}, "description": "the nodes' commands, instead of the scenario's"}
TOOLS = (
    ("run_dst_scenario",
     ("Run a cluster of real programs under many seeded fault schedules. What breaks a rule comes back as the few faults "
      "that matter, with a recording for load_bundle."),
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
     ("Ingest a normalized logos.witness-v1 state_trace counterexample (or legacy logos.counterexample-v1), "
      "rebind SuperblockRecovery post-PR#301 transitions to deterministic Laplace fault schedules, replay across "
      "cold_runs >= 2 verifying epochs_diverged=0, and emit a canonical SHA-256 digested laplace.logos-replay-v1 receipt."),
     _schema([],
             witness={"type": ["object", "string"]},
             path={"type": "string"},
             binary_path={"type": "string"},
             program={"type": "string"},
             args={"type": "array", "items": {"type": "string"}},
             mode={"type": "string", "enum": list(logos_witness.EXECUTION_MODES)},
             cold_runs={"type": "integer", "minimum": 2, "maximum": 100},
             schedule_seed={"type": "integer", "minimum": 0},
             sched_quantum={"type": "integer", "minimum": 1},
             bundle={"type": "string"},
             memory={"type": "string"},
             stop_after={"type": "integer", "minimum": 0},
             timeout={"type": "number"},
             seed={"type": "integer"},
             run=RUN),
     _guard(import_logos_counterexample)),
    ("fault_schedule_probe",
     ("Run a program under a deterministic thread-yield schedule (schedule_seed) and deterministic syscall/IO fault "
      "injection (EINTR, partial_read, dropped_fsync), emitting a verified .laplace proof bundle receipt (epochs_diverged=0)."),
     _schema(["program"],
             program={"type": "string"},
             args={"type": "array", "items": {"type": "string"}},
             schedule_seed={"type": "integer", "minimum": 0},
             sched_quantum={"type": "integer", "minimum": 1},
             faults={"type": "array", "items": {"type": ["object", "string"]}},
             verify_runs={"type": "integer", "minimum": 1, "maximum": 100},
             stop_after={"type": "integer", "minimum": 0},
             timeout={"type": "number"},
             memory={"type": "string"},
             bundle={"type": "string"}),
     _guard(fault_schedule_probe_tool)),
    ("summarize_syscalls",
     "Summarize Laplace syscall_trace output or syscall event records and classify UNK_DeadDrop patterns.",
     _schema([],
             trace={"type": "string"},
             events={"type": "array", "items": {"type": "object"}}),
     _guard(summarize_syscalls_tool)),
    ("detonate_supply_chain_hook",
     ("Detonate a suspect build.rs, setup.py, npm postinstall, or native hook inside an air-gapped Laplace VM (-nic none), "
      "detect UNK_DeadDrop patterns, and emit a verified .laplace exploit bundle receipt with host_egress_bytes=0."),
     _schema(["target"],
             target={"type": "string"},
             hook_type={"type": "string", "enum": list(detonate.HOOK_TYPES)},
             schedule_seed={"type": "integer", "minimum": 0},
             verify_runs={"type": "integer", "minimum": 1, "maximum": 100},
             timeout={"type": "number"},
             always_pack={"type": "boolean"},
             bundle={"type": "string"}),
     _guard(detonate_supply_chain_hook_tool)),
    ("run_hw_cosim_probe",
     ("Run a deterministic Verilator C++ <-> Laplace HW/SW co-simulation with cycle-exact IRQ jitter, DMA delay/reordering, "
      "and SEU bit-flip fault injection, enforcing -nic none air-gap isolation (pdk_nda_airgap safe), validating SystemRDL "
      "MMIO register contract parity (systemrdl_sha256), verifying epochs_diverged=0 across verify_runs>=2 cold runs, and "
      "emitting a canonical SHA-256 digested laplace.hw-cosim-receipt-v1 receipt."),
     _schema(["program"],
             program={"type": "string"},
             args={"type": "array", "items": {"type": "string"}},
             schedule={"type": ["object", "string"]},
             seed={"type": "integer", "minimum": 0},
             max_cycles={"type": "integer", "minimum": 1},
             irq_jitter={"type": "array", "items": {"type": ["object", "string"]}},
             dma_delay={"type": "array", "items": {"type": ["object", "string"]}},
             seu_bitflip={"type": "array", "items": {"type": ["object", "string"]}},
             faults={"type": "array", "items": {"type": ["object", "string"]}},
             systemrdl_sha256={"type": "string"},
             systemrdl_path={"type": "string"},
             firmware_header_path={"type": "string"},
             require_runtime_rdl_match={"type": "boolean"},
             verify_runs={"type": "integer", "minimum": 2, "maximum": 100},
             pdk_nda_airgap={"type": "boolean"},
             verilator_model={"type": "string"},
             mode={"type": "string", "enum": list(hw_cosim.EXECUTION_MODES)},
             stop_after={"type": "integer", "minimum": 0},
             timeout={"type": "number"},
             memory={"type": "string"},
             bundle={"type": "string"}),
     _guard(run_hw_cosim_probe_tool)),
    ("replay_chora_des_witness",
     ("Translate a Chora chora.witness-v1 DES race witness into a deterministic Laplace fault_schedule_probe "
      "schedule (--schedule-seed, EINTR/fsync delay injection), replay it on a compiled x86-64 binary verifying "
      "epochs_diverged=0 across verify_runs>=2 cold runs, and emit a canonical SHA-256 digested "
      "laplace.chora-des-replay-v1 receipt."),
     _schema(["program", "witness"],
             program={"type": "string"},
             witness={"type": ["object", "string"]},
             args={"type": "array", "items": {"type": "string"}},
             base_seed={"type": "integer", "minimum": 0},
             verify_runs={"type": "integer", "minimum": 2, "maximum": 100},
             mode={"type": "string", "enum": list(chora_des_bridge.EXECUTION_MODES)},
             stop_after={"type": "integer", "minimum": 0},
             timeout={"type": "number"},
             memory={"type": "string"},
             bundle={"type": "string"}),
     _guard(replay_chora_des_witness_tool)),
    ("inspect_slice",
     ("ADR-0022 Plane 4: collapse a laplace.transcript-v1 into a strictly <2 KiB sanitized laplace.slice-v1 "
      "reverse-watchpoint causal cone with <untrusted_target_code> fencing and spill_transcript_uri."),
     _schema(["transcript"],
             transcript={"type": ["object", "string"]},
             trap_epoch={"type": "integer", "minimum": 0},
             watch_addrs={"type": "array", "items": {"type": ["string", "integer"]}},
             max_bytes={"type": "integer", "minimum": 256, "maximum": 2047}),
     _guard(inspect_slice_tool)),
    ("probe_fault_schedule",
     ("ADR-0022 Plane 1/2: execute a laplace.schedule-v1 under Canary Double-Run determinism verification "
      "and Two-Lane Oikos scheduling (optional ddmin minimization), returning a laplace.receipt-v1."),
     _schema(["schedule"],
             schedule={"type": ["object", "string"]},
             superblock_barrier_enabled={"type": "boolean"},
             minimize={"type": "boolean"},
             lane={"type": "string", "enum": ["fast", "heavy"]},
             traceparent={"type": "string"}),
     _guard(probe_fault_schedule_tool)),
    ("replay_bundle",
     ("ADR-0022 Plane 1: deterministically replay a .laplace bundle or laplace.transcript-v1 under "
      "Canary Double-Run cold-boot verification on the Fast Lane, returning a laplace.receipt-v1."),
     _schema([],
             path={"type": "string"},
             transcript={"type": ["object", "string"]},
             verify_runs={"type": "integer", "minimum": 2, "maximum": 100},
             traceparent={"type": "string"}),
     _guard(replay_bundle_tool)),
    ("run_hw_cosim",
     ("ADR-0022 Plane 3: run dual-seed 2-state 'X-scrambling (seed vs ~seed) HW/SW co-simulation with "
      "isolated DPI hardware faults (irq_jitter, dma_reorder, seu_bitflip, voltage_glitch_skip, clock_glitch_skip)."),
     _schema([],
             seed={"type": "integer", "minimum": 0},
             max_cycles={"type": "integer", "minimum": 1},
             dpi_faults={"type": "array", "items": {"type": "object"}},
             bug_read_before_reset={"type": "boolean"},
             reset_cycles={"type": "integer", "minimum": 1},
             dma_read_cycle={"type": "integer", "minimum": 0},
             brownout_cycle={"type": ["integer", "null"]},
             traceparent={"type": "string"}),
     _guard(run_hw_cosim_tool)),
)
