"""The Laplace executors a Praxis worker hosts (#272).

A process selects a mode with ``inputs.laplace.mode``:

``record``  ``{"run": "<program> <args>", "timeout_s": 600, "disk_mib": 64, "append": ""}``
    Boots Laplace and runs the program, recording. A clean exit completes. A
    crash (a fault, a fatal signal, a failed assertion) is a contract failure:
    the recording is verified on a cold boot and kept in the workspace as
    ``laplace/disk.img.lpz`` and ``laplace/replay_receipt.json``, and staged on
    the worker for ``inspect``. The outcome is FAILED ``laplace_crash_recorded``.

``fuzz``    ``{"driver": "laplace-fuzz" | "laplace-afl-proxy" | "laplace-libafl",
              "run": "...", "mutate": "schedule,entropy", "seed": 1, "stop_on_crash": true}``
    Runs a campaign under the process's budget: ``budget.wall_milliseconds``
    and/or ``budget.tool_calls`` (one tool call per test case). A spec with
    neither is refused before anything boots (``unbounded_fuzz_spec``). Usage
    is reported once a second as ``worker.usage``: ``wall_milliseconds``,
    ``cpu_milliseconds`` and ``tool_calls`` (test cases) as increments, with
    the campaign's own figures (execs_total, execs_per_sec, edges_covered,
    unique_crashes, wall_ms) in the usage id, since Praxis accepts only its
    resource measures as values (see ``parse_usage_id``). A verified crash is
    kept and staged as in ``record``; the outcome is COMPLETED
    ``laplace_crash_verified``. One that does not replay byte-exact is
    quarantined, outside canonical publication, and the outcome is FAILED
    ``unverified_crash_artifact``.

``inspect`` ``{"disk_sha256": "<a staged recording>", "diagnose": "techne-fixture" | null,
              "serve_s": 600}``
    Boots a staged, verified recording stopped at its end (the crash), with
    Laplace MCP on COM3 bound to a local port (and gdb on COM2), and writes
    ``laplace/endpoint.json``. With ``diagnose``, the Techne fixture client
    (techne_fixture.py) works it out over MCP and writes
    ``laplace/diagnosis.json``; otherwise the machine serves until ``serve_s``
    or a cancel.

Hard cancel SIGKILLs the attempt's process group (QEMU and any fuzz driver are
in it) and reports ``cancelled``. Staged bundles are committed by rename, so a
cancel never leaves a half-written one.
"""

import asyncio
import contextlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Checkpoint, CheckpointResult, ControlResult, ExecutionRequest

from laplace_praxis import artifacts
from laplace_praxis.artifacts import Staging, UnverifiedCrashArtifact

MODES = {"laplace": "record", "laplace-fuzz": "fuzz", "laplace-inspect": "inspect"}
DRIVERS = ("laplace-fuzz", "laplace-afl-proxy", "laplace-libafl")
UsageReporter = Callable[[str, str, dict[str, int]], None]


def laplace_root() -> Path:
    env = os.environ.get("LAPLACE_ROOT")
    return Path(env) if env else Path(__file__).resolve().parents[3]


def _proto():
    sys.path.insert(0, str(laplace_root() / "tools"))
    import laplace_fuzz_proto  # noqa: E402
    return laplace_fuzz_proto


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def parse_usage_id(usage_id: str) -> dict[str, float]:
    """The campaign figures a fuzz usage id carries: ``fuzz/v1;execs_total=..;...``."""
    if not usage_id.startswith("fuzz/v1;"):
        return {}
    out = {}
    for part in usage_id.split(";")[1:]:
        k, _, v = part.partition("=")
        with contextlib.suppress(ValueError):
            out[k] = float(v) if "." in v else int(v)
    return out


class Attempt:
    def __init__(self, request: ExecutionRequest, mode: str, spec: dict[str, Any]):
        self.request = request
        self.mode = mode
        self.spec = spec
        self.proc: asyncio.subprocess.Process | None = None
        self.task: asyncio.Task[Outcome] | None = None
        self.cancelled = False
        self.work = Path(tempfile.mkdtemp(prefix=f"laplace-{mode}-"))


class LaplaceExecutor:
    """One executor per mode; the worker hosts all three (MODES)."""

    def __init__(self, name: str, staging: Staging, *, root: Path | None = None):
        if name not in MODES:
            raise ValueError(f"unknown Laplace executor {name}")
        self.name = name
        self.mode = MODES[name]
        self.staging = staging
        self.root = Path(root) if root else laplace_root()
        self.attempts: dict[str, Attempt] = {}
        self.results: dict[str, Outcome] = {}
        self.report: UsageReporter | None = None
        self.lock = asyncio.Lock()

    # ---- the Executor protocol ----

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures(self.name, frozenset({"cancel", "resource_reporting"}))

    def bind_usage_reporter(self, reporter: UsageReporter) -> None:
        self.report = reporter

    async def start(self, request: ExecutionRequest) -> ControlResult:
        async with self.lock:
            if (existing := self.attempts.get(request.attempt_id)) is not None:
                same = existing.request == request
                return ControlResult(True, same, "duplicate" if same else "identity_conflict")
            spec = request.spec.inputs.get("laplace")
            if not isinstance(spec, dict):
                return ControlResult(True, False, "laplace_spec_required")
            mode = spec.get("mode", self.mode)
            if mode != self.mode:
                return ControlResult(True, False, "laplace_mode_mismatch")
            refusal = self._refuse(request, spec)
            if refusal:
                return ControlResult(True, False, refusal)
            att = Attempt(request, mode, spec)
            self.attempts[request.attempt_id] = att
            att.task = asyncio.get_running_loop().create_task(self._run(att))
            return ControlResult(True, True, "started")

    async def collect_result(self, attempt_id: str) -> Outcome:
        att = self.attempts.get(attempt_id)
        if att is None or att.task is None:
            return Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")
        return await asyncio.shield(att.task)

    async def cancel(self, attempt_id: str) -> ControlResult:
        att = self.attempts.get(attempt_id)
        if att is None:
            return ControlResult(True, False, "attempt_not_found")
        if att.task is not None and att.task.done():
            return ControlResult(True, False, "already_terminal")
        att.cancelled = True
        self._kill(att)
        if att.task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(asyncio.shield(att.task), 5)
        return ControlResult(True, True, "cancelled")

    async def cancel_all(self, reason: str = "worker_fenced") -> None:
        for att in list(self.attempts.values()):
            if att.task is not None and not att.task.done():
                att.cancelled = True
                self._kill(att)

    async def signal(self, attempt_id: str, signal_name: str) -> ControlResult:
        return ControlResult(False, False, "signal_unavailable")

    async def checkpoint(self, attempt_id: str) -> CheckpointResult:
        return CheckpointResult(ControlResult(False, False, "checkpoint_unavailable"))

    async def restore(self, request: ExecutionRequest, checkpoint: Checkpoint) -> ControlResult:
        return ControlResult(False, False, "restore_unavailable")

    # ---- shared pieces ----

    def _refuse(self, request: ExecutionRequest, spec: dict[str, Any]) -> str | None:
        if self.mode == "fuzz":
            b = request.spec.budget or {}
            if not b.get("wall_milliseconds") and not b.get("tool_calls"):
                return "unbounded_fuzz_spec"           # before anything boots
            if spec.get("driver", "laplace-fuzz") not in DRIVERS:
                return "unknown_fuzz_driver"
        if self.mode in ("record", "fuzz") and not isinstance(spec.get("run"), str):
            return "laplace_run_required"
        if self.mode == "inspect":
            try:
                self.staging.verified(spec.get("disk_sha256"))
            except UnverifiedCrashArtifact as e:
                return f"unverified_crash_artifact: {e}"
        return None

    def _kill(self, att: Attempt) -> None:
        p = att.proc
        if p is not None and p.returncode is None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGKILL)

    async def _spawn(self, att: Attempt, argv: list[str], extra_env: dict[str, str] | None = None,
                     **kw) -> asyncio.subprocess.Process:
        env = dict(os.environ)
        env.update(extra_env or {})
        env["LAPLACE_FUZZ_SAME_GROUP"] = "1"      # QEMU stays in the driver's group: one killpg ends both
        env.update({k: str(v) for k, v in att.request.spec.environment.items()})
        att.proc = await asyncio.create_subprocess_exec(*argv, cwd=str(self.root), env=env, start_new_session=True,
                                                        stdin=asyncio.subprocess.DEVNULL, **kw)
        return att.proc

    def _qemu(self, kernel: Path, append: str, disk: Path, serials: list[str], initrd: Path | None) -> list[str]:
        q = os.environ.get("QEMU", "qemu-system-x86_64")
        accel = ["-enable-kvm", "-cpu", "host"] if os.environ.get("QEMU_ACCEL") == "kvm" else []
        argv = [q, *accel, "-m", "256M", "-display", "none", "-no-reboot",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(kernel), "-append", append,
                "-drive", f"file={disk},format=raw,if=ide,index=0"]
        if initrd:
            argv += ["-initrd", str(initrd)]
        for s in serials:
            argv += ["-serial", s]
        return argv

    def _seed(self) -> Path | None:
        p = self.root / "build" / "rootfs.cpio"
        return p if p.exists() else None

    def _workspace(self, att: Attempt) -> Path:
        d = att.request.workspace_path / "laplace"
        d.mkdir(parents=True, exist_ok=True)
        return d

    async def _keep_crash(self, att: Attempt, disk: Path, meta: dict, case: Path | None = None) -> tuple[bool, dict]:
        """Verify a recording cold, then publish it (staging + workspace) or
        quarantine it (outside canonical publication). Returns (verified, receipt)."""
        proto = _proto()
        v = await asyncio.to_thread(proto.verify_replay, str(disk), str(self.root / "build" / "laplace.elf"))
        receipt = {"format": "laplace-replay-receipt.v1", "meta": meta,
                   "status": "verified" if v.get("ok") else "unverified_crash_artifact",
                   "verify_replay": {k: v.get(k) for k in ("ok", "rc", "epochs", "epochs_diverged", "end")},
                   "kernel_sha256": artifacts.sha256_file(self.root / "build" / "laplace.elf")}
        packed = att.work / "disk.img.lpz"
        artifacts.pack(disk, packed)
        extra = {"case.fc1": case} if case and case.exists() else {}
        try:
            sha = self.staging.publish(packed, receipt, extra)
        except UnverifiedCrashArtifact:
            q = att.request.workspace_path / ".praxis" / "laplace-quarantine"   # never canonical
            q.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(packed, q / "disk.img.lpz")
            (q / "replay_receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True))
            return False, receipt
        receipt["disk_sha256"] = sha
        ws = self._workspace(att)
        shutil.copyfile(packed, ws / "disk.img.lpz")
        (ws / "replay_receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True))
        if extra:
            shutil.copyfile(case, ws / "case.fc1")
        return True, receipt

    async def _run(self, att: Attempt) -> Outcome:
        try:
            if att.mode == "record":
                out = await self._record(att)
            elif att.mode == "fuzz":
                out = await self._fuzz(att)
            else:
                out = await self._inspect(att)
        except asyncio.CancelledError:
            out = Outcome(OutcomeStatus.CANCELLED, "cancelled")
        except Exception as exc:  # the worker reports a failure, never a hang
            out = Outcome(OutcomeStatus.FAILED, "laplace_executor_error", stderr=f"{type(exc).__name__}: {exc}")
        if att.cancelled:
            out = Outcome(OutcomeStatus.CANCELLED, "cancelled")
        self._kill(att)
        shutil.rmtree(att.work, ignore_errors=True)
        self.results[att.request.attempt_id] = out
        return out

    # ---- record ----

    async def _record(self, att: Attempt) -> Outcome:
        s = att.spec
        disk = att.work / "disk.img"
        with open(disk, "wb") as f:
            f.truncate(int(s.get("disk_mib", 64)) << 20)
        log = att.work / "console.log"
        append = f"run={s['run']} {s.get('append', '')} exit".strip()
        argv = self._qemu(self.root / "build" / "laplace.elf", append, disk,
                          [f"file:{log}", "null", "null"], self._seed())
        p = await self._spawn(att, argv, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.wait_for(p.wait(), float(s.get("timeout_s", 600)))
        except TimeoutError:
            self._kill(att)
            return Outcome(OutcomeStatus.TIMED_OUT, "deadline_exceeded")
        text = log.read_text(errors="replace").replace("\r", "") if log.exists() else ""
        stop = re.search(r"monitor: stopped \((.*?)\) at epoch (\d+) step (\d+)", text)
        why = stop.group(1) if stop else "no stop"
        if why.startswith(("exit:", "idle:")):
            return Outcome(OutcomeStatus.COMPLETED, "laplace_run_completed", stdout=json.dumps({"stop": why}))
        meta = {"stop": why, "run": s["run"], "epoch": int(stop.group(2)) if stop else None,
                "step": int(stop.group(3)) if stop else None}
        ok, receipt = await self._keep_crash(att, disk, meta)
        summary = json.dumps({"stop": why, "verified": ok, "disk_sha256": receipt.get("disk_sha256"),
                              "verify_replay": receipt["verify_replay"]})
        if not ok:
            return Outcome(OutcomeStatus.FAILED, "unverified_crash_artifact", stdout=summary, exit_code=1)
        return Outcome(OutcomeStatus.FAILED, "laplace_crash_recorded", stdout=summary, exit_code=1)

    # ---- fuzz ----

    def _fuzz_argv(self, att: Attempt, out: Path, stats: Path) -> list[str]:
        s, b = att.spec, att.request.spec.budget or {}
        wall_s = int(b["wall_milliseconds"]) // 1000 if b.get("wall_milliseconds") else 0
        execs = int(b["tool_calls"]) if b.get("tool_calls") else 0
        driver = s.get("driver", "laplace-fuzz")
        if driver == "laplace-fuzz":
            argv = [sys.executable, str(self.root / "tools" / "laplace-fuzz"), "--run", s["run"], "--out", str(out),
                    "--mutate", s.get("mutate", "bytes,schedule,entropy"), "--stats-jsonl", str(stats)]
            if wall_s:
                argv += ["--time", str(max(1, wall_s - 30 if wall_s > 60 else wall_s))]   # room to verify
            if execs:
                argv += ["--execs", str(execs)]
            if s.get("seed") is not None:
                argv += ["--seed", str(int(s["seed"]))]
            if s.get("stop_on_crash", True):
                argv.append("--stop-on-crash")
            return argv
        if driver == "laplace-libafl":
            argv = [str(self.root / "tools" / "laplace-libafl" / "target" / "release" / "laplace-libafl"),
                    "--run", s["run"], "--out", str(out)]
            argv += ["--time", str(max(1, wall_s))] if wall_s else ["--iters", str(max(1, execs // 64))]
            if s.get("stop_on_crash", True):
                argv.append("--stop-on-crash")
            return argv
        # AFL++ through the proxy; crashes are triaged after the campaign.
        seeds = out / "seeds"
        seeds.mkdir(parents=True, exist_ok=True)
        (seeds / "seed").write_bytes(bytes(s.get("seed_input", "seed"), "utf-8"))
        argv = ["afl-fuzz", "-i", str(seeds), "-o", str(out / "afl"), "-t", "30000"]
        if wall_s:
            argv += ["-V", str(wall_s)]
        if execs:
            argv += ["-E", str(execs)]
        return argv + ["--", str(self.root / "build" / "laplace-afl-proxy"), "--run", s["run"], "--out", str(out)]

    def _usage(self, att: Attempt, rec: dict, last: dict, seq: int, cpu_ms: int) -> None:
        if self.report is None:
            return
        delta = {"wall_milliseconds": max(0, rec["wall_ms"] - last.get("wall_ms", 0)),
                 "tool_calls": max(0, rec["execs_total"] - last.get("execs_total", 0)),
                 "cpu_milliseconds": max(0, cpu_ms - last.get("cpu_ms", 0))}
        figures = ";".join(f"{k}={rec[k]}" for k in ("execs_total", "execs_per_sec", "edges_covered",
                                                     "unique_crashes", "wall_ms"))
        self.report(att.request.attempt_id, f"fuzz/v1;{figures};seq={seq}", delta)

    async def _fuzz(self, att: Attempt) -> Outcome:
        out, stats = att.work / "out", att.work / "stats.jsonl"
        argv = self._fuzz_argv(att, out, stats)
        env_extra = {}
        if att.spec.get("driver") == "laplace-afl-proxy":
            env_extra = {"AFL_SKIP_BIN_CHECK": "1", "AFL_NO_UI": "1", "AFL_SKIP_CPUFREQ": "1",
                         "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1", "AFL_NO_AFFINITY": "1",
                         "AFL_FORKSRV_INIT_TMOUT": "300000"}
        log = att.work / "driver.log"
        with open(log, "wb") as lf:
            p = await self._spawn(att, argv, env_extra, stdout=lf, stderr=asyncio.subprocess.STDOUT)
        t0 = time.monotonic()
        b = att.request.spec.budget or {}
        hard_wall = (int(b["wall_milliseconds"]) / 1000.0) if b.get("wall_milliseconds") else None
        last: dict[str, int] = {}
        seq = 0
        read = 0
        while p.returncode is None:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(p.wait(), 1.0)
            if stats.exists():
                lines = stats.read_text().splitlines()
                for line in lines[read:]:
                    with contextlib.suppress(ValueError):
                        rec = json.loads(line)
                        seq += 1
                        cpu = int(sum(os.times()[2:4]) * 1000)
                        self._usage(att, rec, last, seq, cpu)
                        last = {"wall_ms": rec["wall_ms"], "execs_total": rec["execs_total"], "cpu_ms": cpu}
                read = len(lines)
            if hard_wall is not None and time.monotonic() - t0 > hard_wall:
                self._kill(att)
                return Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "wall_budget_exhausted")
        if att.cancelled:
            return Outcome(OutcomeStatus.CANCELLED, "cancelled")
        if att.spec.get("driver") == "laplace-afl-proxy" and (out / "raw_crashes").is_dir():
            tri = await self._spawn(att, [sys.executable, str(self.root / "tools" / "laplace-triage"), str(out)],
                                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            await tri.wait()
        verified = sorted((out / "verified_crashes").glob("*")) if (out / "verified_crashes").is_dir() else []
        quarantined = sorted((out / "quarantine").glob("*")) if (out / "quarantine").is_dir() else []
        summary = {"driver": att.spec.get("driver", "laplace-fuzz"), "execs_total": last.get("execs_total", 0),
                   "wall_ms": last.get("wall_ms", 0), "verified": [d.name for d in verified],
                   "quarantined": [d.name for d in quarantined]}
        if verified:
            b0 = verified[0]
            meta = {"source": summary["driver"], "bundle": b0.name, "run": att.spec["run"]}
            rr = b0 / "replay_receipt.json"
            if rr.exists():
                meta["driver_receipt"] = json.loads(rr.read_text()).get("meta", {})
            ok, receipt = await self._keep_crash(att, b0 / "disk.img", meta, b0 / "case.fc1")
            summary.update({"disk_sha256": receipt.get("disk_sha256"), "verify_replay": receipt["verify_replay"]})
            if ok:
                return Outcome(OutcomeStatus.COMPLETED, "laplace_crash_verified", stdout=json.dumps(summary))
            return Outcome(OutcomeStatus.FAILED, "unverified_crash_artifact", stdout=json.dumps(summary), exit_code=1)
        if quarantined:
            return Outcome(OutcomeStatus.FAILED, "unverified_crash_artifact", stdout=json.dumps(summary), exit_code=1)
        return Outcome(OutcomeStatus.COMPLETED, "no_crash_found", stdout=json.dumps(summary))

    # ---- inspect ----

    async def _inspect(self, att: Attempt) -> Outcome:
        s = att.spec
        bundle = self.staging.verified(s["disk_sha256"])
        disk = att.work / "disk.img"
        artifacts.unpack(bundle / "disk.img.lpz", disk)
        mcp_port, gdb_port = free_port(), free_port()
        log = att.work / "console.log"
        argv = self._qemu(self.root / "build" / "laplace.elf", "inspect", disk,
                          [f"file:{log}", f"tcp:127.0.0.1:{gdb_port},server,nowait",
                           f"tcp:127.0.0.1:{mcp_port},server,nowait"], self._seed())
        p = await self._spawn(att, argv, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        deadline = time.monotonic() + float(s.get("boot_timeout_s", 600))
        while not (log.exists() and "monitor: inspecting" in log.read_text(errors="replace")):
            if p.returncode is not None or time.monotonic() > deadline:
                return Outcome(OutcomeStatus.FAILED, "laplace_inspect_failed",
                               stderr=log.read_text(errors="replace")[-2000:] if log.exists() else "")
            await asyncio.sleep(0.2)
        mcp_cmd = [sys.executable, str(self.root / "tools" / "laplace-mcp"), "--port", str(mcp_port)]
        endpoint = {"mcp": {"transport": "stdio", "command": mcp_cmd, "tcp": f"127.0.0.1:{mcp_port}"},
                    "gdb": f"127.0.0.1:{gdb_port}", "disk_sha256": s["disk_sha256"]}
        ws = self._workspace(att)
        (ws / "endpoint.json").write_text(json.dumps(endpoint, indent=2))
        if s.get("diagnose") == "techne-fixture":
            from laplace_praxis import techne_fixture
            diag = await techne_fixture.diagnose(mcp_cmd, self.root, ws)
            (ws / "diagnosis.json").write_text(json.dumps(diag, indent=2, sort_keys=True))
            ok = diag.get("source_line") is not None and diag.get("epochs_diverged") == 0
            return Outcome(OutcomeStatus.COMPLETED if ok else OutcomeStatus.FAILED,
                           "laplace_diagnosed" if ok else "laplace_diagnosis_incomplete",
                           stdout=json.dumps(diag), exit_code=0 if ok else 1)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(p.wait(), float(s.get("serve_s", 600)))
        return Outcome(OutcomeStatus.COMPLETED, "laplace_inspect_served", stdout=json.dumps(endpoint))
