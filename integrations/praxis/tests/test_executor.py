"""The Laplace executors on their own (#272): budgets, hard cancel, kept crashes."""

import asyncio
import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from praxis.executors.outcomes import OutcomeStatus
from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.spec import ProcessSpec

from laplace_praxis.artifacts import Staging, UnverifiedCrashArtifact, pack, unpack
from laplace_praxis.executor import LaplaceExecutor, laplace_root, parse_usage_id

ROOT = laplace_root()


def request(tmp, executor, inputs, budget=None, attempt="a1"):
    ws = tmp / "ws" / attempt
    ws.mkdir(parents=True, exist_ok=True)
    spec = ProcessSpec("test", executor, inputs={"laplace": inputs}, budget=budget or {})
    return ExecutionRequest("p-" + attempt, attempt, spec, "w-" + attempt, ws)


def qemu_children():
    out = subprocess.run(["pgrep", "-f", "laplace-fuzz-|laplace-fuzz/|qemu-system.*laplace"], capture_output=True,
                         text=True).stdout.split()
    return [p for p in out if int(p) != os.getpid()]


def test_a_fuzz_spec_without_a_budget_is_refused_before_anything_boots(tmp_path):
    async def go():
        ex = LaplaceExecutor("laplace-fuzz", Staging(tmp_path / "staging"))
        before = qemu_children()
        ctrl = await ex.start(request(tmp_path, "laplace-fuzz", {"mode": "fuzz", "run": "heisenbug,noise,noise"}))
        assert (ctrl.applied, ctrl.reason) == (False, "unbounded_fuzz_spec")
        assert ex.attempts == {} and qemu_children() == before
        ctrl = await ex.start(request(tmp_path, "laplace-fuzz", {"mode": "fuzz", "run": "x", "driver": "evil"},
                                      {"tool_calls": 10}, attempt="a2"))
        assert (ctrl.applied, ctrl.reason) == (False, "unknown_fuzz_driver")
    asyncio.run(go())


def test_usage_ids_carry_the_campaign_figures():
    f = parse_usage_id("fuzz/v1;execs_total=120;execs_per_sec=40.5;edges_covered=39;unique_crashes=1;wall_ms=3000;seq=3")
    assert f == {"execs_total": 120, "execs_per_sec": 40.5, "edges_covered": 39, "unique_crashes": 1,
                 "wall_ms": 3000, "seq": 3}


def test_packed_images_round_trip_and_unverified_recordings_are_never_handed_out(tmp_path):
    img = tmp_path / "disk.img"
    with open(img, "wb") as f:
        f.truncate(64 << 20)
        f.seek(5 << 20)
        f.write(b"keyframe" * 1000)
    sha = pack(img, tmp_path / "disk.img.lpz")
    assert (tmp_path / "disk.img.lpz").stat().st_size < 100_000
    unpack(tmp_path / "disk.img.lpz", tmp_path / "back.img")
    assert (tmp_path / "back.img").read_bytes() == img.read_bytes()
    st = Staging(tmp_path / "staging")
    bad = {"status": "unverified_crash_artifact", "verify_replay": {"epochs": 2, "epochs_diverged": 1}}
    with pytest.raises(UnverifiedCrashArtifact):
        st.publish(tmp_path / "disk.img.lpz", bad)
    assert (tmp_path / "staging" / "quarantine" / sha).is_dir()
    with pytest.raises(UnverifiedCrashArtifact):
        st.verified(sha)
    good = {"status": "verified", "verify_replay": {"epochs": 2, "epochs_diverged": 0}}
    assert st.publish(tmp_path / "disk.img.lpz", good) == sha and st.verified(sha).is_dir()


def test_inspect_refuses_a_recording_that_is_not_verified(tmp_path):
    async def go():
        ex = LaplaceExecutor("laplace-inspect", Staging(tmp_path / "staging"))
        ctrl = await ex.start(request(tmp_path, "laplace-inspect", {"mode": "inspect", "disk_sha256": "0" * 64}))
        assert not ctrl.applied and ctrl.reason.startswith("unverified_crash_artifact")
    asyncio.run(go())


def test_record_keeps_a_crash_as_a_verified_disk_image_and_receipt(tmp_path):
    async def go():
        st = Staging(tmp_path / "staging")
        ex = LaplaceExecutor("laplace", st)
        req = request(tmp_path, "laplace", {"mode": "record", "run": "heisenbug,noise,noise", "timeout_s": 900})
        assert (await ex.start(req)).applied
        out = await ex.collect_result(req.attempt_id)
        assert (out.status, out.reason) == (OutcomeStatus.FAILED, "laplace_crash_recorded"), out
        summary = json.loads(out.stdout)
        assert summary["verified"] and summary["verify_replay"]["epochs_diverged"] == 0
        ws = req.workspace_path / "laplace"
        receipt = json.loads((ws / "replay_receipt.json").read_text())
        assert receipt["status"] == "verified" and (ws / "disk.img.lpz").exists()
        assert st.verified(receipt["disk_sha256"]).is_dir()
        return receipt["disk_sha256"]
    asyncio.run(go())


def test_hard_cancel_kills_qemu_within_250_ms_and_keeps_committed_bundles(tmp_path):
    async def go():
        st = Staging(tmp_path / "staging")
        img = tmp_path / "d.img"
        with open(img, "wb") as f:
            f.truncate(1 << 20)
            f.write(b"x")
        pack(img, tmp_path / "d.lpz")
        kept = st.publish(tmp_path / "d.lpz", {"status": "verified", "verify_replay": {"epochs": 1, "epochs_diverged": 0}})
        ex = LaplaceExecutor("laplace-fuzz", st)
        req = request(tmp_path, "laplace-fuzz", {"mode": "fuzz", "run": "musl_fuzzhttp", "mutate": "bytes",
                                                 "stop_on_crash": False}, {"wall_milliseconds": 600_000})
        assert (await ex.start(req)).applied
        att = ex.attempts[req.attempt_id]
        for _ in range(600):                       # until the machine is up and fuzzing
            await asyncio.sleep(0.1)
            if (att.work / "stats.jsonl").exists():
                break
        assert (att.work / "stats.jsonl").exists(), "the campaign never started"
        pgid = att.proc.pid
        t0 = time.monotonic()
        ctrl = await ex.cancel(req.attempt_id)
        took = time.monotonic() - t0
        out = await ex.collect_result(req.attempt_id)
        assert ctrl.applied and ctrl.reason == "cancelled" and out.status is OutcomeStatus.CANCELLED
        assert took < 0.25, f"cancel took {took * 1000:.0f} ms"
        # SIGKILLed at once; QEMU, orphaned with its driver, waits a moment for init to reap it.
        for _ in range(40):
            alive = subprocess.run(["pgrep", "-g", str(pgid)], capture_output=True, text=True).stdout.split()
            if not alive:
                break
            await asyncio.sleep(0.05)
        assert alive == [], f"processes left in the attempt's group: {alive}"
        assert st.verified(kept).is_dir()          # the committed bundle is intact
    asyncio.run(go())
