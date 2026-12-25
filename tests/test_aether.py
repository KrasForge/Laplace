#!/usr/bin/env python3
"""aether/ without a machine: oracles, drawn faults, transcripts, the shrinker
(against a stand-in for the simulator), the Logos importer, states, and the
nightly job's deliveries (against a local HTTP server)."""

import concurrent.futures
import datetime
import glob
import http.server
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from aether import campaign, logos, multiverse, nightly, oracles, sandbox, services, transcript  # noqa: E402

try:
    import jsonschema
except ImportError:
    jsonschema = None
try:
    import yaml
except ImportError:
    yaml = None
S = 10**9
fails = 0


def check(ok, what):
    global fails
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    fails += not ok


def refused(fn, *a, **k):
    try:
        fn(*a, **k)
    except (sandbox.SimError, ValueError) as e:
        return str(e) or "refused"
    return ""


class Said:
    """A run that printed these (seconds, node, text)."""
    def __init__(self, *lines):
        self.lines, self.late = [(int(t * S), n, x) for t, n, x in lines], False


def test_oracles():
    f, w, h = oracles.fencing, oracles.wap, oracles.healthy
    check(not f(Said((1, 1, "promised gen=2"), (2, 2, "stores gen=1 from seq=1"), (3, 1, "stores gen=2 from seq=9"))),
          "fencing: another node may still store the old generation")
    v = f(Said((1, 1, "promised gen=2"), (2, 1, "stores gen=1 from seq=1")))
    check(v and v["node"] == 1 and v["at_ns"] == 2 * S, "fencing: a node that promised may not")
    check(w(Said((1, 1, "manifest TORN: 0 bytes"))) and w(Said((1, 1, "rows LOST: batch=1"))), "wap: torn, and lost")
    check(w(Said((1, 2, "acked batches=3"), (2, 1, "published batches=2"))), "wap: acknowledged, and gone")
    check(not w(Said((1, 1, "published batches=0"), (2, 2, "acked batches=3"), (3, 1, "published batches=3"))), "wap: good")
    check(h(Said((1, 0, "node 2's program died of signal 11"))) and h(Said((1, 0, "node 2's program exited with status 3")))
          and not h(Said((1, 0, "node 2's program exited with status 0"), (1, 1, "node 2's program died of signal 11"))),
          "healthy: only the simulator's word, and only failures")
    scn = sandbox.Scenario({"name": "x", "run": ["a"], "oracles": ["fencing"], "never": ["panic"]})
    v = oracles.judge(scn, Said((1, 1, "a panic"), (2, 1, "promised gen=2"), (3, 1, "stores gen=1")))
    check(v["oracle"] == "never", "the first violation counts")


def _snapshot_wal_db(src_dir, dst_dir, name="state.db"):
    """Copy a live SQLite DB and its -wal/-shm files as a power-cut snapshot."""
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, name)
    for suffix in ("", "-wal", "-shm"):
        src = os.path.join(src_dir, name + suffix)
        if os.path.isfile(src):
            shutil.copy2(src, dst + suffix)
    return dst


def test_sqlite_wal_oracle():
    sw = oracles.sqlite_wal
    # Log-based checks: clean Praxis & WAL recovery streams pass.
    check(not sw(Said((1, 1, "up cursor=0 integrity=ok"), (2, 1, "wal committed seq=4"),
                      (3, 1, "wal recovered seq=4"), (4, 1, "up cursor=4 integrity=ok"))),
          "sqlite_wal: clean WAL and Praxis startup logs pass")
    # Integrity failure fails closed.
    v = sw(Said((1, 1, "up cursor=4 integrity=*** in database main ***")))
    check(v and v["oracle"] == "sqlite_wal" and v["node"] == 1, "sqlite_wal: failed PRAGMA integrity_check fails closed")
    # Cursor regression after power cut fails closed.
    v = sw(Said((1, 1, "up cursor=5 integrity=ok"), (2, 1, "up cursor=3 integrity=ok")))
    check(v and v["oracle"] == "sqlite_wal" and "cursor=5" in v["text"], "sqlite_wal: regressed cursor fails closed")
    # Committed WAL sequence regression fails closed.
    v = sw(Said((1, 1, "wal committed seq=7"), (2, 1, "wal recovered seq=5")))
    check(v and v["oracle"] == "sqlite_wal" and "7 was committed" in v["text"], "sqlite_wal: lost committed WAL seq fails closed")
    # Explicit torn/malformed lines fail closed.
    check(sw(Said((1, 1, "wal TORN: frame 3"))) and sw(Said((1, 1, "database disk image is malformed"))),
          "sqlite_wal: torn WAL and malformed DB messages fail closed")
    # Judge picks sqlite_wal via Scenario.
    scn = sandbox.Scenario({"name": "w", "run": ["a"], "oracles": ["sqlite_wal", "healthy"]})
    v = oracles.judge(scn, Said((1, 1, "wal committed seq=2"), (2, 1, "wal recovered seq=1")))
    check(v and v["oracle"] == "sqlite_wal", "sqlite_wal: judged through Scenario.oracles")

    # Binary WAL & power-cut sabotage checks on a real SQLite WAL database.
    with tempfile.TemporaryDirectory() as d:
        live_dir = os.path.join(d, "live")
        os.makedirs(live_dir)
        live_db = os.path.join(live_dir, "state.db")
        con = sqlite3.connect(live_db)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=FULL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("CREATE TABLE commits(seq INTEGER PRIMARY KEY, payload TEXT)")
            for i in range(1, 6):
                con.execute("INSERT INTO commits VALUES (?, ?)", (i, f"entry-{i}"))
                con.commit()

            # 1. Clean power-cut snapshot with all WAL frames intact passes, without mutating evidence.
            clean_db = _snapshot_wal_db(live_dir, os.path.join(d, "clean"))
            wal_before = open(clean_db + "-wal", "rb").read()
            check(oracles.verify_sqlite_wal(clean_db, expected_committed=5, query="SELECT COUNT(*) FROM commits") is None,
                  "sqlite_wal: clean WAL passes checksum, integrity_check, and commit conservation")
            check(oracles.verify_sqlite_wal(clean_db, expected_committed=5) is None,
                  "sqlite_wal: clean WAL passes commit-frame count check")
            check(open(clean_db + "-wal", "rb").read() == wal_before,
                  "sqlite_wal: verification does not mutate original WAL evidence")

            # 2. Sabotage: torn trailing WAL frame (mid-frame sector loss).
            torn_trunc = _snapshot_wal_db(live_dir, os.path.join(d, "torn_trunc"))
            with open(torn_trunc + "-wal", "r+b") as f:
                f.truncate(len(wal_before) - 512)
            v = oracles.verify_sqlite_wal(torn_trunc)
            check(v and v["oracle"] == "sqlite_wal" and "torn/truncated" in v["text"],
                  "sqlite_wal sabotage: truncated mid-frame WAL fails closed")

            # 3. Sabotage: torn sector write inside last WAL frame payload (checksum mismatch).
            torn_sector = _snapshot_wal_db(live_dir, os.path.join(d, "torn_sector"))
            data = bytearray(wal_before)
            data[-256] ^= 0xFF
            with open(torn_sector + "-wal", "wb") as f:
                f.write(data)
            v = oracles.verify_sqlite_wal(torn_sector)
            check(v and v["oracle"] == "sqlite_wal" and "checksum mismatch" in v["text"],
                  "sqlite_wal sabotage: torn sector inside WAL frame fails closed")

            # 4. Sabotage: torn/corrupted WAL header.
            torn_hdr = _snapshot_wal_db(live_dir, os.path.join(d, "torn_hdr"))
            hdr_bad = bytearray(wal_before)
            hdr_bad[24] ^= 0x01
            with open(torn_hdr + "-wal", "wb") as f:
                f.write(hdr_bad)
            v = oracles.verify_sqlite_wal(torn_hdr)
            check(v and v["oracle"] == "sqlite_wal" and "header checksum mismatch" in v["text"],
                  "sqlite_wal sabotage: corrupted WAL header fails closed")

            # 5. Sabotage: un-fsynced tail frames dropped on power cut (valid WAL, but lost commits).
            page_size = struct.unpack(">I", wal_before[8:12])[0]
            frame_size = 24 + page_size
            unfsynced = _snapshot_wal_db(live_dir, os.path.join(d, "unfsynced"))
            with open(unfsynced + "-wal", "wb") as f:
                f.write(wal_before[:-2 * frame_size])
            if os.path.exists(unfsynced + "-shm"):
                os.unlink(unfsynced + "-shm")
            v = oracles.verify_sqlite_wal(unfsynced, expected_committed=5, query="SELECT COUNT(*) FROM commits")
            check(v and v["oracle"] == "sqlite_wal" and "un-fsynced/lost" in v["text"],
                  "sqlite_wal sabotage: dropped un-fsynced WAL commits fail closed")

            # 6. Sabotage: corrupted main DB (missing fsync / torn main DB page).
            corrupt_db = _snapshot_wal_db(live_dir, os.path.join(d, "corrupt"))
            for suffix in ("-wal", "-shm"):
                if os.path.exists(corrupt_db + suffix):
                    os.unlink(corrupt_db + suffix)
            with open(corrupt_db, "wb") as f:
                f.write(b"NOT A SQLITE DATABASE" + b"\x00" * 4096)
            v = oracles.verify_sqlite_wal(corrupt_db)
            check(v and v["oracle"] == "sqlite_wal", "sqlite_wal sabotage: corrupted main database fails closed")

            # 7. Run.wal_dbs attachment checked by sqlite_wal(run).
            run = Said((1, 1, "up cursor=5 integrity=ok"))
            run.wal_dbs = [torn_sector]
            v = sw(run)
            check(v and v["oracle"] == "sqlite_wal" and "checksum mismatch" in v["text"],
                  "sqlite_wal: Run.wal_dbs violations fail closed")

            # 8. Missing database fails closed; cleanly checkpointed database passes.
            check(oracles.verify_sqlite_wal(os.path.join(d, "nope.db")) is not None,
                  "sqlite_wal: missing database fails closed")
        finally:
            con.close()
        check(oracles.verify_sqlite_wal(live_db, expected_committed=5, query="SELECT COUNT(*) FROM commits") is None,
              "sqlite_wal: cleanly checkpointed WAL database passes")


def test_live_services():
    # Fail closed when live binaries/checkouts are not configured.
    check(refused(services.discover_service, "praxis", env={})
          and refused(services.discover_service, "metron", env={})
          and refused(services.discover_service, "unknown", env={}),
          "services: missing or unknown live services fail closed")
    # Standalone reference C simulations are rejected by verify_live_scenario.
    check(refused(services.verify_live_scenario, sandbox.Scenario.load("lease"), "praxis")
          and refused(services.verify_live_scenario, sandbox.Scenario.load("ledger"), "metron"),
          "services: standalone C reference simulations are refused as live service checks")

    with tempfile.TemporaryDirectory() as d:
        # Binary adapter wiring for live Praxis and Metron executables.
        praxis_bin = os.path.join(d, "praxis")
        metron_bin = os.path.join(d, "metron")
        for p in (praxis_bin, metron_bin):
            with open(p, "wb") as f:
                f.write(b"#!/bin/sh\nexit 0\n")
            os.chmod(p, 0o755)

        p_scn = services.praxis_scenario(binary=praxis_bin)
        m_scn = services.metron_scenario(binary=metron_bin)
        services.verify_live_scenario(p_scn, "praxis")
        services.verify_live_scenario(m_scn, "metron")
        check(p_scn.files() == {"/bin/praxis": praxis_bin} and "sqlite_wal" in p_scn.oracles and "fencing" in p_scn.oracles,
              "services: live Praxis binary scenario wired with fencing + sqlite_wal + vdisk/vnet faults")
        check(m_scn.files() == {"/bin/metron": metron_bin} and "sqlite_wal" in m_scn.oracles and "wap" in m_scn.oracles,
              "services: live Metron binary scenario wired with wap + sqlite_wal + vdisk/vnet faults")
        check(all(transcript.WHEN.match(s["when"]) and transcript.DO.match(s["do"]) for s in transcript.draw(p_scn, 1, 50))
              and all(transcript.WHEN.match(s["when"]) and transcript.DO.match(s["do"]) for s in transcript.draw(m_scn, 1, 50)),
              "services: live Praxis and Metron scenarios draw valid vdisk/vnet fault schedules")

        # Source checkout adapter wiring (both env var discovery and explicit source_root).
        p_root = os.path.join(d, "Praxis")
        m_root = os.path.join(d, "Metron")
        os.makedirs(os.path.join(p_root, "src", "praxis"))
        os.makedirs(os.path.join(p_root, "laplace"))
        os.makedirs(os.path.join(m_root, "src", "metron"))
        for rel in ("src/praxis/__init__.py", "laplace/host.py", "laplace/worker.py", "laplace/reader.py"):
            with open(os.path.join(p_root, rel), "w") as f:
                f.write("# stub\n")
        with open(os.path.join(m_root, "src", "metron", "__init__.py"), "w") as f:
            f.write("# stub\n")

        p_src = services.praxis_scenario(env={"LAPLACE_PRAXIS_ROOT": p_root}, python_bin=sys.executable)
        m_src = services.metron_scenario(env={"LAPLACE_METRON_ROOT": m_root}, python_bin=sys.executable,
                                         out_dir=os.path.join(d, "metron-shims"))
        services.verify_live_scenario(p_src, "praxis")
        services.verify_live_scenario(m_src, "metron")
        check("/praxis/host.py" in p_src.files() and "/metron/node_publish.py" in m_src.files(),
              "services: source checkout adapters wire live Praxis and Metron entrypoints")


def test_scenarios():
    for path in glob.glob(os.path.join(ROOT, "aether", "scenarios", "*.json")):
        scn = sandbox.Scenario.load(os.path.basename(path)[:-5])
        a, b = transcript.draw(scn, 5, 300), transcript.draw(scn, 5, 300)
        check(a == b and a != transcript.draw(scn, 6, 300), f"{scn.name}: faults are the seed's")
        check(all(transcript.WHEN.match(s["when"]) and transcript.DO.match(s["do"]) for s in a), f"{scn.name}: and are steps")
        with tempfile.TemporaryDirectory() as d:
            # The kernel's own parser takes them.
            src, exe = os.path.join(d, "p.c"), os.path.join(d, "p")
            with open(src, "w") as f:
                f.write('#include <stdio.h>\n#include "simplan.h"\nstatic char t[1 << 20]; static sim_fault_t f[4096];\n'
                        "int main(void) { uint32_t n = (uint32_t)fread(t, 1, sizeof t, stdin); sim_plan_t p = { .faults = f };\n"
                        "const char* why = 0; uint32_t l = simplan_parse(t, n, &p, 4096, &why);\n"
                        'if (l) printf("line %u: %s\\n", l, why); return l != 0 || p.n != 300; }\n')
            subprocess.run([os.environ.get("CC", "cc"), "-iquote", os.path.join(ROOT, "include"), "-o", exe, src,
                            os.path.join(ROOT, "kernel", "simplan.c")], check=True)
            r = subprocess.run([exe], input=scn.plan(a).encode(), stdout=subprocess.PIPE)
            check(r.returncode == 0, f"{scn.name}: the kernel parses them {r.stdout.decode()}")
    check(refused(sandbox.Scenario, {"name": "x", "run": ['a" exit']}) and refused(sandbox.Scenario, {"name": "x", "run": ["a"], "end": ["node 1"]})
          and refused(sandbox.Scenario, {"name": "x", "run": ["a"], "oracles": ["none"]}) and refused(sandbox.Scenario.load, "none"),
          "bad scenarios are refused")
    check(all(sandbox.ns(sandbox.span(n)) == n for n in (0, 1, 999, 1000, 90 * S, 3600 * S, 3601 * S)), "times survive")


def fake(monkey):
    """sandbox.run, but failing when both of two steps are there."""
    def run(scn, seed, steps, **kw):
        whens = [s["when"] for s in steps]
        r = Said((1, 1, "starting up"), (3, 1, "leads gen=1"), (5, 1, "leads gen=1"))
        r.violation = None
        cut = next((s for s in steps if s["do"].startswith("cut 1>2")), None)
        fall = next((s for s in steps if s["do"].startswith("power 2")), None)
        if cut and fall and sandbox.ns(cut["do"].split()[-1]) >= S:
            r.violation = {"oracle": "fencing", "node": 1, "at_ns": 9 * S, "text": f"{len(whens)}"}
        return r
    sandbox.run, monkey = run, sandbox.run
    return monkey


def test_transcripts():
    scn = sandbox.Scenario.load("lease")
    steps = transcript.draw(scn, 1, 10000)
    steps = [s for s in steps if not s["do"].startswith(("cut 1>2", "power 2"))]
    steps[2000:2000] = [{"when": "at 4s", "do": "cut 1>2 for 7123ms"}]
    steps[7000:7000] = [{"when": "disk 2 fsync 3", "do": "power 2 for 1s"}]
    real = fake(None)
    try:
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            v = sandbox.run(scn, 1, steps).violation
            small, runs = transcript.shrink(scn, 1, steps, v, pool)
            check(small == [{"when": 'say 1 1 "leads gen=1"', "do": "cut 1>2 for 1s"},
                            {"when": "disk 2 fsync 3", "do": "power 2 for 100ms"}],
                  f"{len(steps)} faults shrink to the two that matter, shorter, tied to a line, in {runs} runs")
            check(runs < 200, "... in few runs")
    finally:
        sandbox.run = real
    check(transcript.anchor({"when": "at 6s", "do": "drop"}, Said((1, 1, "a line"), (5, 1, "a line")).lines)["when"]
          == 'say 1 2 "a line"', "the second time a line is printed is the second")
    check(transcript.anchor({"when": "at 6s", "do": "drop"}, Said((7, 1, "a line")).lines) is None, "no line before: no anchor")
    t = transcript.make(scn, 1, small, v, shrunk={"from": 10000, "runs": runs}, other_seeds={"tried": 8, "broken": 1})
    if jsonschema:
        with open(os.path.join(ROOT, "schemas", "laplace.fault-transcript-v1.json")) as f:
            schema = json.load(f)
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.validate(t, schema)
        check(True, "it is what its schema says")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "t.json")
        transcript.save(t, path)
        check(transcript.load(path) == t, "saved and loaded")
        for name, change in (("another seed", {"seed": 2}), ("a line of its own",
                             {"steps": [{"when": "at 1s", "do": "drop\nend 1s"}]}), ("another schema", {"schema": "x"})):
            bad = {**t, **change}
            if "seed" not in change:
                bad["digest"] = transcript.digest(bad)
            transcript.save(bad, path)
            check(refused(transcript.load, path), f"refused: {name}")


def test_strangers():
    with tempfile.TemporaryDirectory() as d:
        mine = os.path.join(d, "mine")
        with open(mine, "w") as f:
            f.write("program")
        scn = sandbox.Scenario({"name": "x", "run": ["/bin/p"], "image": {"/bin/p": mine}})
        t = transcript.make(scn, 1, [], {"oracle": "healthy", "node": 1, "at_ns": 1, "text": "x"})
        check(transcript.scenario(t).files() == {"/bin/p": mine}, "a transcript's own program is used as it was")
        with open(mine, "w") as f:
            f.write("something else")
        check("--image /bin/p=FILE" in refused(transcript.scenario, t), "another file is not taken because it is named")
        check(transcript.scenario(t, image={"/bin/p": mine}).files() == {"/bin/p": mine}, "... but when the user names it")


def test_states():
    scn = sandbox.Scenario.load("lease")
    sig = lambda lines, steps, at: multiverse.signature(scn, Said(*lines).lines, steps, int(at * S))  # noqa: E731
    a = [(1, 1, "promised gen=1"), (1, 2, "leads gen=1")]
    b = [(1, 3, "promised gen=7"), (1, 1, "leads gen=7"), (1, 1, "committed gen=7 seq=9")]
    check(sig(a, [], 2) == sig(b, [], 2), "which node is which, and how high the numbers are, is no matter")
    cut = [{"when": "at 1s", "do": "cut 1-* for 3s"}]
    check(sig(a, cut, 2) != sig(a, [], 2) and sig(a, cut, 5) == sig(a, [], 5), "a fault counts while it lasts")


def test_logos():
    def trace(steps, **more):
        run = {"contract": logos.CONTRACT, "model": "GenerationFencing", "property": "NoZombieCommit", "kind": "invariant",
               "steps": [{"index": i, "action": a, "state": {"generation": g}} for i, (a, g) in enumerate(steps)], **more}
        return {**run, "digest": logos._digest(run)}
    good = trace([(None, 0), ("Place", 1), ("DeclareLost", 1), ("Place", 2), ("DeclareLost", 2), ("Commit", 2)])
    scn, t = logos.as_transcript(good, 3)
    check(scn.name == "lease" and [s["when"] for s in t["steps"]] ==
          [f'say * {n} "committed gen={g} "' for g in (1, 2) for n in (2, 3)], "each loss is of its own generation")
    check(t["violation"]["oracle"] == "fencing" and t["source"]["counterexample"] == good["digest"], "and says where it is from")
    with tempfile.TemporaryDirectory() as d:
        def loads(run):
            path = os.path.join(d, "c.json")
            with open(path, "w") as f:
                json.dump(run, f)
            return logos.load(path)
        check(loads(good) == good and loads({"status": "REFUTED", "counterexample": good}) == good, "bare, or in a receipt")
        check(refused(loads, {**good, "property": "Other"}) and refused(loads, {"contract": "x"}), "damaged ones are refused")
    check(refused(logos.as_transcript, trace([(None, 0), ("Teleport", 1)])), "an action the binding does not know is refused")
    check(refused(logos.as_transcript, trace([(None, 0)], model="../lease")), "and a model without a binding")


def test_nightly():
    # The example of AWS's documentation for a GET, with the headers used here.
    h = nightly.signed("PUT", "http://127.0.0.1:9/b/k", b"x", "id", "secret", "garage",
                       datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc))
    check(h["x-amz-date"] == "20260102T030405Z" and "Credential=id/20260102/garage/s3/aws4_request" in h["Authorization"]
          and "secret" not in json.dumps(h), "a signature names its key and keeps the secret")
    got, codes = [], []

    class Server(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            got.append((self.command, self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(codes.pop(0) if codes else 200)
            self.send_header("Location", "http://127.0.0.1:1/")
            self.end_headers()
        do_POST = do_PUT

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    at = f"http://127.0.0.1:{server.server_port}"
    env = {"LAPLACE_S3_ENDPOINT": at, "LAPLACE_S3_BUCKET": "ci", "LAPLACE_S3_KEY_ID": "id", "LAPLACE_S3_SECRET": "s3cret",
           "LAPLACE_INBOX_URL": at + "/api/public/blueprints/webhook/7/hook", "LAPLACE_INBOX_SECRET": "hush"}
    scn = sandbox.Scenario.load("lease")
    v = {"oracle": "fencing", "node": 1, "at_ns": 1, "text": "stores gen=1"}
    t = transcript.make(scn, 1, [{"when": "at 1s", "do": "power 1 for 1s"}], v, bundle={"file": "a.laplace"})
    real, nightly.time.sleep = nightly.time.sleep, lambda s: None
    try:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.transcript.json")
            transcript.save(t, path)
            with open(os.path.join(d, "a.laplace"), "wb") as f:
                f.write(b"bundle")
            codes[:] = [503]                                 # tried again
            nightly.deliver(t, path, env, lambda x: None)
            check([g[0] for g in got] == ["PUT", "PUT", "PUT", "POST"], "two files uploaded, one after a 503; one post")
            check(got[2][1].endswith("/a.laplace") and got[2][1].startswith("/ci/laplace/") and got[2][3] == b"bundle",
                  "named by their hash")
            post = json.loads(got[3][3])
            check(got[3][2]["Idempotency-Key"] == t["digest"] and got[3][2]["X-Webhook-Secret"] == "hush"
                  and post["transcript"] == t and len(post["files"]) == 2, "the inbox gets the transcript and where the files are")
            check(not any("s3cret" in json.dumps(g[2]) or "hush" in str(g[3]) for g in got), "no secret in a body or in S3's headers")
            codes[:] = [302]
            n = len(got)
            check("302" in refused(nightly.put, path, env) and len(got) == n + 1, "a redirect is not followed")
            codes[:] = [403]
            check("403" in refused(nightly.put, path, env), "a refusal is an error")
            nightly.deliver(t, path, {}, lambda x: None)
            check(len(got) == n + 2, "nothing is sent where nothing is configured")
            bad = os.path.join(d, "m.json")
            with open(bad, "w") as f:
                json.dump({"schema": nightly.SCHEMA, "jobs": [{"scenario": "lease"}]}, f)
            check(refused(nightly.load, bad) and nightly.load(os.path.join(ROOT, "deploy", "nightly.json")), "manifests are checked")
    finally:
        nightly.time.sleep = real
        server.shutdown()
    check(refused(campaign.seeds, "1-x") and refused(campaign.seeds, "9-1") and len(campaign.seeds("3")) == 1, "seeds: A-B")


def test_oikos_nightly_manifest():
    manifest_path = os.path.join(ROOT, "deploy", "oikos", "nightly-sweep.yaml")
    with open(manifest_path) as f:
        raw = f.read()
    if yaml is None:
        check("LAPLACE_INBOX_URL" in raw and "LAPLACE_INBOX_SECRET" in raw and "modulo-backend" in raw,
              "nightly-sweep.yaml wires Modulo inbox and Cilium egress (raw text fallback)")
        return

    docs = [d for d in yaml.safe_load_all(raw) if d]
    by_kind = {d["kind"]: d for d in docs}
    check(set(by_kind) == {"ExternalSecret", "CronJob", "CiliumNetworkPolicy"},
          "nightly-sweep.yaml defines ExternalSecret, CronJob, and CiliumNetworkPolicy")
    check(all(d["metadata"]["namespace"] == "laplace" and d["metadata"]["name"] == "laplace-sweep" for d in docs),
          "nightly-sweep.yaml resources live in namespace laplace as laplace-sweep")

    # ExternalSecret wires both Garage S3 and Modulo Reviewer Inbox credentials from OpenBao.
    es = by_kind["ExternalSecret"]
    es_data = {item["secretKey"]: item["remoteRef"] for item in es["spec"]["data"]}
    check(es["spec"]["secretStoreRef"] == {"kind": "ClusterSecretStore", "name": "openbao"}
          and es["spec"]["target"]["name"] == "laplace-sweep",
          "nightly-sweep ExternalSecret targets laplace-sweep via openbao")
    check({"LAPLACE_S3_KEY_ID", "LAPLACE_S3_SECRET", "LAPLACE_INBOX_URL", "LAPLACE_INBOX_SECRET"} <= set(es_data),
          "nightly-sweep ExternalSecret maps S3 and Modulo inbox keys")
    check(es_data["LAPLACE_INBOX_URL"] == {"key": "apis/laplace", "property": "LAPLACE_INBOX_URL"}
          and es_data["LAPLACE_INBOX_SECRET"] == {"key": "apis/laplace", "property": "LAPLACE_INBOX_SECRET"},
          "nightly-sweep ExternalSecret fetches LAPLACE_INBOX_URL and LAPLACE_INBOX_SECRET from OpenBao apis/laplace")

    # CronJob wires LAPLACE_INBOX_URL and LAPLACE_INBOX_SECRET via secretKeyRef (no hardcoded secret).
    cj = by_kind["CronJob"]
    pod_spec = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    container = pod_spec["containers"][0]
    env_by_name = {e["name"]: e for e in container["env"]}
    check("value" not in env_by_name.get("LAPLACE_INBOX_URL", {})
          and "value" not in env_by_name.get("LAPLACE_INBOX_SECRET", {}),
          "nightly-sweep CronJob does not hardcode inbox webhook URL or secret")
    check(env_by_name.get("LAPLACE_INBOX_URL", {}).get("valueFrom", {}).get("secretKeyRef")
          == {"name": "laplace-sweep", "key": "LAPLACE_INBOX_URL"}
          and env_by_name.get("LAPLACE_INBOX_SECRET", {}).get("valueFrom", {}).get("secretKeyRef")
          == {"name": "laplace-sweep", "key": "LAPLACE_INBOX_SECRET"},
          "nightly-sweep CronJob wires LAPLACE_INBOX_URL and LAPLACE_INBOX_SECRET from ExternalSecret laplace-sweep")
    check(any(ef.get("secretRef", {}).get("name") == "laplace-sweep" for ef in container.get("envFrom", [])),
          "nightly-sweep CronJob mounts laplace-sweep secret via envFrom")

    # CiliumNetworkPolicy explicitly confines egress to Garage (:3900) and Modulo (:8080).
    cnp = by_kind["CiliumNetworkPolicy"]
    check(cnp["spec"]["endpointSelector"] == {"matchLabels": {"app": "laplace-sweep"}},
          "nightly-sweep CiliumNetworkPolicy selects app=laplace-sweep")
    egress = cnp["spec"]["egress"]
    check(len(egress) == 2 and all("toEntities" not in rule for rule in egress),
          "nightly-sweep CiliumNetworkPolicy allows only explicit endpoint egress (no world/entity wildcards)")

    def allows(ns_label, app_key, app_val, port):
        for rule in egress:
            eps = rule.get("toEndpoints", [])
            ports = [p for tp in rule.get("toPorts", []) for p in tp.get("ports", [])]
            if (any(ep.get("matchLabels") == {"k8s:io.kubernetes.pod.namespace": ns_label, app_key: app_val} for ep in eps)
                    and {"port": str(port), "protocol": "TCP"} in ports):
                return True
        return False

    check(allows("garage", "k8s:app.kubernetes.io/name", "garage", 3900),
          "nightly-sweep CiliumNetworkPolicy permits TCP/3900 egress to Garage")
    check(allows("modulo", "k8s:app", "modulo-backend", 8080),
          "nightly-sweep CiliumNetworkPolicy permits TCP/8080 egress to Modulo backend")


for name, fn in list(globals().items()):
    if name.startswith("test_"):
        print(name)
        fn()
print("test_aether: " + (f"{fails} FAILED" if fails else "all ok"))
sys.exit(fails != 0)
