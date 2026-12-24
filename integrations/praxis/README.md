# Laplace as a Praxis worker (#272)

An out-of-tree [Praxis](https://github.com/KrasForge/Praxis) RemoteExecutor
worker. It is separate from Laplace's kernel and from Praxis's zero-dependency
core, and it runs ordinary programs and bounded fuzzing campaigns inside Laplace
under Praxis contracts. Failing recordings go straight to a
[Techne](https://github.com/KrasForge/Techne) subagent over Laplace MCP.

The worker is Praxis's own `HostWorker` and `WorkerNode`. It registers with the
Praxis registry, serves `POST /v1/worker`, and checks the generation fence on
every call. Its executors are the Laplace ones:

| executor | `inputs.laplace.mode` | does |
|---|---|---|
| `laplace` | `record` | runs `run=` inside Laplace. A crash or failed assertion is kept as `laplace/disk.img.lpz` + `laplace/replay_receipt.json` and staged on the worker |
| `laplace-fuzz` | `fuzz` | drives `tools/laplace-fuzz`, `laplace-afl-proxy` or `laplace-libafl` under `budget.wall_milliseconds` / `budget.tool_calls` (test cases), streams `worker.usage`, and keeps and stages a verified crash |
| `laplace-inspect` | `inspect` | boots a staged recording stopped at its crash with Laplace MCP on COM3 bound to a local port (`laplace/endpoint.json`). With `diagnose: "techne-fixture"` it runs the fixture Techne client and writes `laplace/diagnosis.json` |

**Fail closed.**
- A fuzzing spec with no wall-clock or test-case budget is refused before
  anything boots (`unbounded_fuzz_spec`).
- A crash is staged and placed in the workspace only after a cold boot of its
  disk image replays every epoch byte-exact. Otherwise it goes to the worker's
  `quarantine/` and the workspace's `.praxis/laplace-quarantine/`, outside
  canonical publication, and the process fails with `unverified_crash_artifact`.
- `inspect` boots only verified recordings, which are content-addressed by the
  sha256 of the packed image.

**Hard cancel.** A cancel SIGKILLs the attempt's process group: the fuzz driver,
and QEMU with it (`LAPLACE_FUZZ_SAME_GROUP`). It reports `cancelled`; the tests
require under 250 ms. Bundles are committed by rename, so a cancel never leaves
a half-written one. A fenced generation (a rejected heartbeat) or a stopping
worker cancels every running attempt.

**Usage.** Praxis's `worker.usage` accepts only its resource measures as values,
so each report gives `wall_milliseconds`, `cpu_milliseconds` and `tool_calls`
(test cases run) as increments, which Praxis accounts and enforces against the
budget. The campaign's own figures ride in the usage id:
`fuzz/v1;execs_total=…;execs_per_sec=…;edges_covered=…;unique_crashes=…;wall_ms=…;seq=N`
(`laplace_praxis.executor.parse_usage_id`). An Observability Console reads them
from there.

**Artifacts.** A Praxis workspace bundle is at most 8 MiB, so a disk image travels
packed: only its data extents, zlib-compressed (`disk.img.lpz`,
`laplace_praxis.artifacts`).

## Run it

```sh
make -C ../.. && pip install -e ../../../Praxis -e '.[serve,techne,test]'
cp worker.example.toml worker.toml && export PRAXIS_WORKER_TOKEN=...
python -m laplace_praxis serve --config worker.toml
```

## Tests

`pytest` runs the executor tests and the end-to-end ProcessGraph test. In that
test, stage 1 fuzzes `heisenbug.c` under a Praxis budget and stages a verified
disk image. Stage 2 boots it with Laplace MCP and has the fixture Techne client,
which uses Techne's `Bridge` with a stdio connector, find the store at
`heisenbug.c:42` and confirm `epochs_diverged=0`. A hard cancel from Praxis's
control API must end QEMU and report `cancelled` within 250 ms.
