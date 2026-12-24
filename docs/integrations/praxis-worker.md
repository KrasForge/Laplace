# Praxis worker

`integrations/praxis/` is an out-of-tree [Praxis](https://github.com/KrasForge/Praxis) RemoteExecutor
worker. Laplace's kernel does not depend on it, and neither does Praxis's zero-dependency core. It is
Praxis's own `HostWorker` and `WorkerNode`: registration, generation fencing and `POST /v1/worker`. It
hosts three Laplace executors (`inputs.laplace.mode`):

| executor | mode | does |
|---|---|---|
| `laplace` | `record` | runs a program inside Laplace; a crash is kept as `laplace/disk.img.lpz` + `laplace/replay_receipt.json` |
| `laplace-fuzz` | `fuzz` | runs `tools/laplace-fuzz`, `laplace-afl-proxy` or `laplace-libafl` under `budget.wall_milliseconds` / `budget.tool_calls`, and streams `worker.usage` |
| `laplace-inspect` | `inspect` | boots a staged recording stopped at its crash with MCP on a local port, for a Techne subagent |

- **Fail closed:** a fuzzing spec without a wall-clock or test-case budget is refused before anything
  boots (`unbounded_fuzz_spec`). A crash is staged only after a cold boot replays it byte-exact. Anything
  else goes to quarantine, outside canonical publication (`unverified_crash_artifact`).
- **Hard cancel:** SIGKILL of the attempt's process group, QEMU included. The tests require `cancelled`
  within 250 ms.
- **Usage:** Praxis accepts only its own resource measures as `worker.usage` values (wall and CPU time,
  tool calls = test cases). The campaign's figures ride in the usage id
  (`fuzz/v1;execs_total=…;execs_per_sec=…;edges_covered=…;unique_crashes=…;wall_ms=…`).

```sh
pip install -e ../Praxis -e 'integrations/praxis[serve,techne,test]'
python -m laplace_praxis serve --config worker.toml     # integrations/praxis/worker.example.toml
cd integrations/praxis && python -m pytest -q -s
```

The end-to-end test runs a two-stage ProcessGraph. Stage 1 fuzzes `heisenbug.c` under a Praxis budget and
stages a verified disk image. Stage 2 boots it with MCP, and a fixture Techne client, using Techne's own
bridge, finds the store at `heisenbug.c:42` and confirms `epochs_diverged=0`. Details are in
`integrations/praxis/README.md`.
