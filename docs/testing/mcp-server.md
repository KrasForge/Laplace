# Driving time travel from MCP

Laplace's kernel is an MCP server. It speaks newline-delimited JSON-RPC on its
third serial port (COM3), implementing the protocol itself: `initialize`,
notifications, `ping`, `tools/list` (with input schemas), and `tools/call`.
`tools/laplace-mcp` is a stdio bridge to that port, so any MCP client can
launch it like a local server.

## Connect a client

```
$ make run                    # QEMU: MCP (COM3) on 127.0.0.1:1236
$ claude mcp add laplace -- /path/to/Laplace/tools/laplace-mcp --port 1236
```

Or in any client's JSON config:

```json
{ "mcpServers": { "laplace": { "command": "/path/to/Laplace/tools/laplace-mcp",
                               "args": ["--port", "1236"] } } }
```

For a client on another machine, `tools/laplace-gateway` serves the same port as MCP
over Streamable HTTP with mutual TLS and a bearer token:

```
$ MCP_PORT=2236 tools/laplace-run
$ tools/laplace-gateway --upstream-port 2236 --listen 0.0.0.0:1236 \
    --cert tls.crt --key tls.key --client-ca ca.pem --token-file token
```

All clients debug the one machine; their requests are answered one after another.

A request that arrives while the machine is running live stops it at its next
kernel entry, then gets answered from the stopped machine.

`tools/laplace-mcp --unix-socket DIR/mcp.sock` reaches a machine of
`tools/laplace-session` ([sessions.md](sessions.md)).

`tools/laplace-mcp --no-machine` connects to none: it is for opening bundles
([bundle.md](../bundle.md)) and for the cluster simulator
([simulator.md](simulator.md)).

## Tools of the machine

These are answered by the kernel. Positions are `(epoch, offset, insn)`: `offset` counts kernel entries (system
calls and faults) into the epoch; `insn` 0 is the moment an entry traps, 1 the
moment after it was handled, k after k-1 further instructions.

| Tool | Arguments | What it does |
|------|-----------|--------------|
| `where` | | Position, current process, rip, and why the machine stopped |
| `list_checkpoints` | | The retained keyframe window (rewind horizon) |
| `list_processes` | | Threads alive at the current position: `pid` (a thread id), and `thread_of=` the process for every thread but a process's first |
| `rewind_to` | `epoch`, `offset`, `insn`? | Reconstruct that moment by re-executing |
| `reverse_step` / `step_forward` | | One kernel entry back / forward |
| `reverse_stepi` / `stepi` | | One instruction back / forward |
| `read_memory` | `pid`, `addr` (number or `"0x..."`), `len` (≤256) | Bytes at the current position |
| `get_registers` | `pid` (a thread id) | Registers at the current position: the general registers, `fs_base`, `gs_base`, `mxcsr`, and `xmm0`-`xmm15` |
| `watch_last_write` | `pid`, `addr`, `len` (1-8) | Land where those bytes last changed, at or before now, in any thread of that address space: the instruction after the store, or the system call that wrote them; `where`'s `pid` names the thread |
| `verify_replay` | | Re-execute every retained epoch and compare checksums of memory, registers, process table, and scheduler |
| `resume` | | Leave history and run live (recording) until the next stop |

## Tools of the host

`tools/laplace-mcp` and `tools/laplace-gateway` add tools that need files or
symbols (`tools/laplace_mcp_host.py`, `aether/mcp_tools.py`):

| Tool | Arguments | What it does |
|------|-----------|--------------|
| `open_program` | `path`, `args`, `files`, `seeds`, `beside`, `stop_after`, `seconds` | Record a program of the workspace ([sessions.md](sessions.md#an-agents-workspace)). Only with `--workspace` |
| `load_bundle` | `path` | Open a recording; the other tools then work on it |
| `verify_bundle_determinism` | `path`?, `times`? | Replay all of it from cold boots and compare every epoch |
| `continue_reverse` | `break`, or `watch` and `len` | Run backward to a breakpoint or a write (without either, to the start), with source line and frames |
| `inspect_backtrace` | `pid`, `frames`, `locals`, `frame` | The call stack at the current position |
| `evaluate` | `expression`, `frame`, `pid` | A C or C++ expression as in the source, also with the standard library's containers (`parts_[i]->alive`, `v.size()`; gdb's helpers for libstdc++ on the host compute them). It calls no functions of the program and changes nothing |
| `read_memory_and_regs` | `pid`?, `addr`, `len` | Registers, and up to 256 bytes of memory |
| `export_replay_receipt` | | The recording as JSON, for a validator ([sessions.md](sessions.md#receipts)). It replays every epoch |
| `read_spill` | `id`, `offset` | More of a result that was too long |
| `run_dst_scenario` | `scenario`, `seeds`, `faults`, `mode`, `seconds`, `run` | Run a cluster under fault schedules. What breaks comes back shrunk, with a transcript and a bundle |
| `replay_fault_transcript` | `path`, `run`, `other_seeds`, `log` | The same faults on the programs as they are now |
| `import_logos_counterexample` | `path`, `seed`, `run` | A model's counterexample on the real programs |

- **No result is longer than 2 KiB.** The rest goes to a file, and `read_spill`
  returns it in pages.
- **The gateway opens nothing by default.** `--bundles DIR` allows the files in
  that directory, and enables the simulator's tools, which write what they find
  to `DIR/dst`. They run QEMU on the gateway's computer, and `run` chooses among
  programs already in the image; no tool takes a program from the client.
- A client that lists the tools only once has them all: the machine's are listed
  before `load_bundle` too (`tools/laplace_mcp_tools.json`, which
  `tests/qemu/bundle_gate.py` compares with the kernel's), and say that a bundle
  has to be opened first.
- A wrong argument name is answered with the names the tool takes. Without `pid`,
  `get_registers`, `read_memory`, and `watch_last_write` with an `addr` use the
  current thread.
- `continue_reverse` with a place that does not exist, or that was not reached,
  is an error and leaves the position as it was. At the start of a bundle's
  recording it says how to get back to the end.
- `verify_replay` goes back to the position it was called at.
- Symbols need gdb on the host, and the machine's gdb port (`--gdb-port`).

## From an abort to the store that caused it

What to tell an agent whose recording ends with damaged data found too late.
`tests/qemu/bundle_gate.py` takes these steps on `tests/fixtures/heapcorrupt.cpp`:

1. `load_bundle`. The machine stands at the end of the recording.
2. `inspect_backtrace`: the first frame with a source line is the check that
   failed. With `locals=true` and `frame=` its number: which object, which index.
3. `evaluate` in that frame: the damaged field, then its address (`&` before it).
4. `watch_last_write` with that address lands on the instruction that wrote it.
5. `inspect_backtrace` there: the function that wrote, its arguments, its caller.

## An agent's session

From `tests/qemu/timetravel_e2e.py`, which runs this in CI:

```
mcp> where()
     position epoch=14 offset=1689 insn=0 pid=1 rip=0x400001e1 stop=break: pid 1 asserted (code bad) (end of the recording)
mcp> read_memory(pid=1, addr=0x40001100, len=4)
     pid=1 addr=0x40001100 len=4 bytes=e4290000 u32=10724
mcp> watch_last_write(pid=1, addr=0x40001100, len=4)
     last write at epoch=14 offset=1616 insn=26 pid=1 rip=0x400000b3
mcp> get_registers(pid=1)
     pid=1 rax=0x40 ... rip=0x400000b3 rflags=0x200
mcp> reverse_stepi()
     now at epoch=14 offset=1616 insn=25 pid=1 rip=0x400000ac
mcp> read_memory(pid=1, addr=0x40001100, len=4)
     pid=1 addr=0x40001100 len=4 bytes=30000000 u32=48
mcp> verify_replay()
     byte-exact: epochs_checked=14 epochs_diverged=0
```

## Implementation

| Piece | File |
|-------|------|
| Protocol and tools (pure, unit-tested) | `kernel/mcp.c`, `tests/test_mcp.c` |
| Line loop | `kernel/mcp_server.c`, `tests/test_mcp_server.c` |
| Tools bound to the machine | `kernel/mcp_sync.c` |
| Monitor: serves COM3 while the machine is stopped | `kernel/core/monitor.c` |
| stdio bridge | `tools/laplace-mcp` |
| HTTPS gateway | `tools/laplace-gateway` |
| The host's tools, spilling | `tools/laplace_mcp_host.py`, `aether/mcp_tools.py` |
