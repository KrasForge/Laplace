---
type: integration
title: MCP server
description: How agents debug recordings through the Model Context Protocol, which tools exist, and how to offer them safely to another machine.
tags: [mcp, agents, json-rpc, tls, security]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:03:29.509Z
sources:
  - id: openwiki-source-17e7ce8a605e66dadb93651f
    resource: repo://kernel/mcp.c
  - id: openwiki-source-dd7966980b5ee9da6bb26dba
    resource: repo://tools/laplace_fuzz_proto.py
  - id: openwiki-source-0788b57aab255742ab83e257
    resource: repo://tools/laplace_mcp_host.py
  - id: openwiki-source-50ca963e279254c85bd0156c
    resource: repo://tools/laplace-gateway
  - id: openwiki-source-6f8286562a1b31cc1c51a955
    resource: repo://tools/laplace-mcp
generated: { by: "claude-code", at: "2026-12-24T00:03:29.509Z" }
---

# MCP server

Agents use Laplace through the Model Context Protocol. The kernel itself answers MCP on its third
serial port. A program on the host sits in front of it, relays its tools, and adds those that need files
or symbols.

```mermaid
flowchart LR
    C[MCP client] -->|stdio| B[tools/laplace-mcp]
    R[Remote client] -->|HTTPS and token| G[tools/laplace-gateway]
    B --> H[laplace_mcp_host.py]
    G --> H
    H -->|JSON lines on COM3| K[kernel/mcp.c]
    H -->|symbols| D[gdb on COM2]
```

## Connect a client

```sh
claude mcp add laplace -- /path/to/Laplace/tools/laplace-mcp                # a machine from `make run`
claude mcp add laplace -- /path/to/Laplace/tools/laplace-mcp --no-machine   # only bundles
```

`--unix-socket PATH` connects to a machine of `tools/laplace-session`. `--workspace DIR` is for an agent
that builds programs in `DIR` and records them. [Sessions](../workflows/sessions.md) explains both.

Without a machine, `load_bundle` starts one from a [bundle](../workflows/bundles.md).

## Tools

**From the kernel** (`kernel/mcp.c`): `where`, `list_checkpoints`, `rewind_to`, `reverse_step`,
`step_forward`, `reverse_stepi`, `stepi`, `read_memory`, `get_registers`, `list_processes`,
`watch_last_write`, `verify_replay`, `resume`.

**From the host** (`tools/laplace_mcp_host.py`): `load_bundle`, `verify_bundle_determinism`,
`continue_reverse`, `inspect_backtrace`, `evaluate`, `read_memory_and_regs`, `export_replay_receipt`,
`read_spill`. With `--workspace`, also `open_program`.

**From the simulator** (`aether/mcp_tools.py`): `run_dst_scenario`, `replay_fault_transcript`,
`import_logos_counterexample`.

The usual path to a cause: `load_bundle`, `inspect_backtrace`, find the wrong value, `watch_last_write`
on its address, then `inspect_backtrace` again at the store.

## Behaviour to know

- **Results are at most 2 KiB.** A longer one is cut, with an id to read the rest through `read_spill`.
- **One request at a time.** All clients of a machine share its position.
- **`resume` runs the machine live.** It answers when the machine stops, and the next request stops it.
- `verify_replay` returns to the position you were at.
- A search that finds nothing leaves the position unchanged and says so.
- A wrong argument name is answered with the names the tool takes.

## From another machine

The kernel's port has no access control. `tools/laplace-gateway` offers the same tools over HTTPS:

```sh
MCP_PORT=2236 tools/laplace-run ...
tools/laplace-gateway --upstream-port 2236 --listen 0.0.0.0:1236 \
    --cert tls.crt --key tls.key --client-ca ca.pem --token-file token
```

- A client needs a certificate from the given CA **and** the bearer token, which must have at least 32
  characters.
- Replaced certificate files are used for new connections. If they cannot be read, the last good ones
  stay.
- `--bundles DIR` lets clients open bundles in that directory and nowhere else. It also turns on the
  simulator's tools. Without it both are off.
- Requests over 64 KiB are refused.

## Untrusted input

A bundle can come from anybody. Its hashes are checked, its files go to a private directory, its kernel
runs in QEMU with a network card that is connected to nothing, and gdb loads no scripts from it. `evaluate` accepts only plain C
expressions: no strings, assignments, or gdb commands.

## Adding a tool

- It needs only the machine's state: `g_tools` and the dispatch in `kernel/mcp.c`. Update
  `tools/laplace_mcp_tools.json` too. That list is shown before a bundle is open, because some clients
  read the tool list only once.
- It needs files or symbols: `HOST_TOOLS` and a `tool_NAME` method in `tools/laplace_mcp_host.py`.

## Tests

`tests/test_mcp.c` tests the kernel's part on the host. `tests/qemu/timetravel_e2e.py` and
`bundle_gate.py` use the whole chain.
