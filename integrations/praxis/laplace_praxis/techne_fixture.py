"""A fixture Techne client: a scripted subagent that diagnoses a staged crash (#272).

It does what a Techne (praxis-harness) subagent would do with the Laplace MCP
connector, without a model: it connects through Techne's own meta-bridge
(``praxis_harness.bridge.Bridge``, a stdio connector running tools/laplace-mcp)
when Techne is installed, or through a minimal MCP client otherwise, and

  1. discovers the Laplace tools it needs (watch_last_write, reverse_stepi,
     verify_replay),
  2. asks ``watch_last_write`` for the last change to the heisenbug's
     ``batch_limit`` (the overflow victim), which lands right after the store,
  3. ``reverse_stepi`` once, onto the store itself, and reads its rip,
  4. maps the rip to a source line with addr2line (the program's debug info),
  5. ``verify_replay``s the recording and reads ``epochs_diverged``.

The result is the diagnosis a downstream step would act on.
"""

import asyncio
import json
import re
import subprocess
from pathlib import Path
from typing import Any

NEEDED = ("watch_last_write", "reverse_stepi", "verify_replay", "get_registers")


class _MiniClient:
    """MCP over the laplace-mcp stdio bridge: initialize, tools/list, tools/call."""

    def __init__(self, cmd: list[str]):
        self.cmd = cmd
        self.proc: asyncio.subprocess.Process | None = None
        self.next_id = 0

    async def __aenter__(self):
        self.proc = await asyncio.create_subprocess_exec(*self.cmd, stdin=asyncio.subprocess.PIPE,
                                                         stdout=asyncio.subprocess.PIPE,
                                                         stderr=asyncio.subprocess.DEVNULL)
        await self._rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "techne-fixture", "version": "0"}})
        return self

    async def __aexit__(self, *exc):
        if self.proc and self.proc.returncode is None:
            self.proc.kill()
            await self.proc.wait()

    async def _rpc(self, method: str, params: dict) -> Any:
        assert self.proc and self.proc.stdin and self.proc.stdout
        self.next_id += 1
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method,
                                           "params": params}) + "\n").encode())
        await self.proc.stdin.drain()
        while True:
            line = await asyncio.wait_for(self.proc.stdout.readline(), 900)
            if not line:
                raise RuntimeError("laplace-mcp closed")
            msg = json.loads(line)
            if msg.get("id") == self.next_id:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg["result"]

    async def tools(self) -> list[str]:
        return [t["name"] for t in (await self._rpc("tools/list", {}))["tools"]]

    async def call(self, tool: str, args: dict) -> str:
        r = await self._rpc("tools/call", {"name": tool, "arguments": args})
        return "".join(c.get("text", "") for c in r.get("content", []))


class _TechneClient:
    """Techne's meta-bridge with a Laplace stdio connector, granted mcp:laplace."""

    def __init__(self, cmd: list[str], workspace: Path):
        from praxis_harness.authority import GrantView
        from praxis_harness.bridge import Bridge, Connector
        from praxis_harness.fence import Fence
        grants = GrantView(({"resource": "executor", "actions": ["execute"], "scope": "mcp:laplace"},))
        self.workspace = workspace
        # By keyword: Techne has reordered these between versions.
        self.bridge = Bridge({"laplace": Connector("laplace", "stdio", command=tuple(cmd))}, grants,
                             workspace=workspace, fence=Fence(1))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.bridge.aclose()

    async def tools(self) -> list[str]:
        names = []
        for q in ("watch last write", "reverse stepi", "verify replay", "registers"):
            found = await self.bridge.discover(q)
            names += [row[0] for row in found.get("servers", {}).get("laplace", [])]
        return names

    async def call(self, tool: str, args: dict) -> str:
        r = await self.bridge.invoke("laplace", tool, args)
        if isinstance(r, dict) and "path" in r and "sha256" in r:     # spilled to the workspace (> 2 KiB)
            r = json.loads((self.workspace / r["path"]).read_text())
        if isinstance(r, dict) and "error" in r:
            return str(r["error"])
        return r if isinstance(r, str) else json.dumps(r)


def _symbol(elf: Path, name: str) -> int:
    out = subprocess.run(["nm", str(elf)], capture_output=True, text=True, check=True).stdout
    m = re.search(rf"^([0-9a-f]+) \w {re.escape(name)}$", out, re.M)
    if not m:
        raise RuntimeError(f"no symbol {name} in {elf}")
    return int(m.group(1), 16)


def _line(elf: Path, rip: int) -> str | None:
    out = subprocess.run(["addr2line", "-e", str(elf), hex(rip)], capture_output=True, text=True).stdout.strip()
    m = re.search(r"([^/\s]+\.c):(\d+)", out)
    return f"{m.group(1)}:{m.group(2)}" if m else None


async def diagnose(mcp_cmd: list[str], root: Path, workspace: Path, program: str = "heisenbug") -> dict[str, Any]:
    elf = root / "build" / "user" / f"{program}.elf"
    batch_limit = _symbol(elf, "g") + 64 * 4          # struct ledger: ring[64], then batch_limit
    try:
        client = _TechneClient(mcp_cmd, workspace)
        kind = "techne-bridge"
    except ImportError:
        client = _MiniClient(mcp_cmd)
        kind = "mini-mcp"
    diag: dict[str, Any] = {"client": kind, "program": program, "watched": hex(batch_limit)}
    async with client as c:
        tools = await c.tools()
        diag["tools_found"] = sorted({t for t in tools if t in NEEDED})
        procs = await c.call("list_processes", {})
        pid = int(re.search(r"pid[=: ]+(\d+)", procs).group(1)) if re.search(r"pid[=: ]+(\d+)", procs) else 1
        diag["watch_last_write"] = await c.call("watch_last_write", {"pid": pid, "addr": batch_limit, "len": 4})
        diag["reverse_stepi"] = await c.call("reverse_stepi", {})
        regs = await c.call("get_registers", {"pid": pid})
        m = re.search(r"\brip=(0x[0-9a-f]+)", regs)
        rip = int(m.group(1), 16) if m else None
        diag["store_rip"] = hex(rip) if rip is not None else None
        diag["source_line"] = _line(elf, rip) if rip is not None else None
        ver = await c.call("verify_replay", {})
        diag["verify_replay"] = ver
        m = re.search(r"epochs_diverged=(\d+)", ver)
        diag["epochs_diverged"] = int(m.group(1)) if m else None
    return diag
