"""The Laplace worker daemon (#272): Praxis's worker node with Laplace executors.

It is ``praxis.host.remote.HostWorker`` (registration with the Praxis registry,
generation fencing, heartbeats, ``POST /v1/worker``) whose executors are the
Laplace ones. Its worker config names them with the ``fake`` kind, which
Praxis's config accepts, and the worker puts a LaplaceExecutor in each slot
before it registers:

    executors = { laplace = "fake", "laplace-fuzz" = "fake", "laplace-inspect" = "fake" }

When the registry rejects a heartbeat (this generation is superseded) or the
worker stops, every running attempt is hard-cancelled: no QEMU of a fenced
generation keeps running.
"""

import asyncio
import contextlib
from collections.abc import Mapping
from pathlib import Path

from praxis.host.remote import HostWorker, WorkerConfig
from praxis.transport.http import JSONTransport

from laplace_praxis.artifacts import Staging
from laplace_praxis.executor import MODES, LaplaceExecutor


class LaplaceWorker(HostWorker):
    def __init__(self, config: WorkerConfig, environ: Mapping[str, str], registry: JSONTransport | None = None,
                 *, root: Path | None = None):
        super().__init__(config, environ, registry)
        self.staging = Staging(Path(config.data_dir) / "staging")
        self.laplace: dict[str, LaplaceExecutor] = {}
        for name in list(self.executors):
            if name in MODES:
                self.laplace[name] = LaplaceExecutor(name, self.staging, root=root)
                self.executors[name] = self.laplace[name]
        if not self.laplace:
            raise ValueError("a Laplace worker hosts at least one of: " + ", ".join(MODES))

    async def heartbeat(self) -> bool:
        alive = await super().heartbeat()
        if not alive:
            await self.fence_attempts()
        return alive

    async def fence_attempts(self) -> None:
        for ex in self.laplace.values():
            await ex.cancel_all("worker_fenced")

    async def stop(self) -> None:
        await super().stop()
        await self.fence_attempts()
