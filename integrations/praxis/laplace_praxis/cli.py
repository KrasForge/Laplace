"""``python -m laplace_praxis serve --config worker.toml`` (#272)."""

import argparse
import asyncio
import os
import sys
from pathlib import Path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="laplace-praxis-worker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="register with the Praxis registry and serve POST /v1/worker")
    s.add_argument("--config", required=True, type=Path)
    s.add_argument("--laplace-root", type=Path)
    a = ap.parse_args(argv)
    from praxis.host.remote import RemoteConfigError, load_worker_config
    from laplace_praxis.worker import LaplaceWorker
    try:
        import uvicorn
    except ImportError:
        print("serving needs an ASGI server: pip install uvicorn", file=sys.stderr)
        return 2
    try:
        config = load_worker_config(a.config)
        node = LaplaceWorker(config, os.environ, root=a.laplace_root)
    except (RemoteConfigError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2

    async def serve() -> None:
        await node.register()
        node.start_heartbeats()
        srv = config.server
        settings = uvicorn.Config(node.app(), host=srv.host, port=srv.port, lifespan="off", server_header=False,
                                  ssl_certfile=srv.tls_certfile, ssl_keyfile=srv.tls_keyfile)
        try:
            await uvicorn.Server(settings).serve()
        finally:
            await node.stop()

    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
