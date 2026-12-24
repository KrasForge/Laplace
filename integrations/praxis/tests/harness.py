"""A Praxis host and a Laplace worker in one process, wired over ASGI (#272).

Praxis's own tests (tests/test_host_remote.py) wire a host and a worker the
same way: the host's remote transport calls the worker's ASGI app, and the
worker registers with the host's registry.
"""

import hashlib
import json
from pathlib import Path

from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import parse_host_config
from praxis.host.remote import parse_worker_config
from praxis.transport.http import TransportError

from laplace_praxis.worker import LaplaceWorker

REGISTRATION = "r" * 48
DISPATCH = "d" * 48
CLIENT = "m" * 40
EXECUTORS = ["laplace", "laplace-fuzz", "laplace-inspect"]


class ASGIJSON:
    def __init__(self, app, token):
        self.app = app
        self.token = token

    async def request(self, method, path, body=None):
        sent = []

        async def receive():
            return {"type": "http.request", "body": json.dumps(body or {}).encode()}

        async def send(message):
            sent.append(message)
        await self.app({"type": "http", "method": method, "path": path, "query_string": b"",
                        "headers": [(b"authorization", f"Bearer {self.token}".encode())]}, receive, send)
        status = sent[0]["status"]
        data = json.loads(sent[1]["body"])
        if status >= 400:
            raise TransportError(data.get("error", {}).get("code", "http_error"), status)
        return data


async def call(app, method, path, data=None, user="alice"):
    messages = []
    headers = [(b"authorization", b"Bearer " + CLIENT.encode()), (b"x-praxis-on-behalf-of", user.encode())]

    async def receive():
        return {"type": "http.request", "body": json.dumps(data or {}).encode()}

    async def send(message):
        messages.append(message)
    await app({"type": "http", "method": method, "path": path, "headers": headers}, receive, send)
    return messages[0]["status"], json.loads(messages[1]["body"])


async def host_and_worker(tmp: Path):
    host = build_host(parse_host_config({
        "data_dir": str(tmp / "host"), "executors": ["fake"],
        "clients": [{"id": "modulo", "token_sha256": token_digest(CLIENT), "delegate": True,
                     "roles": ["submit", "read", "control"]}],
        "remote": {"executors": EXECUTORS, "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
                   "workers": [{"id": "laplace-1", "url": "http://127.0.0.1:9443",
                                "token_sha256": hashlib.sha256(REGISTRATION.encode()).hexdigest()}]}}),
        environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH},
        remote_transports={"laplace-1": type("Lazy", (), {"request": lambda self, *a: holder["node"].request(*a)})()})
    holder = {}
    worker = LaplaceWorker(parse_worker_config({
        "worker_id": "laplace-1", "data_dir": str(tmp / "worker"), "registry_url": "http://127.0.0.1:8443",
        "registration_token_env": "PRAXIS_WORKER_TOKEN",
        "dispatch_token_sha256": hashlib.sha256(DISPATCH.encode()).hexdigest(),
        "executors": {name: "fake" for name in EXECUTORS}, "capacity": 2, "heartbeat_seconds": 0.5}),
        {"PRAXIS_WORKER_TOKEN": REGISTRATION}, registry=ASGIJSON(host.app, REGISTRATION))
    await worker.register()
    holder["node"] = ASGIJSON(worker.app(), DISPATCH)
    assert await worker.heartbeat()
    return host, worker
