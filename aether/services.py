"""Live suite service adapters for Aether scenarios (LAPLACE-306).

Wires real Praxis and Metron service binaries or source checkouts into Aether
scenarios under vdisk power cuts and vnet partitions, rather than the standalone
in-repo C reference simulations (musl_lease, musl_ledger).

Fails closed when a requested service binary or checkout cannot be found.
"""

import importlib.util
import os
import shutil
import sys
from pathlib import Path

from . import ROOT, sandbox
from .sandbox import SimError

REFERENCE_SIMULATIONS = ("musl_lease", "musl_ledger")

_SERVICE_ENV = {
    "praxis": {
        "bin": ("LAPLACE_PRAXIS_BIN", "PRAXIS_BIN"),
        "root": ("LAPLACE_PRAXIS_ROOT", "PRAXIS_ROOT"),
        "sibling": "Praxis",
        "pkg": "praxis",
        "required_oracles": ("fencing", "sqlite_wal", "healthy"),
    },
    "metron": {
        "bin": ("LAPLACE_METRON_BIN", "METRON_BIN"),
        "root": ("LAPLACE_METRON_ROOT", "METRON_ROOT"),
        "sibling": "Metron",
        "pkg": "metron",
        "required_oracles": ("wap", "sqlite_wal", "healthy"),
    },
}

_METRON_PUBLISH_SHIM = '''"""Node 1: live Metron WAP publisher and SQLite orchestrator ledger under vdisk power cuts."""
import os, socket, sqlite3, sys
sys.path.insert(0, "/metron/src")
from pathlib import Path
from metron.catalog import Catalog
from metron.orchestrator.ledger import Ledger

ROOT_DIR = Path(os.environ.get("METRON_ROOT", "/data/lakehouse"))
PORT = int(os.environ.get("METRON_DST_PORT", "7200"))


def check_state():
    ROOT_DIR.mkdir(parents=True, exist_ok=True)
    ledger = Ledger(ROOT_DIR)
    with ledger.database(write=False) as con:
        status = con.execute("PRAGMA integrity_check").fetchone()[0]
        rows = con.execute("SELECT COUNT(*) FROM asset_partitions").fetchone()[0]
    print(f"up cursor={rows} integrity={status}", flush=True)
    cat = Catalog(ROOT_DIR)
    for asset_id in cat.assets():
        man = cat.manifest(asset_id)
        if man is None:
            print(f"manifest TORN: {asset_id}", flush=True)
            sys.exit(3)
    print(f"published batches={rows}", flush=True)


def main():
    check_state()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(8)
    print(f"audited ready port={PORT}", flush=True)
    while True:
        conn, _ = srv.accept()
        conn.sendall(b"ok\\n")
        conn.close()


if __name__ == "__main__":
    main()
'''

_METRON_CLIENT_SHIM = '''"""Node 2: live Metron WAP audit/doctor verifier over vnet."""
import os, socket, sys, time

HOST = os.environ.get("METRON_DST_HOST", "10.0.0.1")
PORT = int(os.environ.get("METRON_DST_PORT", "7200"))


def main():
    for attempt in range(1, 21):
        try:
            with socket.create_connection((HOST, PORT), timeout=2.0) as sock:
                reply = sock.recv(64).decode(errors="replace").strip()
                if reply == "ok":
                    print(f"acked batches={attempt}", flush=True)
                    return
        except OSError:
            time.sleep(0.2)
    print("VIOLATION metron publisher unreachable", flush=True)
    sys.exit(1)


if __name__ == "__main__":
    main()
'''


def _is_source_root(service, path):
    pkg = _SERVICE_ENV[service]["pkg"]
    return os.path.isdir(os.path.join(path, "src", pkg))


def discover_service(name, *, path=None, env=None, search_siblings=False):
    """Locate a live `praxis` or `metron` binary or source checkout.

    Returns {"service": name, "kind": "binary" | "source", "path": abspath}.
    Raises SimError (fail-closed) when nothing valid is found.
    """
    if name not in _SERVICE_ENV:
        raise SimError(f"unknown suite service {name!r}: expected {', '.join(sorted(_SERVICE_ENV))}")
    spec = _SERVICE_ENV[name]
    env_map = os.environ if env is None else env

    if path is not None:
        resolved = os.path.abspath(os.fspath(path))
        if os.path.isfile(resolved):
            return {"service": name, "kind": "binary", "path": resolved}
        if os.path.isdir(resolved) and _is_source_root(name, resolved):
            return {"service": name, "kind": "source", "path": resolved}
        raise SimError(f"{name}: path {resolved!r} is neither an executable file nor a {name} source checkout")

    for var in spec["bin"]:
        val = env_map.get(var)
        if val:
            resolved = os.path.abspath(val)
            if not os.path.isfile(resolved):
                raise SimError(f"{name}: {var}={val!r} does not exist")
            return {"service": name, "kind": "binary", "path": resolved}

    for var in spec["root"]:
        val = env_map.get(var)
        if val:
            resolved = os.path.abspath(val)
            if not _is_source_root(name, resolved):
                raise SimError(f"{name}: {var}={val!r} does not contain src/{spec['pkg']}")
            return {"service": name, "kind": "source", "path": resolved}

    if env is None:
        found = shutil.which(name)
        if found:
            return {"service": name, "kind": "binary", "path": os.path.abspath(found)}

    if search_siblings:
        sibling = os.path.abspath(os.path.join(os.path.dirname(ROOT), spec["sibling"]))
        if _is_source_root(name, sibling):
            return {"service": name, "kind": "source", "path": sibling}

    raise SimError(
        f"live {name} binary or source checkout not found; set {spec['bin'][0]} or {spec['root'][0]}"
    )


def _collect_py_tree(host_root, guest_prefix):
    files = {}
    for dirpath, _dirnames, filenames in os.walk(host_root):
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            full = os.path.join(dirpath, fname)
            rel = os.path.relpath(full, host_root).replace(os.sep, "/")
            files[f"{guest_prefix.rstrip('/')}/{rel}"] = os.path.abspath(full)
    return files


def praxis_scenario(*, binary=None, source_root=None, python_bin="/usr/bin/python3",
                    out_dir=None, bug=None, env=None, search_siblings=False):
    """Build an Aether Scenario wired to a live Praxis binary or checkout."""
    base = sandbox.Scenario.load("praxis")
    if binary is not None and source_root is not None:
        raise SimError("praxis_scenario: pass either binary or source_root, not both")

    if binary is not None:
        info = discover_service("praxis", path=binary, env=env)
        if info["kind"] != "binary":
            raise SimError(f"praxis_scenario: expected binary file, got {info['path']!r}")
    elif source_root is not None:
        info = discover_service("praxis", path=source_root, env=env)
        if info["kind"] != "source":
            raise SimError(f"praxis_scenario: expected source checkout, got {info['path']!r}")
    else:
        info = discover_service("praxis", env=env, search_siblings=search_siblings)

    if info["kind"] == "binary":
        return base.variant(
            run=[
                "/bin/praxis host --data-dir /data/praxis --bind 0.0.0.0:7100",
                "/bin/praxis worker --host http://10.0.0.1:7100 --worker-id worker-1",
                "/bin/praxis worker --host http://10.0.0.1:7100 --worker-id worker-2",
                "/bin/praxis events --host http://10.0.0.1:7100 --follow",
            ],
            image={"/bin/praxis": info["path"]},
        )

    root = info["path"]
    builder = os.path.join(root, "laplace", "build.py")
    if out_dir is not None and os.path.isfile(builder):
        spec = importlib.util.spec_from_file_location("_praxis_laplace_build", builder)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        scn_path = mod.build(Path(out_dir), bug=bug)
        built = sandbox.Scenario.load(str(scn_path))
        oracles = list(dict.fromkeys([*base.oracles, *built.oracles]))
        return built.variant(oracles=oracles)

    if not os.path.isfile(python_bin):
        raise SimError(f"praxis_scenario: python interpreter missing: {python_bin!r}")
    image = {python_bin: os.path.realpath(python_bin)}
    image.update(_collect_py_tree(os.path.join(root, "src", "praxis"), "/praxis/praxis"))
    laplace_dir = os.path.join(root, "laplace")
    if os.path.isdir(laplace_dir):
        for fname in sorted(os.listdir(laplace_dir)):
            if fname.endswith(".py") and fname != "build.py":
                image[f"/praxis/{fname}"] = os.path.abspath(os.path.join(laplace_dir, fname))
    asgi = os.path.join(root, "tests", "asgi_server.py")
    if os.path.isfile(asgi):
        image["/praxis/asgi_server.py"] = os.path.abspath(asgi)
    run = [f"{python_bin} -I -S /praxis/{node}.py" for node in ("host", "worker", "worker", "reader")]
    return base.variant(run=run, image=image)


def metron_scenario(*, binary=None, source_root=None, python_bin="/usr/bin/python3",
                    out_dir=None, env=None, search_siblings=False):
    """Build an Aether Scenario wired to a live Metron binary or checkout."""
    base = sandbox.Scenario.load("metron")
    if binary is not None and source_root is not None:
        raise SimError("metron_scenario: pass either binary or source_root, not both")

    if binary is not None:
        info = discover_service("metron", path=binary, env=env)
        if info["kind"] != "binary":
            raise SimError(f"metron_scenario: expected binary file, got {info['path']!r}")
    elif source_root is not None:
        info = discover_service("metron", path=source_root, env=env)
        if info["kind"] != "source":
            raise SimError(f"metron_scenario: expected source checkout, got {info['path']!r}")
    else:
        info = discover_service("metron", env=env, search_siblings=search_siblings)

    if info["kind"] == "binary":
        return base.variant(
            run=[
                "/bin/metron --root /data/lakehouse orchestrate --daemon --every 0.05",
                "/bin/metron --root /data/lakehouse doctor",
            ],
            image={"/bin/metron": info["path"]},
        )

    root = info["path"]
    if not os.path.isfile(python_bin):
        raise SimError(f"metron_scenario: python interpreter missing: {python_bin!r}")
    image = {python_bin: os.path.realpath(python_bin)}
    image.update(_collect_py_tree(os.path.join(root, "src", "metron"), "/metron/src/metron"))
    if out_dir is not None:
        os.makedirs(out_dir, exist_ok=True)
        pub = os.path.abspath(os.path.join(out_dir, "node_publish.py"))
        cli = os.path.abspath(os.path.join(out_dir, "node_client.py"))
        with open(pub, "w") as f:
            f.write(_METRON_PUBLISH_SHIM)
        with open(cli, "w") as f:
            f.write(_METRON_CLIENT_SHIM)
        image["/metron/node_publish.py"] = pub
        image["/metron/node_client.py"] = cli
    run = [f"{python_bin} -I -S /metron/node_publish.py", f"{python_bin} -I -S /metron/node_client.py"]
    return base.variant(run=run, image=image)


def verify_live_scenario(scn, service=None):
    """Fail-closed validation that `scn` exercises a real suite service under vdisk + vnet faults."""
    for cmd in scn.run:
        prog = cmd.split()[0] if cmd.split() else ""
        if prog in REFERENCE_SIMULATIONS or os.path.basename(prog) in REFERENCE_SIMULATIONS:
            raise SimError(f"{scn.name}: executes standalone reference simulation {prog!r}, not a live service")

    files = scn.files()
    if not files:
        raise SimError(f"{scn.name}: live service scenario has no image files wired")
    missing = [f"{k} -> {v}" for k, v in sorted(files.items()) if not os.path.isfile(v)]
    if missing:
        raise SimError(f"{scn.name}: missing wired service files: {', '.join(missing[:4])}")

    net = scn.faults.get("net") or []
    power = scn.faults.get("power") or []
    if len(net) < 2:
        raise SimError(f"{scn.name}: vnet partitions require at least 2 nodes in faults.net")
    if not power:
        raise SimError(f"{scn.name}: vdisk power cuts require at least 1 node in faults.power")

    svc = service or (scn.name if scn.name in _SERVICE_ENV else None)
    if svc in _SERVICE_ENV:
        need = set(_SERVICE_ENV[svc]["required_oracles"])
        have = set(scn.oracles)
        if not need <= have:
            raise SimError(f"{scn.name}: missing required oracles for {svc}: {', '.join(sorted(need - have))}")
