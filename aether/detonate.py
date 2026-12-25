"""ADR-0015 BASANOS-245: Air-gapped supply-chain detonation runner (`UNK_DeadDrop`).

  summarize_syscalls           parses Laplace `syscall_trace` logs (or structured
                               syscall records) into a compact syscall summary
                               highlighting secret/environ reads and outbound
                               network attempts.
  detect_unk_deaddrop          flags `UNK_DeadDrop` patterns (secret/environ read
                               combined with outbound socket `connect`/`sendto`).
  detonate_supply_chain_hook   runs suspect `build.rs`, `setup.py`, npm
                               `postinstall`, or native hooks inside an air-gapped
                               Laplace VM (`-nic none`, zero host network egress),
                               never executing untrusted hook code on the host,
                               and emits a verified `.laplace` exploit bundle
                               receipt (`network_isolated=True`,
                               `host_egress_bytes=0`).

Standard library only.
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

import laplace_bundle as lb
import laplace_session as ls

from .probe import canonical_digest, is_airgapped_qemu_args

SYSCALL_SUMMARY_SCHEMA = "laplace.syscall-summary-v1"
DETONATION_RECEIPT_SCHEMA = "laplace.detonation-receipt-v1"

HOOK_TYPES = ("build.rs", "setup.py", "postinstall", "native")

CANARY_ENV = (
    "AWS_SECRET_ACCESS_KEY=laplace_canary_aws_secret_0001 "
    "GITHUB_TOKEN=laplace_canary_github_token_0002 "
    "NPM_TOKEN=laplace_canary_npm_token_0003"
)

_SYSCALL_LINE_RE = re.compile(r"^syscall:\s+pid=(\d+)\s+nr=(\d+)\s+name=([a-z0-9_]+)\s*(.*?)\s*ret=(-?\d+)\s*$")
_KV_RE = re.compile(r'([a-z_]+)=(?:"([^"]*)"|(\S+))')

_PROC_ENVIRON_RE = re.compile(r"^/proc/(?:self|thread-self|\d+)/environ$")
_SECRET_FILE_PATTERNS = (
    (re.compile(r"^/etc/(?:shadow|gshadow)$"), "system_credential_file"),
    (re.compile(r"(?:^|/)\.ssh/(?:id_|authorized_keys|config)"), "ssh_key_read"),
    (re.compile(r"(?:^|/)\.aws/credentials$"), "aws_credentials_read"),
    (re.compile(r"(?:^|/)\.npmrc$"), "npmrc_token_read"),
    (re.compile(r"(?:^|/)\.cargo/credentials(?:\.toml)?$"), "cargo_credentials_read"),
    (re.compile(r"(?:^|/)\.netrc$"), "netrc_credentials_read"),
    (re.compile(r"(?:^|/)\.kube/config$"), "kubeconfig_read"),
    (re.compile(r"(?:^|/)\.docker/config\.json$"), "docker_config_read"),
    (re.compile(r"(?:^|/)\.env(?:\.[a-z0-9_-]+)?$", re.IGNORECASE), "dotenv_secret_read"),
)

# Minimal setuptools/distutils shim injected inside the air-gapped guest VM so
# benign setup.py hooks succeed without installing host build tooling.
_SETUP_RUNNER_PY = """import importlib.machinery, sys, types

def _noop_setup(*args, **kwargs):
    return None

def _make_pkg(name):
    m = types.ModuleType(name)
    m.__path__ = []
    m.__spec__ = importlib.machinery.ModuleSpec(name, None, is_package=True)
    return m

st = _make_pkg("setuptools")
st.setup = _noop_setup
st.find_packages = lambda *a, **k: []
st.find_namespace_packages = lambda *a, **k: []
st.Extension = lambda *a, **k: None
st_cmd = _make_pkg("setuptools.command")
for _sub in ("install", "develop", "build_py", "egg_info"):
    _m = types.ModuleType("setuptools.command." + _sub)
    class _Cmd:
        def run(self):
            pass
    setattr(_m, _sub, _Cmd)
    sys.modules[_m.__name__] = _m
    setattr(st_cmd, _sub, _m)
st.command = st_cmd
sys.modules["setuptools"] = st
sys.modules["setuptools.command"] = st_cmd

du = _make_pkg("distutils")
du_core = types.ModuleType("distutils.core")
du_core.setup = _noop_setup
du_core.Extension = lambda *a, **k: None
du.core = du_core
sys.modules["distutils"] = du
sys.modules["distutils.core"] = du_core

target = sys.argv[1]
with open(target, "r", encoding="utf-8", errors="replace") as _f:
    _code = _f.read()
exec(compile(_code, target, "exec"), {"__name__": "__main__", "__file__": target})
"""

# Core Python stdlib modules packaged statically into the guest initrd (never
# executing the untrusted setup.py on the host to discover imports).
_PYTHON_STDLIB_MODULES = (
    "__future__", "_collections_abc", "_compat_pickle", "_compression", "_sitebuiltins",
    "_strptime", "_weakrefset", "abc", "ast", "base64", "binascii", "bisect", "calendar",
    "codecs", "collections", "contextlib", "copy", "copyreg", "dataclasses", "datetime",
    "email", "encodings", "enum", "fnmatch", "functools", "genericpath", "glob", "gzip",
    "hashlib", "heapq", "hmac", "http", "importlib", "inspect", "io", "ipaddress", "json",
    "keyword", "linecache", "locale", "logging", "mimetypes", "ntpath", "numbers",
    "opcode", "operator", "os", "pathlib", "pickle", "platform", "posixpath", "pprint",
    "quopri", "random", "re", "reprlib", "selectors", "shlex", "shutil", "signal", "site",
    "socket", "ssl", "stat", "string", "struct", "subprocess", "sysconfig", "tarfile",
    "tempfile", "textwrap", "threading", "token", "tokenize", "traceback", "types",
    "typing", "unicodedata", "urllib", "uuid", "warnings", "weakref", "zipfile", "zlib",
)


class DetonationError(Exception):
    pass


def _classify_secret_path(path):
    if not path:
        return None
    if _PROC_ENVIRON_RE.match(path):
        return "proc_environ_read"
    for rx, reason in _SECRET_FILE_PATTERNS:
        if rx.search(path):
            return reason
    return None


def parse_syscall_lines(text):
    """Parse Laplace `syscall:` console lines into normalized event dicts."""
    events = []
    for raw in (text or "").splitlines():
        m = _SYSCALL_LINE_RE.match(raw.strip())
        if not m:
            continue
        ev = {
            "pid": int(m.group(1)),
            "nr": int(m.group(2)),
            "syscall": m.group(3),
            "ret": int(m.group(5)),
        }
        for km in _KV_RE.finditer(m.group(4)):
            key = km.group(1)
            val = km.group(2) if km.group(2) is not None else km.group(3)
            if key in ("fd", "len", "domain", "type", "af"):
                try:
                    val = int(val)
                except ValueError:
                    pass
            ev[key] = val
        events.append(ev)
    return events


def summarize_syscalls(trace_source):
    """Summarize syscalls from Laplace console output or structured event dicts.

    Returns a deterministic `laplace.syscall-summary-v1` dict identifying file
    opens, secret/environ reads, outbound network attempts, and process execs.
    """
    if isinstance(trace_source, str):
        events = parse_syscall_lines(trace_source)
    elif isinstance(trace_source, (list, tuple)):
        events = [dict(e) for e in trace_source if isinstance(e, dict)]
    else:
        raise DetonationError("trace_source must be console text or a list of syscall event dicts")

    counts = {}
    files_opened = []
    seen_files = set()
    secret_reads = []
    network_attempts = []
    exec_attempts = []
    egress_bytes_attempted = 0

    for ev in events:
        name = str(ev.get("syscall") or ev.get("name") or "")
        if not name:
            continue
        counts[name] = counts.get(name, 0) + 1
        ret = ev.get("ret")

        if name in ("open", "openat", "creat"):
            path = str(ev.get("path", ""))
            if path and path not in seen_files:
                seen_files.add(path)
                files_opened.append(path)
            reason = _classify_secret_path(path)
            if reason:
                secret_reads.append({
                    "syscall": name,
                    "pid": ev.get("pid"),
                    "path": path,
                    "ret": ret,
                    "reason": reason,
                })
        elif name in ("socket", "connect", "sendto", "sendmsg"):
            entry = {
                "syscall": name,
                "pid": ev.get("pid"),
                "ret": ret,
            }
            for k in ("domain", "type", "fd", "dst", "af", "len"):
                if k in ev:
                    entry[k] = ev[k]
            if name in ("connect", "sendto", "sendmsg"):
                entry["blocked_by_airgap"] = (ret == -101)  # -ENETUNREACH
                if isinstance(ev.get("len"), int) and ev["len"] > 0:
                    egress_bytes_attempted += ev["len"]
            network_attempts.append(entry)
        elif name in ("execve", "fork", "vfork", "clone"):
            exec_attempts.append({
                "syscall": name,
                "pid": ev.get("pid"),
                "path": ev.get("path"),
                "ret": ret,
            })

    return {
        "schema": SYSCALL_SUMMARY_SCHEMA,
        "total_syscalls": sum(counts.values()),
        "counts": dict(sorted(counts.items())),
        "files_opened": files_opened,
        "secret_reads": secret_reads,
        "network_attempts": network_attempts,
        "exec_attempts": exec_attempts,
        "egress_bytes_attempted": egress_bytes_attempted,
        "host_egress_bytes": 0,
    }


def detect_unk_deaddrop(summary):
    """Evaluate a `laplace.syscall-summary-v1` summary for `UNK_DeadDrop`.

    `UNK_DeadDrop` fires when a supply-chain install/build hook both reads
    environment/credential secrets (e.g., `/proc/self/environ`) AND attempts
    outbound socket exfiltration (`connect`, `sendto`, or `sendmsg`).
    """
    if not isinstance(summary, dict) or summary.get("schema") != SYSCALL_SUMMARY_SCHEMA:
        raise DetonationError(f"expected a {SYSCALL_SUMMARY_SCHEMA} summary dict")

    secret_reads = summary.get("secret_reads", [])
    net_attempts = summary.get("network_attempts", [])
    outbound = [a for a in net_attempts if a.get("syscall") in ("connect", "sendto", "sendmsg")]

    indicators = []
    if any(r.get("reason") == "proc_environ_read" for r in secret_reads):
        indicators.append("proc_self_environ_read")
    if any(r.get("reason") != "proc_environ_read" for r in secret_reads):
        indicators.append("secret_file_read")
    if any(a.get("syscall") == "connect" for a in outbound):
        indicators.append("outbound_socket_connect")
    if any(a.get("syscall") in ("sendto", "sendmsg") for a in outbound):
        indicators.append("outbound_socket_sendto")
    if any(a.get("blocked_by_airgap") for a in outbound):
        indicators.append("airgap_blocked_egress")

    has_secret = bool(secret_reads)
    has_outbound = bool(outbound)
    if has_secret and has_outbound:
        classification = "UNK_DeadDrop"
        detected = True
    elif has_secret or has_outbound:
        classification = "suspicious"
        detected = False
    else:
        classification = "benign"
        detected = False

    return {
        "classification": classification,
        "unk_deaddrop_detected": detected,
        "indicators": indicators,
    }


def _infer_hook_type(target_path, hook_type=None):
    if hook_type is not None:
        if hook_type not in HOOK_TYPES:
            raise DetonationError(f"unsupported hook_type {hook_type!r}; expected one of {', '.join(HOOK_TYPES)}")
        return hook_type
    if os.path.isdir(target_path):
        if os.path.isfile(os.path.join(target_path, "build.rs")):
            return "build.rs"
        if os.path.isfile(os.path.join(target_path, "setup.py")):
            return "setup.py"
        if os.path.isfile(os.path.join(target_path, "package.json")):
            return "postinstall"
        raise DetonationError(f"cannot infer hook_type from directory {target_path!r}")
    base = os.path.basename(target_path)
    if base == "build.rs" or base.endswith(".rs"):
        return "build.rs"
    if base == "setup.py" or base.endswith(".py"):
        return "setup.py"
    if base == "package.json" or base.endswith((".js", ".mjs", ".cjs")):
        return "postinstall"
    with open(target_path, "rb") as f:
        if f.read(4) == b"\x7fELF":
            return "native"
    raise DetonationError(f"cannot infer hook_type from {target_path!r}")


def _resolve_target_file(target_path, hook_type):
    if os.path.isdir(target_path):
        mapping = {"build.rs": "build.rs", "setup.py": "setup.py", "postinstall": "package.json"}
        if hook_type not in mapping:
            raise DetonationError(f"{hook_type} requires a file path, not a directory")
        candidate = os.path.join(target_path, mapping[hook_type])
        if not os.path.isfile(candidate):
            raise DetonationError(f"expected {mapping[hook_type]} in {target_path}")
        return candidate
    if not os.path.isfile(target_path):
        raise DetonationError(f"target not found: {target_path!r}")
    return target_path


def _collect_python_stdlib():
    """Collect core CPython stdlib modules and shared-library dependencies
    statically from the host Python installation without running target code."""
    exe = os.path.realpath(sys.executable)
    stdlib_dir = os.path.dirname(os.path.realpath(os.__file__))
    files = {}
    dyn_sos = []

    def add_tree(src, dst):
        if os.path.isfile(src):
            real = os.path.realpath(src)
            files[dst] = real
            if dst.endswith(".so"):
                dyn_sos.append(real)
        elif os.path.isdir(src):
            for root, dirs, names in os.walk(src):
                dirs[:] = [d for d in dirs if d != "__pycache__"]
                for n in names:
                    if n.endswith((".pyc", ".pyo")):
                        continue
                    full = os.path.join(root, n)
                    rel = os.path.relpath(full, src)
                    add_tree(full, os.path.join(dst, rel))

    for mod in _PYTHON_STDLIB_MODULES:
        py = os.path.join(stdlib_dir, mod + ".py")
        pkg = os.path.join(stdlib_dir, mod)
        if os.path.isfile(py):
            add_tree(py, py)
        elif os.path.isdir(pkg):
            add_tree(pkg, pkg)

    dynload = os.path.join(stdlib_dir, "lib-dynload")
    if os.path.isdir(dynload):
        for n in os.listdir(dynload):
            if n.endswith(".so") and any(
                n.startswith(prefix) for prefix in (
                    "_socket", "_ssl", "_hashlib", "_json", "_struct", "_posixsubprocess",
                    "_datetime", "_random", "_bisect", "_heapq", "_opcode", "_blake2",
                    "_sha", "_md5", "binascii", "math", "select", "zlib", "fcntl",
                    "unicodedata", "array", "grp", "mmap", "termios",
                )
            ):
                p = os.path.join(dynload, n)
                add_tree(p, p)

    # Also collect shared-library closure of any C extension modules.
    for so in dyn_sos:
        try:
            for here, inside in ls.closure(so):
                files.setdefault(inside, here)
        except ls.SessionError:
            pass

    return exe, [(here, inside) for inside, here in sorted(files.items())]


def _prepare_build_rs(rs_path, workdir):
    rustc = shutil.which("rustc")
    if not rustc:
        raise DetonationError("rustc is required to compile build.rs hooks for detonation")
    out_elf = os.path.join(workdir, "build_rs_hook")
    r = subprocess.run(
        [rustc, "--edition=2021", "-C", "opt-level=0", "-g", "-o", out_elf, rs_path],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if r.returncode != 0:
        raise DetonationError(f"rustc failed to compile {rs_path}: {r.stderr[-600:]}")
    return out_elf, [], [], "512M"


def _prepare_setup_py(setup_path, workdir):
    exe, stdlib_files = _collect_python_stdlib()
    runner = os.path.join(workdir, "laplace_setup_runner.py")
    with open(runner, "w", encoding="utf-8") as f:
        f.write(_SETUP_RUNNER_PY)
    extra_files = list(stdlib_files) + [
        (runner, "/laplace_setup_runner.py"),
        (setup_path, "/pkg/setup.py"),
    ]
    return exe, ["-I", "-S", "/laplace_setup_runner.py", "/pkg/setup.py"], extra_files, "512M"


def _resolve_pkg_script(pkg_dir, rel_path):
    base = os.path.realpath(pkg_dir)
    cand = os.path.realpath(os.path.join(base, rel_path))
    if os.path.commonpath([base, cand]) != base:
        raise DetonationError("postinstall script escapes package directory")
    if not os.path.isfile(cand):
        raise DetonationError(f"postinstall script not found: {rel_path}")
    return cand


def _prepare_postinstall(target_file, workdir):
    pkg_dir = os.path.dirname(os.path.abspath(target_file))
    script_path = None
    inline_js = None
    no_hook = False

    if os.path.basename(target_file) == "package.json":
        try:
            with open(target_file, encoding="utf-8") as f:
                pkg = json.load(f)
        except (OSError, ValueError) as e:
            raise DetonationError(f"invalid package.json: {e}") from None
        scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
        cmd = scripts.get("postinstall") if isinstance(scripts, dict) else None
        if not cmd:
            no_hook = True
        elif not isinstance(cmd, str):
            raise DetonationError("package.json scripts.postinstall must be a string")
        else:
            tokens = shlex.split(cmd)
            if not tokens:
                no_hook = True
            else:
                runner = os.path.basename(tokens[0])
                if runner in ("node", "nodejs"):
                    if len(tokens) >= 3 and tokens[1] in ("-e", "--eval"):
                        inline_js = tokens[2]
                    elif len(tokens) >= 2:
                        script_path = _resolve_pkg_script(pkg_dir, tokens[1])
                    else:
                        no_hook = True
                elif runner in ("python", "python3") and len(tokens) >= 2:
                    py_script = _resolve_pkg_script(pkg_dir, tokens[1])
                    exe, stdlib_files = _collect_python_stdlib()
                    return exe, ["-I", "-S", "/pkg/postinstall.py", *tokens[2:]], [
                        *stdlib_files,
                        (py_script, "/pkg/postinstall.py"),
                    ], "512M"
                elif tokens[0].startswith("./"):
                    elf = _resolve_pkg_script(pkg_dir, tokens[0])
                    with open(elf, "rb") as f:
                        if f.read(4) == b"\x7fELF":
                            return elf, tokens[1:], [], "256M"
                    raise DetonationError(f"unsupported postinstall executable: {tokens[0]!r}")
                else:
                    raise DetonationError(
                        f"unsupported postinstall runner {tokens[0]!r}; expected node, python3, or package ELF"
                    )
    else:
        script_path = target_file

    node = shutil.which("node")
    if not node:
        raise DetonationError("node is required to detonate JS npm postinstall hooks")
    node = os.path.realpath(node)

    if no_hook:
        js_file = os.path.join(workdir, "noop.js")
        with open(js_file, "w", encoding="utf-8") as f:
            f.write("process.exit(0);\n")
        return node, ["--jitless", "--v8-pool-size=1", "/pkg/postinstall.js"], [(js_file, "/pkg/postinstall.js")], "768M"

    if inline_js is not None:
        js_file = os.path.join(workdir, "postinstall.js")
        with open(js_file, "w", encoding="utf-8") as f:
            f.write(inline_js + "\n")
        return node, ["--jitless", "--v8-pool-size=1", "/pkg/postinstall.js"], [(js_file, "/pkg/postinstall.js")], "768M"

    return node, ["--jitless", "--v8-pool-size=1", "/pkg/postinstall.js"], [(script_path, "/pkg/postinstall.js")], "768M"


def detonate_supply_chain_hook(
    target_path,
    *,
    hook_type=None,
    bundle_out=None,
    schedule_seed=1,
    verify_runs=1,
    memory=None,
    timeout=120.0,
    canary_env=CANARY_ENV,
    always_pack=False,
    dir=None,
    kernel=None,
    receipt_out=None,
):
    """Detonate a suspect `build.rs`, `setup.py`, npm `postinstall`, or native
    hook inside an air-gapped Laplace VM (`-nic none`), summarize syscalls,
    detect `UNK_DeadDrop`, and emit a verified `.laplace` exploit bundle receipt
    with `network_isolated=True` and `host_egress_bytes=0`."""
    resolved_type = _infer_hook_type(target_path, hook_type)
    target_file = _resolve_target_file(target_path, resolved_type)
    target_sha = lb.sha256_file(target_file)

    if '"' in canary_env or "\n" in canary_env or "\r" in canary_env:
        raise DetonationError("canary_env may not contain quotes or newlines")
    if not isinstance(verify_runs, int) or isinstance(verify_runs, bool) or not (1 <= verify_runs <= 100):
        raise DetonationError("verify_runs must be an integer in [1, 100]")

    with tempfile.TemporaryDirectory(prefix="laplace-detonate-", dir=dir) as workdir:
        if resolved_type == "build.rs":
            prog, prog_args, extra_files, default_mem = _prepare_build_rs(target_file, workdir)
        elif resolved_type == "setup.py":
            prog, prog_args, extra_files, default_mem = _prepare_setup_py(target_file, workdir)
        elif resolved_type == "postinstall":
            prog, prog_args, extra_files, default_mem = _prepare_postinstall(target_file, workdir)
        else:
            prog, prog_args, extra_files, default_mem = target_file, [], [], "256M"

        mem = memory or default_mem
        append_str = f'syscall_trace env="{canary_env}"'

        try:
            session = ls.Session(
                prog,
                prog_args,
                dir=workdir,
                memory=mem,
                seed=schedule_seed,
                files=extra_files,
                debug=False,
                append=append_str,
            )
        except ls.SessionError as e:
            raise DetonationError(str(e)) from None

        try:
            if not is_airgapped_qemu_args(session.proc.args):
                raise DetonationError("air-gap invariant violated: QEMU launched without -nic none")
            stop = session.stopped(timeout)
            if stop is None:
                raise DetonationError(f"detonation timed out after {timeout:g}s")
            session.proc.wait(60)
            raw_console = session.text()
            output_text = session.output()

            summary = summarize_syscalls(raw_console)
            verdict_info = detect_unk_deaddrop(summary)

            bundle_info = None
            verification_info = None
            want_bundle = bool(verdict_info["unk_deaddrop_detected"] or bundle_out or always_pack)
            if want_bundle:
                if bundle_out is None:
                    out_dir = dir or tempfile.mkdtemp(prefix="laplace-exploit-")
                    os.makedirs(out_dir, exist_ok=True)
                    bundle_path = os.path.join(
                        out_dir, f"detonate-{resolved_type.replace('.', '_')}-{target_sha[:12]}.laplace"
                    )
                else:
                    bundle_path = os.path.abspath(bundle_out)
                    os.makedirs(os.path.dirname(bundle_path), exist_ok=True)

                lb.pack(
                    bundle_path,
                    session.disk,
                    kernel=kernel,
                    seed=session.seed_image,
                    programs=[prog] if resolved_type in ("build.rs", "native") else [],
                    append=f'run="{session.run}" sched_seed={schedule_seed} {append_str}',
                    memory=mem,
                    verify=True,
                    extra={
                        "tool": "detonate_supply_chain_hook",
                        "hook_type": resolved_type,
                        "classification": verdict_info["classification"],
                        "network_isolated": True,
                        "host_egress_bytes": 0,
                    },
                )
                vr = lb.verify(bundle_path, times=verify_runs)
                if not vr["ok"] or vr["epochs_diverged"] != 0:
                    raise DetonationError(
                        f"exploit bundle replay diverged: epochs={vr['epochs']} epochs_diverged={vr['epochs_diverged']}"
                    )
                verification_info = {
                    "verified": True,
                    "cold_runs": vr["runs"],
                    "epochs": vr["epochs"],
                    "epochs_diverged": 0,
                }
                bundle_info = {
                    "file": os.path.basename(bundle_path),
                    "path": bundle_path,
                    "sha256": vr["sha256"],
                    "size": os.path.getsize(bundle_path),
                }
        except (ls.SessionError, lb.BundleError) as e:
            raise DetonationError(str(e)) from None
        finally:
            session.close()

    receipt = {
        "schema": DETONATION_RECEIPT_SCHEMA,
        "hook_type": resolved_type,
        "target": {
            "path": os.path.abspath(target_file),
            "sha256": target_sha,
        },
        "network_isolated": True,
        "host_egress_bytes": 0,
        "classification": verdict_info["classification"],
        "unk_deaddrop_detected": verdict_info["unk_deaddrop_detected"],
        "indicators": verdict_info["indicators"],
        "syscall_summary": summary,
        "execution": {
            "stop_reason": stop["stop"],
            "epoch": stop["epoch"],
            "step": stop["step"],
            "schedule_seed": schedule_seed,
            "output": output_text[-2000:],
        },
        "verification": verification_info,
        "bundle": bundle_info,
    }
    receipt["digest"] = canonical_digest(receipt)

    if receipt_out:
        os.makedirs(os.path.dirname(os.path.abspath(receipt_out)), exist_ok=True)
        with open(receipt_out, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
            f.write("\n")
    return receipt
