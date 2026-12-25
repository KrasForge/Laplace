#!/usr/bin/env python3
"""Host-side unit test: laplace.bundle-v1 archives (#281), without a machine."""

import importlib.machinery
import importlib.util
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import laplace_bundle as lb  # noqa: E402
import laplace_fuzz_proto as lfp  # noqa: E402
import laplace_mcp_host as mcp_host  # noqa: E402

FAILS = 0


def check(good, what):
    global FAILS
    print(("  ok:   " if good else "  FAIL: ") + what)
    FAILS += not good


def refused(path, d):
    try:
        lb.unpack(str(path), str(d))
    except lb.BundleError:
        return True
    return False


def valid(schema, v, root):
    """The few JSON Schema keywords the manifest's schema uses."""
    if "$ref" in schema:
        return valid(root["$defs"][schema["$ref"].rsplit("/", 1)[1]], v, root)
    types = {"object": dict, "string": str, "integer": int, "array": list, "null": type(None), "boolean": bool}
    t = schema.get("type")
    if t and not any(isinstance(v, types[x]) for x in ([t] if isinstance(t, str) else t)):
        return False
    if "const" in schema and v != schema["const"] or "enum" in schema and v not in schema["enum"]:
        return False
    if "pattern" in schema and isinstance(v, str) and not re.search(schema["pattern"], v):
        return False
    if "minimum" in schema and v < schema["minimum"]:
        return False
    if "oneOf" in schema and sum(valid(s, v, root) for s in schema["oneOf"]) != 1:
        return False
    if not all(valid(s, v, root) for s in schema.get("allOf", [])):
        return False
    if isinstance(v, dict):
        props = schema.get("properties", {})
        if any(k not in v for k in schema.get("required", [])):
            return False
        if schema.get("additionalProperties") is False and set(v) - set(props):
            return False
        return all(valid(props[k], x, root) for k, x in v.items() if k in props)
    return all(valid(schema["items"], x, root) for x in v) if isinstance(v, list) and "items" in schema else True


def is_airgapped(args, require_unplugged_e1000=False):
    """True iff QEMU args explicitly disable the default user-mode NIC (`-nic none`)
    and attach no host network backend (`-net`, `-netdev`, non-`none` `-nic`, or
    a `-device` wired to `netdev=`/`vlan=`/`hostfwd=`)."""
    args = [a for a in args if a != ""]
    has_nic_none = False
    has_unplugged_e1000 = False
    i = 0
    while i < len(args):
        flag = args[i]
        if flag == "-nic":
            if i + 1 >= len(args) or args[i + 1] != "none":
                return False
            has_nic_none = True
            i += 2
            continue
        if flag.startswith("-nic="):
            if flag != "-nic=none":
                return False
            has_nic_none = True
            i += 1
            continue
        if flag in ("-net", "-netdev") or flag.startswith(("-net=", "-netdev=")):
            return False
        if flag == "-device" and i + 1 < len(args):
            dev = args[i + 1]
            if any(tok in dev for tok in ("netdev=", "vlan=", "hostfwd=")):
                return False
            if dev == "e1000":
                has_unplugged_e1000 = True
            i += 2
            continue
        if flag.startswith("-device="):
            dev = flag.split("=", 1)[1]
            if any(tok in dev for tok in ("netdev=", "vlan=", "hostfwd=")):
                return False
            if dev == "e1000":
                has_unplugged_e1000 = True
        i += 1
    if not has_nic_none:
        return False
    if require_unplugged_e1000 and not has_unplugged_e1000:
        return False
    return True


def rewrite(src, dst, edit):
    """A copy of a bundle with its members passed through edit(name, data)."""
    with zipfile.ZipFile(src) as a, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as b:
        for n in a.namelist():
            for name, data in edit(n, a.read(n)):
                b.writestr(name, data)


def main():
    rng = random.Random(281)
    with tempfile.TemporaryDirectory() as t:
        d = pathlib.Path(t)
        disk = d / "disk.img"
        with open(disk, "wb") as f:
            f.truncate((8 << 20) + 1536)
            for at in (0, 65536 * 3 - 100, 5 << 20, (8 << 20) + 1000):
                f.seek(at)
                f.write(rng.randbytes(536))
        prog = d / "prog.elf"
        (d / "p.c").write_text("int main(void) { return 0; }\n")
        subprocess.run(["gcc", "-g", "-Wl,--build-id=0x0123456789abcdef", "-o", prog, d / "p.c"], check=True)
        root = d / "root"
        (root / "bin").mkdir(parents=True)
        (root / "bin/p").write_bytes(prog.read_bytes())
        (root / "note").write_text("hello\n")
        subprocess.run([sys.executable, ROOT / "tools/mkcpio.py", root, d / "seed.cpio"], check=True,
                       stdout=subprocess.DEVNULL)
        a, b = d / "a.laplace", d / "b.laplace"
        kw = dict(kernel=str(prog), seed=str(d / "seed.cpio"), programs=[str(prog)], append="run=x", verify=False)
        man = lb.pack(str(a), str(disk), **kw)
        lb.pack(str(b), str(disk), **kw)
        check(a.read_bytes() == b.read_bytes(), "packing twice gives the same bytes")
        schema = json.loads((ROOT / "schemas/laplace.bundle-v1.json").read_text())
        check(valid(schema, man, schema), "the manifest matches its schema")
        check(not valid(schema, dict(man, extra=1), schema) and not valid(schema, dict(man, kernel={}), schema),
              "the schema refuses a wrong manifest")
        check(man["programs"][0]["build_id"] == "0123456789abcdef" and man["programs"][0]["dwarf"],
              "build ID and DWARF are found")
        check([(e["file"].lstrip("/"), e["build_id"]) for e in man["seed"]["elfs"]] == [("bin/p", "0123456789abcdef")],
              "the seed image's programs are listed with theirs")
        _, files = lb.unpack(str(a), str(d / "out"))
        check(pathlib.Path(files["disk"]).read_bytes() == disk.read_bytes(), "the disk comes back whole")
        check(a.stat().st_size < 100_000, f"holes take no room ({a.stat().st_size} bytes for an 8 MiB disk)")

        # Damage: any flipped byte of a stored part, or a wrong member.
        flips = 0
        raw = a.read_bytes()
        bad = d / "bad.laplace"
        silent = 0
        for _ in range(300):
            i = rng.randrange(len(raw))
            bad.write_bytes(raw[:i] + bytes([raw[i] ^ (1 << rng.randrange(8))]) + raw[i + 1:])
            try:
                m2, f2 = lb.unpack(str(bad), str(d / "o2"))
                same = m2 == man and all(pathlib.Path(f2[k]).read_bytes() == pathlib.Path(files[k]).read_bytes()
                                         for k in ("disk", "kernel", "seed"))
                silent += not same
            except lb.BundleError:
                flips += 1
        check(silent == 0, f"no flipped bit changes a part unnoticed ({flips} of 300 refused, the rest harmless)")
        for what, edit in [
            ("a changed kernel", lambda n, x: [(n, x[:-1] + b"!" if n == "laplace.elf" else x)]),
            ("a changed disk", lambda n, x: [(n, x[:200] + b"!" + x[201:] if n == "disk.sparse" else x)]),
            ("a cut disk", lambda n, x: [(n, x[:-20] if n == "disk.sparse" else x)]),
            ("a missing seed", lambda n, x: [] if n == "seed.cpio" else [(n, x)]),
            ("an extra member", lambda n, x: [(n, x)] + ([("../evil", b"x")] if n == "laplace.elf" else [])),
            ("a program outside programs/", lambda n, x: [
                ("programs/../../evil" if n.startswith("programs/") else n,
                 x.replace(b"programs/prog.elf", b"programs/../../evil") if n == "manifest.json" else x)]),
            ("another schema", lambda n, x: [(n, x.replace(b"bundle-v1", b"bundle-v9") if n == "manifest.json" else x)]),
        ]:
            rewrite(a, bad, edit)
            check(refused(bad, d / "o3"), f"refused: {what}")
        bad.write_bytes(raw[:len(raw) // 2])
        check(refused(bad, d / "o3"), "refused: half a file")
        check(not (d / "evil").exists(), "nothing was written outside the destination")

        # Sabotage checks: the air-gap predicate must fail closed on every network-enabling form.
        check(is_airgapped(["qemu", "-m", "256M", "-nic", "none", "-device", "e1000"], require_unplugged_e1000=True),
              "air-gap predicate accepts -nic none with unplugged e1000")
        for label, bad_args in [
            ("default QEMU NIC (missing -nic none)", ["qemu", "-m", "256M", "-device", "e1000"]),
            ("-nic user,model=e1000", ["qemu", "-nic", "user,model=e1000"]),
            ("-nic=user", ["qemu", "-nic=user"]),
            ("-nic none followed by -nic user", ["qemu", "-nic", "none", "-nic", "user"]),
            ("legacy -net user", ["qemu", "-nic", "none", "-net", "user"]),
            ("-netdev user,id=n0", ["qemu", "-nic", "none", "-netdev", "user,id=n0"]),
            ("-netdev=user,id=n0", ["qemu", "-nic", "none", "-netdev=user,id=n0"]),
            ("-device e1000,netdev=n0", ["qemu", "-nic", "none", "-device", "e1000,netdev=n0"]),
            ("-device=virtio-net-pci,netdev=n0", ["qemu", "-nic", "none", "-device=virtio-net-pci,netdev=n0"]),
        ]:
            check(not is_airgapped(bad_args), f"sabotage rejected: {label}")

        # A bundle's kernel is a stranger's: no command may start it with a network.
        fake, said = d / "qemu", d / "args"
        fake.write_text(
            "#!/bin/sh\n"
            f"{{ printf '%s\\n' \"$@\"; printf '%s\\n' '---END---'; }} >> '{said}'\n"
            "prev=''\n"
            "for a in \"$@\"; do\n"
            "  if [ \"$prev\" = '-serial' ]; then\n"
            "    case \"$a\" in file:*) printf 'monitor: ready\\n' > \"${a#file:}\" ;; esac\n"
            "  fi\n"
            "  prev=\"$a\"\n"
            "done\n"
        )
        fake.chmod(0o755)

        def invocations():
            if not said.exists():
                return []
            runs, cur = [], []
            for line in said.read_text().splitlines():
                if line == "---END---":
                    runs.append(cur)
                    cur = []
                else:
                    cur.append(line)
            return runs

        for cmd in ("open", "verify"):
            said.unlink(missing_ok=True)
            subprocess.run([sys.executable, ROOT / "tools/laplace-bundle", cmd, a], env=dict(os.environ, QEMU=str(fake)),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            runs = invocations()
            check(len(runs) == 1 and is_airgapped(runs[0], require_unplugged_e1000=True),
                  f"{cmd}: QEMU launches with -nic none and no host network backend")

        # verify --times 2 must air-gap every cold replay invocation.
        said.unlink(missing_ok=True)
        subprocess.run([sys.executable, ROOT / "tools/laplace-bundle", "verify", "--times", "2", a],
                       env=dict(os.environ, QEMU=str(fake)),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        runs = invocations()
        check(len(runs) == 2 and all(is_airgapped(r, require_unplugged_e1000=True) for r in runs),
              "verify --times 2: every cold replay boot disables default QEMU NIC with -nic none")

        # pack (default verify=True) also boots QEMU via verify_replay and must be air-gapped.
        said.unlink(missing_ok=True)
        subprocess.run([sys.executable, ROOT / "tools/laplace-bundle", "pack", "--disk", disk,
                        "--kernel", prog, "--seed", d / "seed.cpio", "-o", d / "packed.laplace"],
                       env=dict(os.environ, QEMU=str(fake)),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        runs = invocations()
        check(len(runs) == 1 and is_airgapped(runs[0], require_unplugged_e1000=True),
              "pack (verified): QEMU launches with -nic none and no host network backend")

        # Parity with laplace-mcp (load_bundle via laplace_mcp_host.Machine).
        said.unlink(missing_ok=True)
        old_qemu = os.environ.get("QEMU")
        os.environ["QEMU"] = str(fake)
        try:
            m = mcp_host.Machine(str(a), str(d), timeout=10.0)
            m.close()
        finally:
            if old_qemu is None:
                os.environ.pop("QEMU", None)
            else:
                os.environ["QEMU"] = old_qemu
        runs = invocations()
        check(len(runs) == 1 and is_airgapped(runs[0], require_unplugged_e1000=True),
              "laplace-mcp load_bundle: matches open/verify air-gapped -nic none behavior")

        # Related tools: laplace_fuzz_proto.Machine and laplace-powercut also disable default QEMU NIC.
        said.unlink(missing_ok=True)
        (d / "fuzz").mkdir()
        old_qemu = os.environ.get("QEMU")
        os.environ["QEMU"] = str(fake)
        try:
            fm = lfp.Machine("noop", workdir=str(d / "fuzz"), kernel=str(prog), initrd=str(d / "seed.cpio"),
                             disk_size=4096)
            fm.proc.wait(timeout=10)
            fm.close()
        finally:
            if old_qemu is None:
                os.environ.pop("QEMU", None)
            else:
                os.environ["QEMU"] = old_qemu
        runs = invocations()
        check(len(runs) == 1 and is_airgapped(runs[0]),
              "laplace_fuzz_proto.Machine: disables default QEMU NIC with -nic none")

        pc_loader = importlib.machinery.SourceFileLoader("laplace_powercut", str(ROOT / "tools/laplace-powercut"))
        pc_mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(pc_loader.name, pc_loader))
        pc_loader.exec_module(pc_mod)
        check(is_airgapped(pc_mod.qemu_args(str(prog), "exit", "file=disk.img,format=raw,if=ide")),
              "laplace-powercut: disables default QEMU NIC with -nic none")
    print("FAILED" if FAILS else "PASSED")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
