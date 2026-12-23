"""laplace.bundle-v1: a recording as one self-contained file (#281).

A bundle is a zip archive with a fixed set of members:

  manifest.json     schemas/laplace.bundle-v1.json: what is in it, the SHA-256
                    of every part, build IDs, and the replay verdict
  laplace.elf       the kernel that recorded (replaying needs the same one)
  disk.sparse       the recording's disk, without its holes
  seed.cpio         the filesystem's seed image, if the machine had one
  programs/NAME     programs with their DWARF, for gdb

Members carry no time stamps or owners, so packing the same parts twice gives
the same bytes. Reading trusts nothing: only the names above are accepted, and
every size and hash is checked before a part is used.

Standard library only.
"""

import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import laplace_fuzz_proto as lfp  # noqa: E402

SCHEMA = "laplace.bundle-v1"
ROOT = lfp.ROOT
SPARSE_MAGIC = b"LPSPARS1"
CHUNK = 64 << 10
MAX_DISK = 64 << 30
PROGRAM_NAME = re.compile(r"[A-Za-z0-9_.+-]{1,128}\Z")


class BundleError(Exception):
    pass


# What zipfile raises on a damaged archive (NotImplementedError: a flipped
# compression method; RuntimeError: a flipped "encrypted" bit).
DAMAGE = (zipfile.BadZipFile, zlib.error, OSError, EOFError, ValueError, KeyError, NotImplementedError,
          RuntimeError, struct.error)


# ---- ELF: build IDs and DWARF ----

def elf_info(data):
    """{"build_id": hex or None, "dwarf": bool} of an ELF64 file, None for
    anything else. Malformed headers read as "not there"."""
    if data[:4] != b"\x7fELF" or len(data) < 64 or data[4] != 2 or data[5] != 1:
        return None
    out = {"build_id": None, "dwarf": False}
    try:
        shoff, = struct.unpack_from("<Q", data, 40)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        names = secs[shstrndx][4] if shstrndx < shnum else 0
        for s in secs:
            end = data.find(b"\0", names + s[0])
            name = data[names + s[0]:end]
            if name == b".debug_info" and s[5]:
                out["dwarf"] = True
            if s[1] == 7:                                      # SHT_NOTE
                pos, stop = s[4], s[4] + s[5]
                while pos + 12 <= stop:
                    nsz, dsz, kind = struct.unpack_from("<III", data, pos)
                    desc = pos + 12 + ((nsz + 3) & ~3)
                    if kind == 3 and data[pos + 12:pos + 12 + nsz] == b"GNU\0":
                        out["build_id"] = data[desc:desc + dsz].hex()
                    pos = desc + ((dsz + 3) & ~3)
    except (struct.error, IndexError):
        pass
    return out


def cpio_files(data):
    """(path, contents) of the regular files of a newc cpio archive."""
    pos = 0
    while data[pos:pos + 6] in (b"070701", b"070702"):
        f = [int(data[pos + 6 + 8 * i:pos + 14 + 8 * i], 16) for i in range(13)]
        name = data[pos + 110:pos + 110 + f[11] - 1].decode("utf-8", "replace")
        if name == "TRAILER!!!":
            return
        body = (pos + 110 + f[11] + 3) & ~3
        if f[1] & 0o170000 == 0o100000:
            yield name, data[body:body + f[6]]
        pos = (body + f[6] + 3) & ~3


# ---- The disk without its holes ----

def _extents(f, size):
    """The allocated parts of a file (all of it where holes are not known)."""
    pos = 0
    while pos < size:
        try:
            start = os.lseek(f.fileno(), pos, os.SEEK_DATA)
            end = os.lseek(f.fileno(), start, os.SEEK_HOLE)
        except OSError as e:
            if e.errno == 6:                                   # ENXIO: only a hole is left
                return
            start, end = pos, size
        yield start, min(end, size)
        pos = end


def write_sparse(img, out):
    """Write `img` to the file object `out` without its zero chunks; returns
    (size, SHA-256 over the chunks as written)."""
    size = os.path.getsize(img)
    h = hashlib.sha256()

    def put(b):
        h.update(b)
        out.write(b)

    put(SPARSE_MAGIC + struct.pack("<Q", size))
    zero = bytes(CHUNK)
    # Unbuffered: _extents moves the descriptor's position behind a buffer.
    with open(img, "rb", buffering=0) as f:
        done = 0
        for start, end in _extents(f, size):
            pos = max(start - start % CHUNK, done)             # chunks are aligned: holes do not move them
            while pos < end:
                f.seek(pos)
                b = f.read(min(CHUNK, size - pos))
                if b != zero[:len(b)]:
                    put(struct.pack("<QI", pos, len(b)))
                    put(b)
                pos += len(b)
            done = max(done, pos)
    put(struct.pack("<QI", size, 0))
    return size, h.hexdigest()


def read_sparse(src, img, want_size, want_hash):
    """Recreate the disk image; raises BundleError unless size, hash, and
    every extent are right."""
    h = hashlib.sha256()

    def get(n):
        b = src.read(n)
        if len(b) != n:
            raise BundleError("disk.sparse is cut short")
        h.update(b)
        return b

    head = get(16)
    size, = struct.unpack("<Q", head[8:])
    if head[:8] != SPARSE_MAGIC or size != want_size or size > MAX_DISK:
        raise BundleError("disk.sparse: bad header")
    with open(img, "wb") as f:
        f.truncate(size)
        last = 0
        while True:
            pos, n = struct.unpack("<QI", get(12))
            if n == 0:
                break
            if n > CHUNK or pos < last or pos + n > size:
                raise BundleError("disk.sparse: an extent outside the disk")
            f.seek(pos)
            f.write(get(n))
            last = pos + n
    if src.read(1) or h.hexdigest() != want_hash:
        raise BundleError("disk.sparse does not match its SHA-256")


# ---- Packing ----

def _part(name, data):
    p = {"file": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    info = elf_info(data)
    if info:
        p.update(info)
    return p


def _member(name):
    z = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    z.compress_type = zipfile.ZIP_DEFLATED
    z.external_attr = 0o100644 << 16
    z.create_system = 3
    return z


def pack(out, disk, kernel=None, seed=None, programs=(), append="", memory="256M", accel=None, verify=True,
         extra=None):
    """Pack a recording's disk into the bundle `out`; returns the manifest.
    With verify (the default) the recording is replayed from a cold boot
    first, and BundleError is raised unless every epoch is byte-exact."""
    kernel = kernel or lfp.default_kernel()
    seed = lfp.default_seed() if seed is None else seed
    accel = accel or ("kvm" if lfp.accel_args() else "tcg")
    verdict = None
    if verify:
        v = lfp.verify_replay(disk, kernel=kernel, initrd=seed or "", memory=memory)
        if not v["ok"]:
            raise BundleError(f"the recording does not replay byte-exact (rc {v['rc']}, {v['epochs']} epochs, "
                              f"{v['epochs_diverged']} diverged)\n" + v["log"][-1500:])
        verdict = {"accel": accel, "epochs": v["epochs"], "epochs_diverged": 0, "end": v["end"]}
    parts = {}
    with open(kernel, "rb") as f:
        parts["laplace.elf"] = f.read()
    if seed:
        with open(seed, "rb") as f:
            parts["seed.cpio"] = f.read()
    man = {"schema": SCHEMA, "machine": {"memory": memory, "accel": accel, "append": append},
           "kernel": _part("laplace.elf", parts["laplace.elf"]), "verify": verdict, "programs": []}
    if seed:
        man["seed"] = _part("seed.cpio", parts["seed.cpio"])
        elfs = [(n, d) for n, d in cpio_files(parts["seed.cpio"]) if d[:4] == b"\x7fELF"]
        man["seed"]["elfs"] = [dict(_part(n, d)) for n, d in elfs]
    for path in programs:
        name = os.path.basename(path)
        if not PROGRAM_NAME.match(name) or f"programs/{name}" in parts:
            raise BundleError(f"program name not usable in a bundle: {name}")
        with open(path, "rb") as f:
            parts[f"programs/{name}"] = f.read()
        man["programs"].append(_part(f"programs/{name}", parts[f"programs/{name}"]))
    if extra:
        man["origin"] = extra
    fd, tmp = tempfile.mkstemp(prefix=".bundle-", dir=os.path.dirname(os.path.abspath(out)))
    try:
        with os.fdopen(fd, "wb") as raw:
            with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
                with z.open(_member("disk.sparse"), "w", force_zip64=True) as d:
                    size, digest = write_sparse(disk, d)
                man["disk"] = {"file": "disk.sparse", "size": size, "sha256": digest}
                for name in sorted(parts):
                    z.writestr(_member(name), parts[name])
                z.writestr(_member("manifest.json"), json.dumps(man, indent=2, sort_keys=True) + "\n")
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(tmp, out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return man


# ---- Reading ----

def _want(cond, what):
    if not cond:
        raise BundleError(what)


def _check_part(p, name):
    _want(isinstance(p, dict) and p.get("file") == name, f"manifest: {name}: bad entry")
    _want(isinstance(p.get("size"), int) and 0 <= p["size"] <= MAX_DISK, f"manifest: {name}: bad size")
    _want(isinstance(p.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", p["sha256"]),
          f"manifest: {name}: bad sha256")


def read_manifest(path):
    """The checked manifest: every member is named in it, and the other way
    around. Contents are checked by unpack()."""
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            _want("manifest.json" in names and z.getinfo("manifest.json").file_size < 16 << 20, "no manifest.json")
            man = json.loads(z.read("manifest.json"))
    except DAMAGE as e:
        raise BundleError(f"not a bundle: {e}") from e
    _want(isinstance(man, dict) and man.get("schema") == SCHEMA, f"not a {SCHEMA}")
    expect = ["manifest.json", "laplace.elf", "disk.sparse"]
    _check_part(man.get("kernel"), "laplace.elf")
    _check_part(man.get("disk"), "disk.sparse")
    if "seed" in man:
        _check_part(man["seed"], "seed.cpio")
        expect.append("seed.cpio")
    _want(isinstance(man.get("programs"), list), "manifest: programs")
    for p in man["programs"]:
        name = p.get("file", "") if isinstance(p, dict) else ""
        _want(isinstance(name, str) and name.startswith("programs/") and PROGRAM_NAME.match(name[9:])
              and name[9:] not in (".", ".."), "manifest: a program's name")
        _check_part(p, name)
        expect.append(name)
    _want(sorted(names) == sorted(expect), "the members are not the ones the manifest names")
    m = man.get("machine")
    _want(isinstance(m, dict) and re.fullmatch(r"[0-9]{1,6}[MG]", str(m.get("memory", ""))), "manifest: machine")
    return man


def unpack(path, dest):
    """Check and extract a bundle into the directory `dest`. Returns
    (manifest, {"kernel", "disk", "seed", "programs"} as paths)."""
    man = read_manifest(path)
    os.makedirs(os.path.join(dest, "programs"), exist_ok=True)
    files = {"seed": "", "programs": []}
    try:
        with zipfile.ZipFile(path) as z:
            for key, p in [("kernel", man["kernel"]), ("seed", man.get("seed"))] + \
                          [("programs", p) for p in man["programs"]]:
                if not p:
                    continue
                _want(z.getinfo(p["file"]).file_size == p["size"], f"{p['file']}: wrong size")
                data = z.read(p["file"])
                _want(hashlib.sha256(data).hexdigest() == p["sha256"], f"{p['file']} does not match its SHA-256")
                to = os.path.join(dest, p["file"])
                with open(to, "wb") as f:
                    f.write(data)
                if key == "programs":
                    files["programs"].append(to)
                else:
                    files[key] = to
            files["disk"] = os.path.join(dest, "disk.img")
            with z.open("disk.sparse") as d:
                read_sparse(d, files["disk"], man["disk"]["size"], man["disk"]["sha256"])
    except DAMAGE as e:
        raise BundleError(f"damaged bundle: {e}") from e
    return man, files


def verify(path, times=1):
    """Check every hash, then replay the recording `times` times, each from a
    cold boot of the bundled kernel. Returns a result dict."""
    with tempfile.TemporaryDirectory(prefix="laplace-bundle-") as d:
        man, files = unpack(path, d)
        runs = [lfp.verify_replay(files["disk"], kernel=files["kernel"], initrd=files["seed"],
                                  memory=man["machine"]["memory"], recorded=man["machine"]["accel"]) for _ in range(times)]
    bad = [r for r in runs if not r["ok"]]
    same = not man.get("verify") or all(r["epochs"] == man["verify"]["epochs"] and r["end"] == man["verify"]["end"]
                                        for r in runs)
    r = bad[0] if bad else runs[0]
    return {"ok": not bad and same, "runs": times, "epochs": r["epochs"],
            "epochs_diverged": r["epochs_diverged"], "end": r["end"], "log": r["log"],
            "sha256": sha256_file(path)}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()
