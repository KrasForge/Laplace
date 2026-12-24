"""Recordings as Praxis workspace artifacts, and the worker's staging store (#272).

A Laplace disk image is a sparse file (1 GiB of holes around a few MiB of
keyframes and journals). A Praxis workspace bundle holds at most 8 MiB, so an
image travels packed: ``disk.img.lpz`` holds only its data extents,
zlib-compressed.

    lpz      := "LPSPARS1" u64:size  extent*
    extent   := u64:offset u32:length u32:compressed  zlib(bytes)

The staging store keeps recordings by content (sha256 of the packed image).
Only a recording whose replay receipt says it replayed byte-exact
(epochs_diverged == 0) is published under ``verified/``; anything else goes to
``quarantine/`` and is never handed out (``unverified_crash_artifact``).
"""

import hashlib
import json
import os
import shutil
import struct
import tempfile
import zlib
from pathlib import Path

MAGIC = b"LPSPARS1"
CHUNK = 1 << 20


class UnverifiedCrashArtifact(Exception):
    code = "unverified_crash_artifact"


def _extents(fd: int, size: int):
    off = 0
    while off < size:
        try:
            data = os.lseek(fd, off, os.SEEK_DATA)
        except OSError:
            return
        hole = os.lseek(fd, data, os.SEEK_HOLE)
        yield data, hole
        off = hole


def pack(image: Path, out: Path) -> str:
    """Pack a sparse disk image; returns the sha256 of the packed file."""
    size = image.stat().st_size
    tmp = out.with_suffix(out.suffix + ".tmp")
    with open(image, "rb") as src, open(tmp, "wb") as dst:
        dst.write(MAGIC + struct.pack("<Q", size))
        for start, end in _extents(src.fileno(), size):
            pos = start
            while pos < end:
                n = min(CHUNK, end - pos)
                src.seek(pos)
                raw = src.read(n)
                if raw.count(0) != len(raw):
                    z = zlib.compress(raw, 6)
                    dst.write(struct.pack("<QII", pos, len(raw), len(z)) + z)
                pos += n
    os.replace(tmp, out)
    return sha256_file(out)


def unpack(packed: Path, image: Path) -> None:
    with open(packed, "rb") as src:
        if src.read(8) != MAGIC:
            raise ValueError("not a packed Laplace disk image")
        size = struct.unpack("<Q", src.read(8))[0]
        with open(image, "wb") as dst:
            dst.truncate(size)
            while True:
                head = src.read(16)
                if not head:
                    break
                off, n, zn = struct.unpack("<QII", head)
                raw = zlib.decompress(src.read(zn))
                if len(raw) != n:
                    raise ValueError("a damaged extent")
                dst.seek(off)
                dst.write(raw)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def receipt_verified(receipt: dict) -> bool:
    v = receipt.get("verify_replay") or {}
    return receipt.get("status") == "verified" and v.get("epochs_diverged") == 0 and (v.get("epochs") or 0) > 0


class Staging:
    """Content-addressed recordings on the worker: verified/ and quarantine/."""

    def __init__(self, root: Path):
        self.root = Path(root)
        for d in ("verified", "quarantine"):
            (self.root / d).mkdir(parents=True, exist_ok=True)

    def _commit(self, kind: str, packed: Path, receipt: dict, extra: dict[str, Path]) -> str:
        sha = sha256_file(packed)
        dest = self.root / kind / sha
        if dest.exists():
            return sha
        # Built aside and renamed in one step: a cancel or a crash mid-way never
        # leaves a half-written bundle under verified/ (#272: hard cancel).
        tmp = Path(tempfile.mkdtemp(prefix=f".{sha}.", dir=self.root / kind))
        shutil.copyfile(packed, tmp / "disk.img.lpz")
        (tmp / "replay_receipt.json").write_text(json.dumps({**receipt, "disk_sha256": sha}, indent=2, sort_keys=True))
        for name, path in extra.items():
            shutil.copyfile(path, tmp / name)
        os.replace(tmp, dest)
        return sha

    def publish(self, packed: Path, receipt: dict, extra: dict[str, Path] | None = None) -> str:
        if not receipt_verified(receipt):
            self._commit("quarantine", packed, receipt, extra or {})
            raise UnverifiedCrashArtifact(receipt.get("status", "unverified"))
        return self._commit("verified", packed, receipt, extra or {})

    def verified(self, sha: str) -> Path:
        if not isinstance(sha, str) or len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
            raise UnverifiedCrashArtifact("invalid_disk_sha256")
        d = self.root / "verified" / sha
        if not d.is_dir():
            raise UnverifiedCrashArtifact("not_a_verified_recording")
        receipt = json.loads((d / "replay_receipt.json").read_text())
        if not receipt_verified(receipt) or sha256_file(d / "disk.img.lpz") != sha:
            raise UnverifiedCrashArtifact("verified_recording_damaged")
        return d
