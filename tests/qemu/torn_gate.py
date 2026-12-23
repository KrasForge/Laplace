#!/usr/bin/env python3
"""A power cut at any byte of the recording leaves a replayable disk (#281).

QEMU's blklogwrites driver logs every write the machine makes to its disk, in
order. The gate records once, then rebuilds the disk as it was after an
arbitrary number of *bytes* of that log (the sector being written is torn: new
bytes up to the cut, old ones after it), boots it with `inspect verify exit`,
and requires every keyframe on it to replay byte-exact. Half of the cuts are
aimed inside superblock sectors, the commit points. A further run is killed
with SIGKILL instead.

  TORN_CUTS=N   how many cuts (default 16)
  TORN_SEED=S   their seed (default 281)
  QEMU, QEMU_ACCEL=kvm   as in the other gates
"""

import concurrent.futures
import os
import pathlib
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
KVM = os.environ.get("QEMU_ACCEL") == "kvm"
QEMU = "qemu-system-x86_64" if KVM else os.environ.get("QEMU", str(ROOT / "tools/qemu-tcg-max"))
ACCEL = ["-enable-kvm", "-cpu", "host"] if KVM else []
DISK_SIZE = 64 << 20
SECTOR = 512
AB_MAGIC = b"LAB2"


def command(append, drive, log):
    return [QEMU, *ACCEL, "-m", "256M", "-display", "none", "-no-reboot",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-kernel", str(ROOT / "build/laplace.elf"), "-append", append, *drive,
            "-serial", f"file:{log}", "-serial", "null", "-serial", "null"]


def read_log(path):
    """The writes in a dm-log-writes log: [(byte offset, data)]."""
    out = []
    with open(path, "rb") as f:
        magic, version, entries, sector = struct.unpack("<QQQI", f.read(28))
        assert magic == 0x6A736677736872 and sector == SECTOR, "not a write log"
        pos = sector
        for _ in range(entries):
            f.seek(pos)
            at, count, flags, _ = struct.unpack("<QQQQ", f.read(32))
            pos += sector
            if flags & 4 or not count:            # a discard, or a flush alone: no data
                continue
            f.seek(pos)
            out.append((at * sector, f.read(count * sector)))
            pos += count * sector
    return out


def build_disk(path, writes, cut):
    """The disk after the first `cut` bytes of `writes`."""
    with open(path, "wb") as f:
        f.truncate(DISK_SIZE)
        for at, data in writes:
            f.seek(at)
            f.write(data[:cut])
            cut -= len(data)
            if cut <= 0:
                break


def inspect(work, name, disk):
    log = work / f"{name}.log"
    p = subprocess.run(command("inspect verify exit", ["-drive", f"file={disk},format=raw,if=ide,index=0"], log),
                       timeout=300, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    text = log.read_text(errors="replace")
    m = re.search(r"verify rc=(-?\d+): (\d+) epochs replayed, (\d+) diverged", text)
    span = re.search(r"recording of epochs (\d+)\.\.(\d+)", text)
    good = p.returncode == 1 and m and m[1] == "0" and int(m[2]) > 0 and m[3] == "0" and "dropped" not in text
    return good, (int(m[2]) if m else 0), (span and int(span[2])), text


def main():
    rng = random.Random(int(os.environ.get("TORN_SEED", "281")))
    ncuts = int(os.environ.get("TORN_CUTS", "16"))
    fail = 0
    with tempfile.TemporaryDirectory(prefix="torn-") as d:
        work = pathlib.Path(d)

        # Record, logging the writes. Six keyframes retained: the ring wraps.
        disk, wlog = work / "disk.img", work / "writes.log"
        for f, n in ((disk, DISK_SIZE), (wlog, 0)):
            with open(f, "wb") as h:
                h.truncate(n)
        drive = ["-blockdev", f"driver=blklogwrites,node-name=d0,file.driver=file,file.filename={disk},"
                              f"log.driver=file,log.filename={wlog}",
                 "-device", "ide-hd,drive=d0,bus=ide.0"]
        rec = work / "record.log"
        subprocess.run(command("run=counter keyframes=6 stop_after=14 interval=5 exit", drive, rec), timeout=300,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        writes = read_log(wlog)
        total = sum(len(w) for _, w in writes)
        ends, commits, n = [], [], 0
        for at, data in writes:
            if len(data) == SECTOR and data[504:508] == AB_MAGIC:
                commits.append(n)
            n += len(data)
            ends.append(n)
        # Start once two epochs are complete: before that nothing is recorded.
        closed = [c for c in commits if c > total // 4]
        print(f"recorded {len(writes)} writes, {total} bytes, {len(commits)} superblock commits")
        if len(closed) < 8:
            print(rec.read_text(errors="replace")[-2000:])
            print("FAILED: too few commits recorded")
            return 1
        cuts = []
        for i in range(ncuts):
            if i % 2:
                cuts.append(rng.choice(closed) + rng.randrange(1, SECTOR))
            else:
                cuts.append(rng.randrange(closed[0], total))

        def one(i):
            img = work / f"cut{i}.img"
            build_disk(img, writes, cuts[i])
            r = inspect(work, f"cut{i}", img)
            img.unlink()
            return r

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for i, (good, epochs, newest, text) in enumerate(pool.map(one, range(ncuts))):
                kind = "in a superblock" if i % 2 else "anywhere"
                print(f"[{'ok' if good else 'FAIL'}] cut at byte {cuts[i]} ({kind}): {epochs} epochs replay exactly, "
                      f"newest keyframe {newest}")
                if not good:
                    fail += 1
                    print(text[-1500:])

        # SIGKILL while it records.
        for k, secs in enumerate((1.3, 2.1)):
            img = work / f"kill{k}.img"
            with open(img, "wb") as h:
                h.truncate(DISK_SIZE)
            p = subprocess.Popen(command("run=counter keyframes=6 interval=5",
                                         ["-drive", f"file={img},format=raw,if=ide,index=0"], work / "kill.log"),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(secs if KVM else secs + 2)
            p.send_signal(signal.SIGKILL)
            p.wait()
            good, epochs, newest, text = inspect(work, f"kill{k}", img)
            print(f"[{'ok' if good else 'FAIL'}] SIGKILL while recording: {epochs} epochs replay exactly, "
                  f"newest keyframe {newest}")
            if not good:
                fail += 1
                print(text[-1500:])
    if fail:
        print(f"FAILED: {fail} of the cuts lost the recording")
        return 1
    print("PASSED: every cut left the preceding keyframes mountable and replayable")
    return 0


if __name__ == "__main__":
    if not shutil.which(QEMU):
        sys.exit(f"{QEMU} not found")
    sys.exit(main())
