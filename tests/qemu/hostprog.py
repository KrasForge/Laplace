"""Seed images with programs of this computer in them: a dynamically linked
binary, its loader, and the libraries ldd lists, at their own paths."""

import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import targets_gate as tg  # noqa: E402

FIXTURES = os.path.join(tg.ROOT, "tests", "fixtures")
OUT = os.path.join(tg.ROOT, "build", "fixtures")


def closure(*binaries):
    """(host path, path inside) of the libraries and loaders they need."""
    adds = {}
    for b in binaries:
        out = subprocess.run(["ldd", b], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
        for m in re.finditer(r"(?:=> )?(/\S+) \(0x", out):
            adds[m[1]] = os.path.realpath(m[1])
    return [(host, inside) for inside, host in sorted(adds.items())]


def cxx(name, *flags):
    """Build tests/fixtures/NAME.cpp for this computer's glibc and libstdc++."""
    os.makedirs(OUT, exist_ok=True)
    out = os.path.join(OUT, name)
    subprocess.run([os.environ.get("CXX", "g++"), "-std=c++17", "-O1", "-g", "-fno-omit-frame-pointer", "-pthread",
                    "-Wl,--build-id=sha1", *flags, "-o", out, os.path.join(FIXTURES, name + ".cpp")], check=True)
    return out


def image(programs, files=()):
    """A seed image: programs as (host path, path inside), with what they need."""
    return tg.seed_image([*programs, *closure(*(p[0] for p in programs)), *files])
