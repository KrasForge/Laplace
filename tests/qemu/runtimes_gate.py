#!/usr/bin/env python3
"""Language runtimes (#282): C++, Rust, CPython, and the JVM, as this computer
has them (dynamically linked against its glibc), each with threads, waiting,
randomness, clocks, signals, and files in one program (tests/fixtures/).

Each program must run to its end with the right output, and its recording must
replay byte-exact TIMES times in a row (default 100): epochs_diverged=0.

A runtime that is not installed is skipped, and the gate says so.
Usage: tests/qemu/runtimes_gate.py [xsave|cxx|rust|python|java ...]
Environment: TIMES, QEMU, QEMU_ACCEL=kvm.
"""

import concurrent.futures
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostprog as hp  # noqa: E402
import targets_gate as tg  # noqa: E402

TIMES = int(os.environ.get("TIMES", "100"))
FIX = hp.FIXTURES


def cxx():
    if not shutil.which("g++"):
        return None
    return hp.image([(hp.cxx("cxxthreads"), "/bin/w")]), "/bin/w", "512M", \
        "cxx: sum 2001000, caught 'from another thread', epoll 1 data 7, signals 1, all lines back"


def xsave():
    """No runtime, but what one of them stumbles over: see the fixture."""
    out = os.path.join(hp.OUT, "xsave")
    os.makedirs(hp.OUT, exist_ok=True)
    subprocess.run(["musl-gcc", "-O2", "-static", "-o", out, os.path.join(FIX, "xsave.c")], check=True)
    return hp.image([(out, "/bin/w")]), "/bin/w", "512M", "xsave: upper halves in use seen, not in use seen"


def rust():
    if not shutil.which("rustc"):
        return None
    os.makedirs(hp.OUT, exist_ok=True)
    out = os.path.join(hp.OUT, "rustthreads")
    subprocess.run(["rustc", "-O", "-g", "-o", out, os.path.join(FIX, "rustthreads.rs")], check=True)
    return hp.image([(out, "/bin/w")]), "/bin/w", "512M", \
        "rust: total 499000, 40 messages, waited true, panicked true, file true, keys "


def python():
    exe = "/usr/bin/python3"
    if not os.path.exists(exe):
        return None
    # The modules the program imports, found by running it here.
    find = ("import sys, runpy; runpy.run_path(%r); import encodings\n"
            "for m in list(sys.modules.values()):\n"
            "    f = getattr(m, '__file__', None)\n"
            "    if f and f.startswith('/usr/'): print('@@' + f)\n") % os.path.join(FIX, "pythreads.py")
    out = subprocess.run([exe, "-I", "-S", "-c", find], stdout=subprocess.PIPE, text=True, check=True).stdout
    mods = sorted({x[2:] for x in out.splitlines() if x.startswith("@@")})
    sos = [m for m in mods if m.endswith(".so")]
    seed = tg.seed_image([(os.path.realpath(exe), exe), *hp.closure(exe, *sos), *((m, m) for m in mods),
                          (os.path.join(FIX, "pythreads.py"), "/w.py")])
    return seed, f"{exe} -I -S /w.py", "512M", \
        "python: total 448500, asyncio 45, signals 1, slept True, json True, set order "


def java():
    if not shutil.which("jlink") or not shutil.which("javac"):
        return None
    jre = os.path.join(tg.ROOT, "build", "ext", "jre")
    if not os.path.exists(os.path.join(jre, "bin", "java")):
        shutil.rmtree(jre, ignore_errors=True)
        args = ["--add-modules", "java.base", "--strip-debug", "--no-man-pages", "--no-header-files", "--output", jre]
        for more in (["--ignore-modified-runtime"], []):       # a distribution edits its JDK's configuration
            if subprocess.run(["jlink", *more, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                break
        else:
            return None
        # Fedora's includes its system-wide policy, which is not in the image.
        path = os.path.join(jre, "conf", "security", "java.security")
        with open(path) as f:
            lines = [x for x in f if not x.startswith("include ")]
        os.chmod(path, 0o644)
        with open(path, "w") as f:
            f.writelines(lines)
    classes = os.path.join(hp.OUT, "java")
    os.makedirs(classes, exist_ok=True)
    subprocess.run(["javac", "-d", classes, os.path.join(FIX, "JThreads.java")], check=True)
    files = []
    for root, dirs, names in os.walk(jre):
        dirs[:] = [d for d in dirs if d != "legal"]
        files += [os.path.join(root, n) for n in names]
    adds = [(os.path.realpath(f), "/jre" + f[len(jre):]) for f in files]
    adds += [a for a in hp.closure(os.path.join(jre, "bin", "java"), *(f for f in files if f.endswith(".so")))
             if not a[1].startswith(jre)]
    adds += [(os.path.join(classes, n), "/app/" + n) for n in os.listdir(classes)]
    return tg.seed_image(adds), "/jre/bin/java -XX:+UseSerialGC -Xmx64m -Xshare:off -cp /app JThreads", "1024M", \
        "java: sum 19900 19900, random "


def run(name):
    made = GATES[name]()
    if made is None:
        return name, None, ""
    seed, cmd, mem, want = made
    try:
        out = tg.record_and_verify(seed, f'run="{cmd}" verify_times={TIMES}' + (" interval=2" if name == "xsave" else ""), mem)
        if name == "xsave":
            out += "== lost registers\n" + tg.record_and_verify(
                seed, f'run="{cmd}" interval=2 nopmu sabotage=dr6 verify_times={TIMES}', mem)
            out += "== silently lost\n" + tg.record_and_verify(
                seed, f'run="{cmd}" interval=2 nopmu sabotage=drs verify_times={TIMES}', mem)
            out += "== lost in a check\n" + tg.record_and_verify(
                seed, f'run="{cmd}" interval=2 nopmu sabotage=drs-check', mem)
        if name == "python":
            # Many keyframes close together, on a RAM disk that is most of the machine's memory.
            out += "== close keyframes\n" + tg.record_and_verify(seed, f'run="{cmd}" interval=10 keyframes=64', mem)
        return name, want, out
    finally:
        os.unlink(seed)


GATES = {"xsave": xsave, "cxx": cxx, "rust": rust, "python": python, "java": java}


def main():
    names = sys.argv[1:] or list(GATES)
    with concurrent.futures.ThreadPoolExecutor(len(names)) as pool:
        for f in concurrent.futures.as_completed([pool.submit(run, n) for n in names]):
            name, want, out = f.result()
            if want is None:
                print(f"[skip] {name}: not installed here")
                continue
            tg.show(name, out, r"^(xsave|cxx|rust|python|java):|not implemented|selftest: (window|verify|\d+ consecutive)")
            good = tg.check(want in out, f"{name}: the program runs to its end with the expected output")
            m = re.search(r"selftest: (\d+) consecutive replays: (\d+) epochs, epochs_diverged=0\b", out)
            good &= tg.check(m is not None and int(m[1]) == TIMES,
                             f"{name}: {TIMES} replays in a row, epochs_diverged=0")
            if name == "xsave":
                m = re.search(r"== lost registers[\s\S]*?(\d+) consecutive replays: \d+ epochs, epochs_diverged=0\b", out)
                good &= tg.check(m is not None and int(m[1]) == TIMES,
                                 f"xsave: the same with the debug registers lost at every 97th trap: {TIMES} replays")
                m = re.search(r"== silently lost[\s\S]*?(\d+) consecutive replays: \d+ epochs, epochs_diverged=0\b", out)
                good &= tg.check(m is not None and int(m[1]) == TIMES and "replaying that part again" in out,
                                 f"xsave: and with breakpoints passed because of it, which are replayed: {TIMES} replays")
                check = out.partition("== lost in a check")[2]
                good &= tg.check("after a lost breakpoint: again" in check and "selftest: PASSED" in check,
                                 "xsave: a breakpoint lost while the self-test damages a replay does not fail the self-test")
            if name == "python":
                # Up to 64 are kept; a fast computer is done before it has taken as many.
                m = re.search(r"== close keyframes[\s\S]*?window epochs \d+\.\.\d+ \((\d+) keyframes\)"
                              r"[\s\S]*?verify rc=0: (\d+) epochs replayed, 0 diverged", out)
                good &= tg.check(m is not None and int(m[1]) >= 40 and int(m[2]) >= int(m[1]) - 1,
                                 f"python: {m and m[1]} keyframes 10 ms apart in 512 MiB all replay")
            if not good:
                print("\n".join(x[:200] for x in out.splitlines()[-30:]))
    print("FAILED" if tg.FAILS else "PASSED")
    return 1 if tg.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
