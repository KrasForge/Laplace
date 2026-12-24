#!/usr/bin/env python3
"""Sessions for one program each, and checks of a repaired one (#265, #266), in QEMU.

  * two of tools/laplace-session run at the same time; tools/laplace-mcp reaches each over its Unix socket;
  * export_replay_receipt agrees with the machine's own answers and with the disk;
  * SIGTERM ends the machine and removes its files within 200 ms (LAPLACE_SLOWER multiplies that, and the
    time a repaired program gets to end);
  * open_program of a server held to a directory records the programs in it;
  * tools/laplace-check fails a program with a race and passes it repaired;
  * it passes a program that tries the network and does without;
  * watch_last_write finds the same write with a branch counter that cannot be relied on (`sabotage=pmu`).

Needs a built tree, gcc and QEMU.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import laplace_mcp_host as host  # noqa: E402
import laplace_session as ls  # noqa: E402

SLOWER = float(os.environ.get("LAPLACE_SLOWER", "1"))
RACE = r"""
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#define ROUNDS 20000
static volatile long balance;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static void *teller(void *arg) {
    (void)arg;
    for (int i = 0; i < ROUNDS; i++) {
        if (LOCKED) pthread_mutex_lock(&lock);
        long seen = balance;
        __asm__ volatile("" : "+r"(seen));             /* two instructions, not one that adds to memory */
        balance = seen + 1;
        if (LOCKED) pthread_mutex_unlock(&lock);
    }
    return 0;
}
int main(void) {
    pthread_t t[2];
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, teller, 0);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    printf("balance %ld of %d\n", balance, 2 * ROUNDS);
    fflush(stdout);
    if (balance != 2 * ROUNDS) abort();
    return 0;
}
"""
OFFLINE = r"""
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>
int main(void) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(80)};
    inet_pton(AF_INET, "10.0.2.2", &to.sin_addr);
    if (connect(socket(AF_INET, SOCK_STREAM, 0), (void *)&to, sizeof(to))) perror("connect");
    return 0;
}
"""
failures = 0


def check(ok, what):
    global failures
    failures += not ok
    print(("  [ok] " if ok else "  [FAIL] ") + what, flush=True)


class Mcp:
    def __init__(self, *options):
        self.p = subprocess.Popen([os.path.join(ROOT, "tools/laplace-mcp"), *options],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.id = 0
        self.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "gate", "version": "1"}})

    def call(self, method, params):
        self.id += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise SystemExit("laplace-mcp ended")
            m = json.loads(line)
            if m.get("id") == self.id:
                return m["result"]

    def tool(self, name, **args):
        r = self.call("tools/call", {"name": name, "arguments": args})
        return r["content"][0]["text"], r.get("isError", False)

    def close(self):
        self.p.stdin.close()
        self.p.wait(20)


def last_write(program, work, append):
    """The answer of a machine started with `append`, and what the machine said about its searches."""
    symbols = subprocess.run(["nm", program], stdout=subprocess.PIPE, text=True, check=True).stdout
    s = ls.Session(program, dir=work, seed=1, append=append)
    try:
        s.stopped(60 * SLOWER)
        link = host.Link(s.mcp, None)
        r = link.ask("tools/call", {"name": "watch_last_write", "arguments": {
            "pid": 1, "addr": int(re.search(r"^([0-9a-f]+) \w balance$", symbols, re.M)[1], 16), "len": 8}})
        return r["result"]["content"][0]["text"], s.text()
    finally:
        s.close()


def main():
    with tempfile.TemporaryDirectory(prefix="ls-") as work:
        built = {"offline": os.path.join(work, "offline")}
        subprocess.run(["gcc", "-O1", "-x", "c", "-", "-o", built["offline"]], input=OFFLINE, text=True, check=True)
        for name, locked in (("racy", 0), ("locked", 1)):
            built[name] = os.path.join(work, name)
            subprocess.run(["gcc", "-O1", "-g", "-pthread", f"-DLOCKED={locked}", "-x", "c", "-", "-o", built[name]],
                           input=RACE, text=True, check=True)
        started = [subprocess.Popen([os.path.join(ROOT, "tools/laplace-session"), "--dir", work, *options],
                                    stdout=subprocess.PIPE, text=True)
                   for options in (["--schedule-seed", "1", "--", built["racy"]],
                                   ["--schedule-seed", "1", "--beside", "noise,noise", "--",
                                    os.path.join(ROOT, "build/user/heisenbug.elf")])]
        try:
            ready = [json.loads(s.stdout.readline()) for s in started]
            check("SIGABRT" in ready[0]["stop"], f"the racy program stopped: {ready[0]['stop']}")
            check("asserted" in ready[1]["stop"], f"the heisenbug stopped: {ready[1]['stop']}")
            check(ready[0]["dir"] != ready[1]["dir"] and all(s.poll() is None for s in started), "both are open at once")
            for r in ready:
                mcp = Mcp("--unix-socket", r["mcp"])
                before, _ = mcp.tool("where")
                text, err = mcp.tool("export_replay_receipt")
                check(not err, "export_replay_receipt answers")
                receipt = json.loads(text)
                after, _ = mcp.tool("where")
                at = dict(re.findall(r"\b(epoch|offset|insn|pid|rip)=(\S+)", before))
                check([str(receipt[k]) for k in ("epoch", "step", "insn", "pid", "rip")]
                      == [at["epoch"], at["offset"], at["insn"], at["pid"], hex(int(at["rip"], 16))]
                      and receipt["stop_reason"] == r["stop"], "the receipt names the position and the stop")
                check(receipt["epochs_diverged"] == 0 and receipt["epochs_checked"] >= 1,
                      f"{receipt['epochs_checked']} epochs, none diverged")
                window, _ = mcp.tool("list_checkpoints")
                newest = host.newest_superblock(os.path.join(r["dir"], "disk.img"))
                check(newest is not None and f"newest={newest[0]}" in window and receipt["disk_superblock_crc"] == newest[1],
                      f"and the superblock of the disk's newest keyframe: {newest}")
                check(before == after, "the machine is where it was")
                again, _ = mcp.tool("export_replay_receipt")
                check(again == text, "a second receipt is the same")
                if r is ready[0]:
                    out, err = mcp.tool("evaluate", expression="balance")
                    check(not err and re.search(r"\d+", out) is not None, f"gdb reads a variable over the Unix socket: {out.strip()[:80]}")
                mcp.close()
            for s, r in zip(started, ready):
                began = time.monotonic()
                s.send_signal(signal.SIGTERM)
                s.wait(20)
                took = time.monotonic() - began
                check(took < 0.2 * SLOWER and not os.path.exists(r["dir"]), f"SIGTERM: all gone after {took * 1000:.0f} ms")
        finally:
            for s in started:
                if s.poll() is None:
                    s.terminate()
                    s.wait(20)
        for name, status in (("racy", 1), ("locked", 0)):
            r = subprocess.run([os.path.join(ROOT, "tools/laplace-check"), "--seeds", "1-3", "--timeout", str(60 * SLOWER),
                                "--dir", work, "--", built[name]],
                               stdout=subprocess.PIPE, text=True)
            receipt = json.loads(r.stdout)
            check(r.returncode == status and receipt["epochs_diverged"] == 0 and receipt["epochs_checked"] >= 1,
                  f"laplace-check, {name}: {receipt['verdict']}, {receipt['runs'][-1]['stop_reason']}")
        # It tries the network, which is not there, and goes on. The replay's machine has a card.
        r = subprocess.run([os.path.join(ROOT, "tools/laplace-check"), "--seeds", "1", "--dir", work, "--", built["offline"]],
                           stdout=subprocess.PIPE, text=True)
        run = json.loads(r.stdout)["runs"][0]
        check(r.returncode == 0 and run["epochs_checked"] >= 1 and "unreachable" in run["output"],
              f"laplace-check, offline: {run['reason'] or 'good'}, {run['stop_reason']}")
        fixed = os.path.join(work, "fixed")              # its variables are where nm says
        subprocess.run(["gcc", "-O1", "-no-pie", "-pthread", "-DLOCKED=0", "-x", "c", "-", "-o", fixed],
                       input=RACE, text=True, check=True)
        right, said = last_write(fixed, work, "nopmu")[0], ""
        for append in ("", "sabotage=pmu"):
            answer, said = last_write(fixed, work, append)
            check("last write at" in answer and answer == right, f"watch_last_write, {append or 'as it is'}: {answer}")
        if "branch counter (#245): a replay" in said:
            check("again without the branch counter" in said, "and it needed a second search")
        os.unlink(fixed)
        mcp = Mcp("--workspace", work)
        text, err = mcp.tool("open_program", path="racy", seeds=[1, 8])
        check(not err and "racy with schedule seed 1: it failed" in text and "SIGABRT" in text, "open_program finds a seed that breaks it")
        frames, err = mcp.tool("inspect_backtrace", locals=True)
        check(not err and "main" in frames, "and gdb sees where it gave up")
        address = re.search(r"0x[0-9a-f]+", mcp.tool("evaluate", expression="&balance")[0])
        hit, err = mcp.tool("watch_last_write", addr=address[0], len=8)
        check(not err and "last write at" in hit, "the last write of the variable is found")
        text, err = mcp.tool("open_program", path="locked", seeds=[1, 2], seconds=int(60 * SLOWER))
        check(not err and "none of 1 to 2 broke it" in text, "the repaired one ends well under both seeds")
        text, err = mcp.tool("open_program", path="../../etc/hostname")
        check(err, "a path outside the workspace is refused")
        mcp.close()
        check(sorted(os.listdir(work)) == ["locked", "offline", "racy"], "nothing is left behind")
    print("session gate:", "FAILED" if failures else "passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
