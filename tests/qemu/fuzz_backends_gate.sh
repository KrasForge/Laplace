#!/usr/bin/env bash
# In-QEMU gate for the external fuzzer backends (#270).
#
#  1. Stock afl-fuzz (AFL++) runs 500+ test cases against a record parser
#     inside Laplace (user/linux/fuzztlv.c) through tools/laplace-afl-proxy,
#     and finds its planted overflow. Each crash's disk image goes to
#     raw_crashes/; tools/laplace-triage replays it on a cold boot before it
#     is promoted to verified_crashes/.
#  2. tools/laplace-libafl (a custom LibAFL executor over the same transport,
#     with a structured mutator over fuzz-case.v1) finds the race in
#     user/linux/fuzzrace.c, which takes payload bytes and a preemption
#     together, and saves a verified fuzz-case.v1 + disk.img bundle.
set -uo pipefail
cd "$(dirname "$0")/../.."

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail=0
check() {  # check <condition-status> <description>
    if [ "$1" -eq 0 ]; then echo "[ok] $2"; else echo "[FAIL] $2"; fail=1; fi
}

make -s >/dev/null && make -s afl-proxy >/dev/null || { echo "FAILED: build"; exit 1; }
command -v afl-fuzz >/dev/null || { echo "FAILED: afl-fuzz not found (apt-get install afl++)"; exit 1; }

echo "==> 1. AFL++ through laplace-afl-proxy"
export AFL_SKIP_BIN_CHECK=1 AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
       AFL_NO_AFFINITY=1 AFL_FORKSRV_INIT_TMOUT=300000
timeout 1800 afl-fuzz -i tests/qemu/seeds/fuzztlv -o "$WORK/afl" -t 30000 -E "${AFL_EXECS:-3000}" -V 900 \
    -- build/laplace-afl-proxy --run musl_fuzztlv --out "$WORK/afl-crashes" > "$WORK/afl.log" 2>&1
stats="$WORK/afl/default/fuzzer_stats"
execs=$(sed -nE 's/^execs_done +: ([0-9]+)/\1/p' "$stats" 2>/dev/null)
crashes=$(sed -nE 's/^saved_crashes +: ([0-9]+)/\1/p' "$stats" 2>/dev/null)
rate=$(sed -nE 's/^execs_per_sec +: (.*)/\1/p' "$stats" 2>/dev/null)
echo "  afl-fuzz: ${execs:-0} execs (${rate:-?}/s), ${crashes:-0} saved crashes"
[ "${execs:-0}" -ge 500 ]; check $? "afl-fuzz ran 500+ test cases inside Laplace"
[ "${crashes:-0}" -ge 1 ]; check $? "... and found the planted crash"
ls "$WORK/afl-crashes/raw_crashes" 2>/dev/null | sed 's/^/  raw: /' | head -3
triage=$(tools/laplace-triage "$WORK/afl-crashes"); rc=$?
echo "$triage" | head -3 | sed 's/^/  /'
[ $rc -eq 0 ] && echo "$triage" | grep -q '"status": "verified", "epochs": [1-9][0-9]*, "epochs_diverged": 0'
check $? "laplace-triage replays a crash cold and promotes it to verified_crashes/"
[ -z "$(ls -A "$WORK/afl-crashes/raw_crashes")" ]; check $? "nothing stays unverified in raw_crashes/"

echo "==> 2. LibAFL: a custom executor and a structured mutator"
(cd tools/laplace-libafl && cargo build --release -q) || { echo "[FAIL] cargo build"; exit 1; }
timeout 1800 tools/laplace-libafl/target/release/laplace-libafl --run musl_fuzzrace --out "$WORK/libafl" \
    --time 900 --stop-on-crash > "$WORK/libafl.log" 2>&1; rc=$?
grep -E "^laplace-libafl: (machine|.*rounds|.*->|[0-9]+ verified)" "$WORK/libafl.log" | sed 's/^/  /' | head -6
check $rc "laplace-libafl finds the race and verifies it"
b=$(ls -d "$WORK"/libafl/verified_crashes/* 2>/dev/null | head -1)
[ -n "$b" ] && [ -f "$b/case.fc1" ] && [ -f "$b/disk.img" ] && grep -q '"status": "verified"' "$b/replay_receipt.json"
check $? "a verified fuzz-case.v1 + disk.img bundle is saved"
[ -n "$b" ] && grep -q 'preempt: \[[0-9]' "$b/meta.json" && grep -qv 'payload: \[\]' "$b/meta.json"
check $? "the case that found it carries both payload bytes and a preemption"
[ -n "$b" ] && sed 's/^/  /' "$b/meta.json"

if [ $fail -ne 0 ]; then echo "FAILED"; exit 1; fi
echo "PASSED: AFL++ and LibAFL fuzz targets inside Laplace, and their crashes are promoted only after a cold-boot replay"
