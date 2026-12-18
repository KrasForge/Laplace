#!/usr/bin/env bash
# In-QEMU gate for in-RAM fuzzing iterations (#267).
#
#  1. A warm musl HTTP handler (user/linux/fuzzhttp.c) pins the machine and
#     handles one request per iteration. 1000 iterations reset in RAM with no
#     disk sector written after the pin; the planted crash (iteration 1000)
#     then leaves one durable disk image: the pinned keyframe and the
#     crashing iteration's journal. A cold boot of that image verifies every
#     epoch byte-exact.
#  2. Sabotage: reset 37 leaves one dirty page as the iteration wrote it; that
#     very reset halts with snapshot_reset_divergence naming the frame.
#  3. FUZZ_KEEP: every 250th iteration is written to the disk and fuzzing goes
#     on; the crash after it still verifies.
#  4. Without `fuzz` (and no host transport), fuzz_snapshot returns ENOSYS:
#     a program can carry the calls and still run as itself.
#  Under KVM (QEMU_ACCEL=kvm), the median reset must stay under
#  FUZZ_MAX_MEDIAN_US (default 500).
set -uo pipefail
cd "$(dirname "$0")/../.."

QEMU=${QEMU:-qemu-system-x86_64}
ACCEL=()
[ "${QEMU_ACCEL:-}" = kvm ] && ACCEL=(-enable-kvm -cpu host)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail=0

boot() {   # boot <disk> <append>
    timeout 900 "$QEMU" "${ACCEL[@]}" -m 256M -display none -no-reboot \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -kernel build/laplace.elf -append "$2 exit" \
        -drive "file=$1,format=raw,if=ide,index=0" \
        -serial stdio -serial null -serial null 2>&1 | tr -d '\r'
    return "${PIPESTATUS[0]}"
}

check() {  # check <output> <pattern> <description>
    if echo "$1" | grep -qE "$2"; then echo "[ok] $3"; else echo "[FAIL] $3"; fail=1; fi
}

make -s >/dev/null || { echo "FAILED: build"; exit 1; }

echo "==> 1. 1000 in-RAM resets, then the planted crash"
truncate -s 1G "$WORK/disk.img"
out=$(boot "$WORK/disk.img" "run=musl_fuzzhttp fuzz")
echo "$out" | grep -E "^(fuzz|fuzzhttp|monitor):" | sed 's/^/  /'
check "$out" "fuzz: pinned the machine at keyframe [0-9]+" "the warm machine is pinned at fuzz_snapshot"
check "$out" "fuzz: stopped: 1000 resets, 0 kept, .* 0 disk sectors written since the pin" \
      "1000 iterations reset in RAM with no disk sector written"
check "$out" "monitor: stopped \(fault: pid 1 SIGSEGV .*address 18\)" "the planted crash stops the machine"
if [ "${QEMU_ACCEL:-}" = kvm ]; then
    med=$(echo "$out" | sed -nE 's/^fuzz: stopped: .*median reset ([0-9]+)\.([0-9]+) us.*/\1/p')
    lim=${FUZZ_MAX_MEDIAN_US:-500}
    if [ -n "$med" ] && [ "$med" -lt "$lim" ]; then echo "[ok] median reset ${med} us < ${lim} us under KVM"
    else echo "[FAIL] median reset ${med:-?} us, wanted < ${lim} us under KVM"; fail=1; fi
fi
out=$(boot "$WORK/disk.img" "inspect verify")
echo "$out" | grep -E "^inspect:" | sed 's/^/  /'
check "$out" "inspect: verify rc=0: [0-9]+ epochs replayed, 0 diverged" \
      "a cold boot of the crash's disk image replays it byte-exact"

echo "==> 2. sabotage: one dirty page left unrestored"
truncate -s 1G "$WORK/sab.img"
out=$(boot "$WORK/sab.img" "run=musl_fuzzhttp fuzz fuzz_sabotage=37"); rc=$?
echo "$out" | grep -E "^fuzz:" | sed 's/^/  /'
check "$out" "fuzz: snapshot_reset_divergence after reset 37: physical frame [0-9a-f]+ \(pid 1, page [0-9a-f]+\)" \
      "the reset that missed a page halts, naming the frame"
check "$out" "fuzz: halted: 37 resets" "... at that very reset boundary"
[ "$rc" -eq 3 ] && echo "[ok] QEMU exits with the failure status" || { echo "[FAIL] exit status $rc"; fail=1; }

echo "==> 3. kept iterations are written, and fuzzing goes on"

truncate -s 1G "$WORK/keep.img"
out=$(boot "$WORK/keep.img" "run=\"musl_fuzzhttp keep=250\" fuzz")
echo "$out" | grep -E "^(fuzz|monitor):" | sed 's/^/  /'
check "$out" "fuzz: stopped: [0-9]+ resets, 4 kept" "iterations 0, 250, 500, 750 are kept"
check "$out" "monitor: stopped \(fault: pid 1 SIGSEGV" "fuzzing goes on to the crash"
out=$(boot "$WORK/keep.img" "inspect verify")
check "$out" "inspect: verify rc=0: [0-9]+ epochs replayed, 0 diverged" "the crash still replays byte-exact"

echo "==> 4. not fuzzing: fuzz_snapshot is ENOSYS"
truncate -s 1G "$WORK/off.img"
out=$(boot "$WORK/off.img" "run=musl_fuzzhttp")
check "$out" "fuzzhttp: no in-RAM fuzzing here \(-1\)" "without \`fuzz\`, the program runs as itself"

if [ $fail -ne 0 ]; then echo "FAILED"; exit 1; fi
echo "PASSED: fuzzing iterations reset in RAM, a crash is kept on the disk and replays, a missed page is caught"
