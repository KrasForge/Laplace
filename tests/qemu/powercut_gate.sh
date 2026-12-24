#!/usr/bin/env bash
# In-QEMU gate for crash-consistency fuzzing (#271).
#
# The fixture: a ledger on the machine's filesystem (user/linux/fsledger.c),
# which reaches the disk inside keyframes, so it is as durable as the
# recording store's commit protocol. tools/laplace-powercut records the
# store's write and flush stream through an NBD server, cuts the power at
# mutated points (unflushed writes kept, lost, reordered, or torn), boots the
# recovery from each image, and runs `musl_fsledger check` in it.
#
#  1. The planted durability bug (sabotage=noflush: no barrier before a
#     commit record, as an omitted fsync before a metadata flip) is caught: a
#     crash-consistency.v1 bundle is saved, and its standalone image shows the
#     corruption again on a cold boot.
#  2. The barriered store survives 100 mutated power cuts with no violation.
set -uo pipefail
cd "$(dirname "$0")/../.."

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail=0
check() { if [ "$1" -eq 0 ]; then echo "[ok] $2"; else echo "[FAIL] $2"; fail=1; fi; }

make -s >/dev/null || { echo "FAILED: build"; exit 1; }
PC=tools/laplace-powercut
CHECK="musl_fsledger check"
JOBS=${POWERCUT_JOBS:-$(nproc)}

echo "==> 1. the planted bug: no barrier before the commit record"
$PC record --run musl_fsledger --out "$WORK/bad.trace" --keyframes 8 --interval 20 --append sabotage=noflush
$PC fuzz --trace "$WORK/bad.trace" --check "$CHECK" --cuts "${BAD_CUTS:-80}" --out "$WORK/bad" --seed 271 \
    --jobs "$JOBS" > "$WORK/bad.log"; rc=$?
grep -E "violation|power cuts" "$WORK/bad.log" | head -4 | sed 's/^/  /'
[ $rc -eq 1 ]; check $? "the omitted barrier is caught (crash_consistency_violation)"
b=$(ls -d "$WORK"/bad/violation-* 2>/dev/null | head -1)
[ -n "$b" ] && [ -f "$b/image.img" ] && [ -f "$b/pre-cut.trace" ] && grep -q '"format": "crash-consistency.v1"' "$b/bundle.json" \
    && grep -q '"cut_write_index": [0-9]' "$b/bundle.json"
check $? "a crash-consistency.v1 bundle: the cut write index, the pre-cut journal, the failing image"
if [ -n "$b" ]; then
    out=$($PC boot "$b/image.img" --check "$CHECK"); rc=$?
    echo "$out" | grep -E "fsledger|violation|restore" | sed 's/^/  /'
    [ $rc -eq 1 ]; check $? "the standalone image reproduces the corruption on a cold boot"
fi

echo "==> 2. the barriered store: 100 mutated power cuts"
$PC record --run musl_fsledger --out "$WORK/good.trace" --keyframes 8 --interval 20
grep -q '"flushes": [1-9]' "$WORK/good.trace.json"; check $? "the store issues FLUSH CACHE barriers"
$PC fuzz --trace "$WORK/good.trace" --check "$CHECK" --cuts 100 --out "$WORK/good" --seed 271 \
    --jobs "$JOBS" > "$WORK/good.log"; rc=$?
tail -1 "$WORK/good.log" | sed 's/^/  /'
grep -E "violation" "$WORK/good.log" | head -3 | sed 's/^/  /'
[ $rc -eq 0 ] && grep -q "100 power cuts, 0 crash-consistency violations" "$WORK/good.log"
check $? "no violation in 100 power cuts (no false positives)"

if [ $fail -ne 0 ]; then echo "FAILED"; exit 1; fi
echo "PASSED: power cuts at mutated write boundaries: the planted durability bug is caught, the barriered store survives"
