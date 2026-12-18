/* Laplace: in-RAM fuzzing iterations (#267), the guest's side.
 *
 * A target initializes itself (the warm part: loading config, building
 * tables), then asks for the first test case:
 *
 *     for (;;) {
 *         long n = fuzz_snapshot(buf, sizeof(buf));   // pins the machine here once
 *         run_one(buf, n);
 *         fuzz_done(FUZZ_OK);                         // never returns: reset
 *     }
 *
 * The first fuzz_snapshot() pins the whole machine as it is at that call (a
 * keyframe, written to the disk once). fuzz_done(FUZZ_OK) puts the machine
 * back in RAM, exactly as it was pinned, and the target finds itself
 * returning from fuzz_snapshot() again, with the next test case in buf. No
 * disk sector is written for an iteration that ends with FUZZ_OK.
 *
 * Every test case is a journaled input, so the iteration that crashes (a
 * fault with no handler, fuzz_done(FUZZ_CRASH), or a timeout) is on the disk
 * as the pinned keyframe and that iteration's journal, and replays exactly.
 * fuzz_done(FUZZ_KEEP) writes the iteration's journal too, and goes on.
 *
 * Linux programs: syscall(LP_NR_FUZZ_SNAPSHOT, buf, cap) and
 * syscall(LP_NR_FUZZ_DONE, status) (numbers Linux does not use, so the same
 * binary gets -ENOSYS on Linux). Laplace programs: int 0x80 with
 * SYS_FUZZ_SNAPSHOT / SYS_FUZZ_DONE.
 */

#ifndef LAPLACE_FUZZ_H
#define LAPLACE_FUZZ_H

#define LP_NR_FUZZ_SNAPSHOT 0x1F00
#define LP_NR_FUZZ_DONE     0x1F01
#ifndef SYS_FUZZ_SNAPSHOT
#define SYS_FUZZ_SNAPSHOT   7
#define SYS_FUZZ_DONE       8
#endif

#define FUZZ_OK    0   /* nothing found: reset */
#define FUZZ_CRASH 1   /* the target found a bug: keep the recording, stop */
#define FUZZ_KEEP  2   /* worth keeping (new coverage): write it, reset */

#define FUZZ_INPUT_MAX 65536   /* the largest test case */

#endif /* LAPLACE_FUZZ_H */
