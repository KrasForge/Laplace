/* Laplace core: in-RAM fuzzing iterations (#267). The guest ABI is in
 * include/laplace/fuzz.h.
 *
 * Pin. The first fuzz_snapshot() entry takes a keyframe E at that entry and
 * writes it back at once: the only disk writes until something is kept. The
 * kernel-state blob, every process's registers (with x87/SSE/AVX state and
 * FS/GS bases), and the divergence checksums of the whole machine at (E, 0)
 * stay in RAM.
 *
 * Iterate. The machine runs live, recording epoch E into RAM: the journal is
 * written only by a flush. A store to a page of the pinned image takes the
 * keyframe's copy-on-write fault, which keeps a pristine copy of the page and
 * notes it in the iteration's dirty list (bounded: `fuzz_dirty=`).
 *
 * Reset. fuzz_done(FUZZ_OK) stops the machine, and the monitor puts it back:
 * the processes are rebuilt from the blob (process table, regions, files,
 * signals, scheduler), the registers loaded, and the pages mapped from the
 * frames that did not change plus the pristine copies of the ones that did,
 * so nothing is read from the disk. Epoch E's journal starts over.
 *
 * Fail closed. After every reset, each page in the dirty list is hashed from
 * its frame and compared with the pinned image's, and the whole machine's
 * divergence checksums with the pinned ones. A difference halts fuzzing with
 * snapshot_reset_divergence, naming the page (pid, address, frame) or the
 * register bank. `fuzz_audit=N` also hashes every resident page every N
 * resets (KNOWN pages are otherwise taken from the page pool's CRCs).
 *
 * Inputs. Until a host transport supplies test cases (#268), the kernel makes
 * them: test case i is "GET /item/<i> HTTP/1.0" with headers from a
 * deterministic generator.
 */

#ifndef CORE_FUZZ_H
#define CORE_FUZZ_H

#include <stdint.h>
#include <stdbool.h>
#include "process.h"

typedef struct {
    uint64_t iterations;     /* fuzz_iters=: stop after this many (0: no limit) */
    uint64_t timeout_ticks;  /* fuzz_timeout=: ticks per iteration (0: none) */
    uint32_t dirty_max;      /* fuzz_dirty=: pages an iteration may dirty */
    uint64_t sabotage_at;    /* fuzz_sabotage=: omit a dirty page at that reset */
    uint64_t audit_every;    /* fuzz_audit=: hash every resident page every N resets */
    bool     enabled;        /* `fuzz`: pin at fuzz_snapshot (also on with a host transport) */
} fuzz_config_t;

void fuzz_configure(const fuzz_config_t* cfg);

/* The pending entry is the fuzz_snapshot / fuzz_done call (either ABI). */
bool fuzz_entry_is_snapshot(const process_t* p, uint64_t vector);
bool fuzz_entry_is_done(const process_t* p, uint64_t vector);

/* The system calls (live and replay). */
int64_t fuzz_sys_snapshot(process_t* p, uint64_t buf, uint64_t cap, uint64_t cov);
int64_t fuzz_sys_done(process_t* p, uint64_t status);

bool fuzz_pinned(void);
/* fuzz_snapshot pins: `fuzz` on the command line, or a host transport. */
bool fuzz_enabled(void);

/* The running test case's journal overrides (#268), applied while recording:
 * a clock read's value, an entropy read's bytes, a preemption at an entry,
 * a Linux system call failed (journaled, so a replay fails it too). */
uint64_t fuzz_clock_override(uint64_t v);
void     fuzz_entropy_override(void* buf, uint32_t len);
bool     fuzz_preempt_due(const process_t* cur);
bool     fuzz_fault(process_t* p, uint64_t nr, int64_t* ret);
/* Every live kernel entry while fuzzing: countdowns and kernel-entry edges. */
void     fuzz_on_entry(const process_t* p, uint64_t vector);
/* Recording, at an entry (tt_on_live_entry): pin now? */
bool fuzz_wants_pin(void);
/* Called once the keyframe E is taken and written: keep the base in RAM. */
void fuzz_pin(uint64_t epoch);

/* Live, at an entry (stop_at_entry): stop for the monitor? *code: why. */
typedef enum { FUZZ_STOP_RESET = 1, FUZZ_STOP_KEEP, FUZZ_STOP_CRASH, FUZZ_STOP_TIMEOUT, FUZZ_STOP_END } fuzz_stop_t;
bool fuzz_stop_wanted(uint64_t* code);
/* Live timer tick, and whether the iteration ran out of time. */
void fuzz_tick(void);
bool fuzz_timed_out(void);

/* The monitor, after the machine stopped while fuzzing: an iteration that
 * ended (STOP_FUZZ; with a host transport also a fault, a fatal signal, an
 * assertion, or the target exiting) is reset, after its journal is written
 * when it is kept, and true means run on. False when fuzzing is over (the
 * stop text says why), with *halt set when it failed closed. With a host,
 * the result goes to the shared header. */
struct machine_stop;
bool fuzz_after_stop(const struct machine_stop* st, bool* halt);

/* For the journal: the step counter the reset brought back, etc. */
typedef struct {
    uint64_t resets;
    uint64_t kept;
    uint64_t pinned_epoch;
    uint64_t disk_writes_at_pin;
    uint64_t median_ns, p99_ns, max_ns;
    uint64_t dirty_pages;          /* summed over the iterations */
    uint32_t dirty_peak;
} fuzz_stats_t;
const fuzz_stats_t* fuzz_stats(void);
void fuzz_report(const char* why);

/* Bytes written to the recording disk since boot (main.c counts them). */
uint64_t boot_disk_bytes_written(void);

#endif /* CORE_FUZZ_H */
