/* Laplace core: the guest's side of the fuzzing transport (#268), an
 * ivshmem-plain PCI device (1af4:1110) whose BAR2 is the shared region of
 * include/fuzz_proto.h. Polled: no interrupts, no doorbell. */

#ifndef CORE_FUZZSHM_H
#define CORE_FUZZSHM_H

#include <stdint.h>
#include <stdbool.h>
#include "fuzz_proto.h"

/* Boot: find and map the device; announce the driver in the header. */
bool fzshm_init(void);
bool fzshm_present(void);

/* Wait for the host's next run and copy its test case (a fuzz-case.v1 that
 * decodes) into buf. A run that fails its checks is answered with
 * FZ_EXIT_PROTOCOL without running (fuzz_shm_protocol_error), and the wait
 * goes on. Returns the case's length, or -1 when the host asks to stop. The
 * coverage map is cleared for the new run. */
int64_t  fzshm_take(uint8_t* buf, uint32_t cap);

/* The coverage map of the run in progress. */
uint8_t* fzshm_cov(void);

/* The run is over: publish its result (crash may be null) and done_seq. */
void     fzshm_done(uint32_t exit_reason, bool flushed, const fz_crash_t* crash);
/* Facts the header carries for the host. */
void     fzshm_note(uint64_t execs, uint64_t reset_ns, uint64_t pinned_epoch, uint32_t base_checksum);

typedef struct {
    uint64_t runs, protocol_errors;
} fzshm_stats_t;
const fzshm_stats_t* fzshm_stats(void);

#endif /* CORE_FUZZSHM_H */
