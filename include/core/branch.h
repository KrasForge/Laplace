/* Laplace core: many futures of one simulated cluster (#292).
 *
 * With `explore` and `nodes`, and a host driver's shared memory attached (the
 * fuzzer's, include/fuzz_proto.h), the machine keeps several states in RAM and
 * the host decides which one goes on, with which faults, and how far. A run is
 * a fuzz-case.v1 whose payload is text:
 *
 *   go BASE T\nPLAN     restore BASE, go on under PLAN until virtual time T
 *   keep BASE T\nPLAN   the same, and keep the state at the first kernel entry
 *                       at or after T as a new base
 *   drop BASE\n         forget it (not base 0, the first kernel entry)
 *
 * T is in nanoseconds. PLAN is the whole plan since the machine started
 * (simplan.h), and begins with the lines BASE was kept under: what already
 * happened to BASE stays, and only new lines at the end, for later times, are
 * news to it. So every state has a plan that leads to it from a cold boot, and
 * `nodes` with that plan and seed goes there again, byte for byte.
 *
 * The answer: exit_reason 0, or FZ_EXIT_PROTOCOL for a request that makes no
 * sense; pinned_epoch is the new base; execs is the virtual time where the run
 * stopped, base_checksum whether the plan itself ended there. What the nodes
 * printed is text at FZ_COV_OFF, up to FZ_COV_SIZE - 1 bytes.
 *
 * Nothing is recorded: what is found is run again, alone, to record it.
 */

#ifndef CORE_BRANCH_H
#define CORE_BRANCH_H

#include <stdint.h>
#include <stdbool.h>

#define BRANCH_BASES 1024

void branch_configure(void);
bool branch_on(void);
/* A live entry: a state may have to be kept here. */
void branch_on_entry(void);
/* The machine stopped: answer the host and set up its next run. False: it has
 * no more. */
bool branch_after_stop(void);
/* A line of the nodes' console. */
void branch_line(const char* s, uint32_t n);

#endif /* CORE_BRANCH_H */
