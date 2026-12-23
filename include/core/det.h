/* Laplace core: seeded, deterministic live runs (#283, #288).
 *
 * A normal run records the machine's nondeterminism: when the timer fired,
 * what the clock said, what RDRAND returned. A seeded run has none to record.
 * Everything a program can observe is a function of the boot command line and
 * the seed, so two boots of one seed take the same steps and keyframes, and
 * another seed is another schedule:
 *
 *   preemption  a thread runs for a seeded quantum, counted in retired user
 *               conditional branches, plus a few instructions, so the switch
 *               can fall on any instruction (sched_seed=S). With the branch
 *               counter (#236) most of a quantum runs at full speed and only
 *               its end is single-stepped; without one all of it is, and the
 *               branches are counted by decoding them: same seed, same
 *               schedule either way. sim_seed=S switches at kernel entries
 *               only, which needs no counter and no stepping.
 *   time        a virtual clock: so many nanoseconds an entry and a branch.
 *               When every process waits, it jumps to the next deadline.
 *   entropy     a seeded stream; ASLR draws from it too.
 *   keyframes   by virtual ticks of work done, not by the timer.
 *
 * The run is recorded like any other, and its replay uses none of this: the
 * journal holds the points, times, and bytes. What stays outside the seed:
 * console input and the network card, and a debugger that stops the machine.
 */

#ifndef CORE_DET_H
#define CORE_DET_H

#include <stdint.h>
#include <stdbool.h>
#include "process.h"

#define KS_ID_DET 11

typedef struct {
    bool     on;
    bool     insn;           /* preempt inside user code, not only at entries */
    uint64_t seed;
    uint32_t quantum;        /* the longest quantum, in branches (0: default) */
    bool     nodes;          /* a cluster (core/sim.h): a process runs until it waits, and each node
                              * has its own entropy, so one node's work does not move another's */
} det_config_t;

void det_configure(const det_config_t* c);   /* before clock_init */
void det_init(void);                         /* after kstate_init: its keyframe section */
bool det_on(void);

/* Independent seeded streams, so a draw from one does not move another. */
typedef enum { DET_SCHED = 0, DET_ENTROPY, DET_NET, DET_DISK, DET_STREAMS } det_stream_t;
uint64_t det_rand(det_stream_t s);
void     det_fill(void* buf, uint32_t len);

/* The virtual clock, in nanoseconds (its "TSC" runs at 1 GHz). */
uint64_t det_now(void);
void     det_advance_to(uint64_t ns);        /* the machine idles until then */

/* ---- The machine's hooks, while live and det_on() ---- */

/* A segment starts: counting towards the end of the quantum. True when it must
 * be single-stepped from its first instruction. */
bool det_segment_start(const process_t* p);
/* Between instructions of the segment (a transparent fault or an interrupt was
 * handled): must the rest be single-stepped? */
bool det_near(void);
/* The instruction at `from` ran as a single step. True: the quantum ends here. */
bool det_stepped(process_t* p, uint64_t from);
/* It ended and nothing else wants to run: another one, in the same segment.
 * True when it must be single-stepped from here. */
bool det_renew(void);
/* An entry: accounts the segment's work. True when the quantum is used up. */
bool det_entry(void);

typedef struct {
    uint64_t quanta;         /* quanta that ended inside user code */
    uint64_t steps;          /* single steps taken for them */
    uint64_t overruns;       /* the counter's interrupt came too late: the run is not the seed's */
    uint64_t worst_skid;     /* branches between the overflow and its interrupt */
} det_stats_t;
const det_stats_t* det_stats(void);
/* The counter's overflow interrupt arrived (its skid is measured). */
void det_overflow(void);

/* The state at the end of a recording, for a run that goes on from it. */
void det_seal(void);
void det_unseal(void);

#endif /* CORE_DET_H */
