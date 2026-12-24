/* Laplace core: what the CPU's performance counters offer (#236).
 *
 * At boot: Intel's architectural performance monitoring (CPUID leaf 0xA), or
 * AMD's core performance counters (CPUID 0x80000001 ECX.PerfCtrExtCore, else
 * the four legacy ones), then a functional probe: a counter programmed for
 * retired (conditional) branches must count a known loop exactly, twice
 * alike. The boot log says what was found. QEMU's TCG and KVM without a
 * virtual PMU (GitHub-hosted runners) have none; preemption points (#245) do
 * not need one.
 */

#ifndef CORE_PMU_H
#define CORE_PMU_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    bool     present;            /* performance counters answer */
    uint32_t version, counters, width;
    bool     exact_branches;     /* a retired-branch count is exact and repeatable */
    bool     conditional_only;   /* ... of conditional branches only (what rr counts) */
} pmu_info_t;

void pmu_init(void);
const pmu_info_t* pmu_info(void);

/* The hypervisor's CPUID vendor ("" on bare metal), and whether it is QEMU's
 * TCG emulator, which applies RF to a whole translated block (#255). */
const char* pmu_hypervisor(void);

/* Segment counting for preemption points (#245). With an exact counter (and
 * unless `nopmu` is on the command line), every user segment counts its
 * retired branches in user mode: a recording keeps the count at a preemption
 * point, a replay lets most of them pass with the point's breakpoint
 * disarmed. pmu_use(true) turns it on where the probe allows. */
void pmu_use(bool on);
bool pmu_counting(void);
/* `sabotage=pmu`: the branch counter misses one at each hit of a watchpoint. */
void pmu_sabotage(void);
void pmu_watch_hit(void);
/* A segment starts: count from zero; with `defer` > 0, an overflow NMI after
 * that many branches. */
void pmu_segment_start(uint64_t defer);
/* A segment starts with the counter as it runs: an overflow asked for before
 * still comes where it would have (it counts user code only). */
void pmu_segment_continue(void);
/* The same segment goes on: its count stays, and the overflow comes after
 * `defer` more (0: none). */
void pmu_segment_rearm(uint64_t defer);
/* Branches since the segment started; false when not counting. */
bool pmu_segment_count(uint64_t* n);
/* In the NMI handler: was it the deferred overflow? It stops interrupting. */
bool pmu_take_overflow(void);

/* A second counter, of retired user instructions, for positions inside a
 * segment (#284): a replay runs at full speed to shortly before the
 * instruction it wants, and single-steps from there. Started where a segment
 * starts or goes on; `defer` as above. False: no such counter. */
bool pmu_insn_available(void);
bool pmu_insn_start(uint64_t defer);
bool pmu_insn_count(uint64_t* n);
bool pmu_insn_take_overflow(void);
void pmu_insn_stop(void);

#endif /* CORE_PMU_H */
