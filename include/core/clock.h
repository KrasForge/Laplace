/* Laplace core: the clocks programs read (#238).
 *
 * Every time a program sees is derived from a journaled time stamp counter
 * read (ktime_read) and a clock base: the TSC frequency, the TSC value at the
 * base, and the wall-clock time at the base. The base is measured at boot (PIT
 * calibration, CMOS RTC) and is part of every keyframe's kernel state, so a
 * replay, even after a reboot on another machine, computes the same times the
 * recording saw.
 */

#ifndef CORE_CLOCK_H
#define CORE_CLOCK_H

#include <stdint.h>
#include <stdbool.h>
#include "process.h"

typedef struct {
    uint64_t tsc_hz;
    uint64_t tsc0;
    uint64_t ns0;           /* monotonic nanoseconds at tsc0 */
    uint64_t wall0_ns;      /* Unix time at monotonic 0, in nanoseconds */
} clock_base_t;

/* Calibrate the TSC against the PIT and read the RTC. */
void clock_init(void);
const clock_base_t* clock_base(void);
void clock_set_base(const clock_base_t* b);   /* keyframe restore */
/* Continue live on this machine from a restored base: keep its monotonic
 * time and wall clock, re-anchored to this boot's TSC at `now_ns`. */
void clock_reanchor(uint64_t now_ns);
/* Monotonic nanoseconds now, without journaling (keyframe bookkeeping only). */
uint64_t clock_now_unrecorded(void);
/* Real nanoseconds on this host, for measurements only. */
uint64_t clock_host_ns(void);

/* The time stamp counter every clock is derived from, live. User RDTSC, RDTSCP,
 * and CPUID trap (#241), which takes thousands of cycles where the CPU takes
 * tens, system calls are recorded, and programs measure both to find a
 * debugger. While a program that reads the counter runs on, the counter passes
 * over the kernel's work, over interrupts, and over the recorder's page faults,
 * and a short run of code with no loop in it shows no more than such a run
 * takes (clock.c). Programs also wait by reading the counter in a loop: after
 * 65536 entries in a row they get the time they are owed every 4096, in one
 * step, as after a preemption.
 *
 * Recording only: clock_enter when p enters the kernel (entered: the CPU's
 * counter at the trap), clock_leave when it runs on. A trap that is not a kernel
 * entry is an interruption; waiting, and running another process, a break. */
typedef enum { CLOCK_READ = 0, CLOCK_CPUID, CLOCK_CALL } clock_entry_t;
uint64_t clock_tsc(void);
void     clock_enter(const process_t* p, uint64_t entered, clock_entry_t what);
void     clock_leave(const process_t* p, clock_entry_t what);
void     clock_interrupted(uint64_t entered);
void     clock_break(void);
/* What a program gets: from RDTSC, and from a clock in a system call. */
uint64_t clock_read_emulated(void);
uint64_t clock_read(void);

/* Monotonic nanoseconds for a TSC value. */
uint64_t clock_tsc_to_ns(uint64_t tsc);

/* The journaled clocks: one ktime_read() each. */
uint64_t clock_monotonic_ns(void);
uint64_t clock_realtime_ns(void);

#endif /* CORE_CLOCK_H */
