/* Laplace core: the clocks programs read (#238). See include/core/clock.h. */

#include "core/clock.h"
#include "core/cpu.h"
#include "time_record.h"
#include "core/proc.h"
#include "core/mm.h"
#include "core/det.h"
#include "insn.h"

static clock_base_t g_base;

/* ---- The machine's time stamp counter ----
 *
 * The CPU's, less what recording adds between two entries of one process. Every
 * clock reads it, so what is hidden from one is hidden from all.
 *
 * A chain starts when a program reads the counter or runs CPUID, and goes on
 * through its next ones and its system calls until it waits or another process
 * runs. Along a chain the counter passes over what the kernel does, and shows
 * the program's own code: as measured, less the trap, or when that code is a
 * short run with no loop, at most what such a run takes. Measuring alone would
 * show everything that happens to land there: a host interrupt, a TLB miss
 * after the trap, QEMU translating the code. */

#define READ_CYCLES       24          /* what back-to-back reads show on a CPU */
#define CPUID_CYCLES      90
#define CALL_CYCLES       180         /* a short system call */
#define STACK_WORDS       48
#define TRAP_CYCLES_MAX   6000        /* the most a trap in and out is taken to cost */
#define LOOP_CYCLES_MAX   300000      /* around a loop: more than this was something else */
#define WAITING           65536       /* a longer chain is a program waiting, */
#define CATCH_UP          4096        /*   which gets its time every so many entries, as if preempted */

void* memset(void* dst, int c, size_t n);

static uint64_t g_hidden;             /* cycles taken out so far */
static uint64_t g_owed;               /* of them, those to give back */
/* The least seen from one entry's end to the next, by what that was. */
static uint64_t g_trap[3] = { TRAP_CYCLES_MAX, TRAP_CYCLES_MAX, TRAP_CYCLES_MAX };
static uint64_t g_at;                 /* the counter at the entry in progress */
static uint64_t g_last;               /* and where the last one left it */
static uint64_t g_top;                /* the latest reading given out */
static uint32_t g_pid;                /* whose chain; 0: none */
static uint32_t g_run;                /* its length */
static bool     g_in_call;
/* Where the program went on, and its stack there (return addresses). */
static uint64_t g_rip, g_rsp, g_rbp, g_stack[STACK_WORDS];

/* A seeded run's is virtual (#283). */
uint64_t clock_tsc(void) { return det_on() ? det_now() : rdtsc() - g_hidden; }

/* Make the counter read `to` when the CPU's reads `cpu`; never less hidden. */
static void set_counter(uint64_t cpu, uint64_t to) {
    if (to < g_top) to = g_top;
    uint64_t hide = cpu - to;
    if ((int64_t)(hide - g_hidden) <= 0) return;
    if (g_run >= WAITING) g_owed += hide - g_hidden;
    g_hidden = hide;
}

/* ---- Runs ---- */

#define RUN_MAX 256

static bool fetch(const process_t* p, uint64_t rip, insn_t* in) {
    uint8_t b[INSN_MAX];
    uint32_t n = INSN_MAX;
    if (!uaccess_read(p->address_space, rip, b, n)) {
        n = (uint32_t)(PAGE_SIZE - (rip & 0xFFF));
        if (n >= INSN_MAX || !uaccess_read(p->address_space, rip, b, n)) return false;
    }
    return insn_decode(b, n, in);
}

/* The most instructions from `rip` to `to` (0: to a return), if everything on
 * the way is direct and nothing repeats; else 0. Code is read in order, so a
 * branch forward only makes it fewer. `outer`: the program's own frame, whose
 * returns go through g_stack, and whose one branch back may lead to `to`: that
 * is a loop around a reading. *maybe is set when the program could also have
 * gone another way, and been anywhere. */
static uint32_t run_length(const process_t* p, uint64_t rip, uint64_t to, bool outer, uint32_t depth, bool* maybe) {
    int64_t sp = 0;
    uint64_t beyond = 0;                                     /* the furthest branch target */
    uint32_t back = 0;                                       /* a return on the way, if the rest is unclear */
    for (uint32_t n = 0; n < RUN_MAX;) {
        if (rip == to) return beyond > to ? 0 : n + 1;       /* every path meets it, or none is sure to */
        insn_t in;
        if (!fetch(p, rip, &in)) break;
        uint64_t next = rip + in.len, target = next + (uint64_t)in.rel;
        n++;
        switch (in.kind) {
        case INSN_PLAIN: break;
        case INSN_CPUID:
            if (cpu_cpuid_faulting()) goto unclear;             /* it would have been an entry */
            n += CPUID_CYCLES - READ_CYCLES;
            break;
        case INSN_PUSH: sp -= 8; break;
        case INSN_POP: sp += 8; break;
        case INSN_SP: sp += in.rel; break;
        case INSN_LEAVE: sp = (int64_t)(g_rbp - g_rsp) + 8; break;
        case INSN_JCC:
        case INSN_JMP:
            if (target <= rip) {
                uint32_t k = outer && beyond <= next ? run_length(p, target, to, false, 3, maybe) : 0;
                if (k && in.kind == INSN_JCC) *maybe = true;
                if (k) return n + k;
                goto unclear;
            }
            if (in.kind == INSN_JMP && beyond <= next) next = target;
            else if (target > beyond) beyond = target;       /* some path comes by the code between */
            break;
        case INSN_CALL: {
            if (depth >= 3) goto unclear;
            uint32_t k = to ? run_length(p, target, to, false, depth + 1, maybe) : 0;
            if (k) return beyond > next ? 0 : n + k;         /* the reading is in the function */
            k = run_length(p, target, 0, false, depth + 1, maybe);
            if (!k) goto unclear;
            n += k;
            break;
        }
        case INSN_RET:
            if (!outer) {
                if (to) return 0;
                if (beyond <= rip) return n;
                back = n;                                    /* one path's end; the rest follows */
                break;
            }
            if (sp < 0 || sp >= (int64_t)sizeof(g_stack) || (sp & 7)) return 0;
            if (beyond > rip) *maybe = true;                 /* the other may be a failed check, say */
            next = g_stack[sp / 8];
            sp += 8;
            beyond = 0;
            break;
        default: goto unclear;
        }
        rip = next;
    }
unclear:
    if (back) *maybe = true;
    return back;
}

/* Programs time the same few runs over and over. */
static uint32_t run_cached(const process_t* p, uint64_t to, bool* maybe) {
    static struct { uint64_t from, to, ret; uint32_t pid, n; bool maybe; } cache[64];
    uint32_t k = (uint32_t)(g_rip * 31 + to) * 2654435761u >> 26;
    if (cache[k].from != g_rip || cache[k].to != to || cache[k].pid != g_pid || cache[k].ret != g_stack[0]) {
        cache[k].maybe = false;
        cache[k].n = run_length(p, g_rip, to, true, 0, &cache[k].maybe);
        cache[k].from = g_rip;
        cache[k].to = to;
        cache[k].ret = g_stack[0];
        cache[k].pid = g_pid;
    }
    *maybe = cache[k].maybe;
    return cache[k].n;
}

/* ---- Entries ---- */

void clock_enter(const process_t* p, uint64_t entered, clock_entry_t what) {
    if (det_on()) return;
    g_in_call = what == CLOCK_CALL;
    if (g_pid == (uint32_t)p->pid) {
        uint64_t at = entered - g_hidden;
        uint64_t gap = (int64_t)(at - g_last) > 0 ? at - g_last : 0;
        if (gap < g_trap[what]) g_trap[what] = gap;
        uint64_t shown = gap - g_trap[what] + READ_CYCLES;
        bool maybe;
        uint32_t n = run_cached(p, p->context.rip - (what == CLOCK_CALL ? 2 : 0), &maybe);
        /* About a cycle each, and a CPU's unevenness. */
        uint64_t most = READ_CYCLES - 2 + n + ((entered * 0x9E3779B97F4A7C15ULL) >> 61) % 5;
        if (n && shown > most && (!maybe || shown < LOOP_CYCLES_MAX)) shown = most;
        set_counter(entered, g_last + shown);
        if (++g_run >= WAITING && g_run % CATCH_UP == 0) {
            g_hidden -= g_owed;
            g_owed = 0;
        }
    }
    g_at = entered - g_hidden;
    if (g_at < g_top) g_at = g_top;
}

uint64_t clock_read_emulated(void) { return det_on() ? det_now() : (g_top = g_at); }

/* A clock read by the kernel for a system call: along a chain it stands where
 * the call began, and a little. */
uint64_t clock_read(void) {
    if (det_on()) return det_now();
    uint64_t t = g_in_call && g_pid ? g_at + CALL_CYCLES / 2 : clock_tsc();
    if (t < g_top) t = g_top;
    return g_top = t;
}

void clock_leave(const process_t* p, clock_entry_t what) {
    if (det_on()) return;
    if (what == CLOCK_CALL && g_pid != (uint32_t)p->pid) {
        g_in_call = false;
        return;                                              /* calls do not start a chain */
    }
    if (!g_pid) g_run = 0;
    g_pid = (uint32_t)p->pid;
    g_in_call = false;
    g_rip = p->context.rip;
    g_rsp = p->context.rsp;
    g_rbp = p->context.rbp;
    if (!uaccess_read(p->address_space, g_rsp, g_stack, sizeof(g_stack))) {
        uint64_t n = (PAGE_SIZE - (g_rsp & 0xFFF)) & ~7ULL;      /* near the stack's top */
        memset(g_stack, 0, sizeof(g_stack));
        if (n < sizeof(g_stack)) uaccess_read(p->address_space, g_rsp, g_stack, n);
    }
    uint64_t out = rdtsc();
    uint64_t cost = what == CLOCK_READ ? 0 : what == CLOCK_CPUID ? CPUID_CYCLES - READ_CYCLES : CALL_CYCLES;
    uint64_t real = out - g_hidden - g_at;
    /* A call that moves much takes longer, if not as long as it did here. */
    if (what == CLOCK_CALL && real / 256 > cost) cost = real / 256;
    set_counter(out, g_at + cost);
    g_last = out - g_hidden;
}

void clock_interrupted(uint64_t entered) {
    if (!g_pid || det_on()) return;
    uint64_t at = entered - g_hidden, trap = g_trap[0] < TRAP_CYCLES_MAX ? g_trap[0] : 0;
    at = (int64_t)(at - g_last - trap) > 0 ? at - trap : g_last;
    set_counter(rdtsc(), at);
}

void clock_break(void) {
    g_pid = 0;
    g_in_call = false;
    g_run = 0;
}

/* ---- TSC frequency: count TSC ticks over 50 ms of PIT channel 2 ---- */

static uint64_t calibrate_tsc(void) {
    const uint32_t pit_hz = 1193182;
    const uint32_t count = pit_hz / 20;            /* 50 ms */
    uint8_t gate = inb(0x61);
    outb(0x61, (uint8_t)((gate & ~0x02) | 0x01));  /* speaker off, gate on */
    outb(0x43, 0xB0);                              /* channel 2, lo/hi, mode 0 */
    outb(0x42, (uint8_t)(count & 0xFF));
    outb(0x42, (uint8_t)(count >> 8));
    uint64_t t0 = rdtsc();
    while (!(inb(0x61) & 0x20)) { }               /* OUT2 goes high at terminal count */
    uint64_t t1 = rdtsc();
    outb(0x61, gate);
    uint64_t hz = (t1 - t0) * 20;
    return hz ? hz : 1000000000ULL;
}

/* ---- Wall clock: the CMOS real-time clock ---- */

static uint8_t cmos(uint8_t reg) {
    outb(0x70, reg);
    return inb(0x71);
}

static uint64_t days_from_civil(int64_t y, uint32_t m, uint32_t d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    uint64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (uint64_t)(era * 146097 + (int64_t)doe - 719468);
}

static uint64_t read_rtc_ns(void) {
    while (cmos(0x0A) & 0x80) { }                 /* update in progress */
    uint8_t sec = cmos(0x00), min = cmos(0x02), hour = cmos(0x04);
    uint8_t day = cmos(0x07), mon = cmos(0x08), year = cmos(0x09);
    uint8_t regb = cmos(0x0B);
    if (!(regb & 0x04)) {                          /* BCD */
        #define BCD(v) (uint8_t)(((v) & 0x0F) + ((v) >> 4) * 10)
        sec = BCD(sec); min = BCD(min); day = BCD(day); mon = BCD(mon); year = BCD(year);
        hour = (uint8_t)(BCD(hour & 0x7F) | (hour & 0x80));
        #undef BCD
    }
    if (!(regb & 0x02) && (hour & 0x80)) hour = (uint8_t)(((hour & 0x7F) + 12) % 24);
    uint64_t days = days_from_civil(2000 + year, mon, day);
    uint64_t secs = days * 86400 + hour * 3600ULL + min * 60ULL + sec;
    return secs * 1000000000ULL;
}

#define DET_HZ   1000000000ULL              /* the virtual counter counts nanoseconds */
#define DET_WALL 1767225600000000000ULL     /* and its run starts on 2026-01-01 */

static uint64_t g_host_hz;

/* Real time, whatever the machine's clock shows: for measurements. */
uint64_t clock_host_ns(void) {
    uint64_t t = rdtsc();
    return t / g_host_hz * 1000000000ULL + t % g_host_hz * 1000000000ULL / g_host_hz;
}

void clock_init(void) {
    g_host_hz = calibrate_tsc();
    if (det_on()) {
        g_base = (clock_base_t){ DET_HZ, 0, 0, DET_WALL };
        return;
    }
    g_base.tsc_hz = g_host_hz;
    g_base.wall0_ns = read_rtc_ns();
    g_base.tsc0 = clock_tsc();
    g_base.ns0 = 0;
}

const clock_base_t* clock_base(void) { return &g_base; }
void clock_set_base(const clock_base_t* b) { if (b->tsc_hz) g_base = *b; }

void clock_reanchor(uint64_t now_ns) {
    g_base.tsc_hz = det_on() ? DET_HZ : calibrate_tsc();
    g_base.tsc0 = clock_tsc();
    g_base.ns0 = now_ns;
}

uint64_t clock_tsc_to_ns(uint64_t tsc) {
    uint64_t d = tsc >= g_base.tsc0 ? tsc - g_base.tsc0 : 0;
    return g_base.ns0 + (d / g_base.tsc_hz) * 1000000000ULL +
           ((d % g_base.tsc_hz) * 1000000000ULL) / g_base.tsc_hz;
}

uint64_t clock_now_unrecorded(void) { return clock_tsc_to_ns(clock_tsc()); }

uint64_t clock_monotonic_ns(void) { return clock_tsc_to_ns(ktime_read()); }
uint64_t clock_realtime_ns(void) { return g_base.wall0_ns + clock_tsc_to_ns(ktime_read()); }
