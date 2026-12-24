/* Laplace core: the recorded machine's execution engine (#220, #222, #225).
 * See include/core/machine.h for the step, determinism, and coroutine model. */

#include "core/machine.h"
#include "core/sim.h"
#include "core/pmu.h"
#include "core/tty.h"
#include "core/net.h"
#include "core/e1000.h"
#include "core/files.h"
#include "core/timetravel.h"
#include "core/proc.h"
#include "core/mm.h"
#include "core/cpu.h"
#include "core/console.h"
#include "checkpoint.h"
#include "time_record.h"
#include "entropy_record.h"
#include "laplace/syscalls.h"
#include "core/kjournal.h"
#include "core/linux.h"
#include "core/vm.h"
#include "core/kfpages.h"
#include "core/kio.h"
#include "core/pctl.h"
#include "core/ksig.h"
#include "core/ptrace.h"
#include "core/files.h"
#include "core/clock.h"
#include "core/preempt.h"
#include "insn_access.h"
#include "core/det.h"
#include "core/fuzz.h"
#include "iorec.h"

void* memset(void* dst, int c, size_t n);

#define SCHED_POINTS_MAX 4096

static machine_mode_t  g_mode = MACHINE_LIVE;
static process_t*      g_cur;
static uint64_t        g_epoch;          /* keyframe epoch the current segment belongs to */
static uint64_t        g_step;           /* index of the next (or pending) entry in this epoch */
static uint64_t        g_insn;           /* position inside the segment after entry g_step-1:
                                           * 1 right after the entry was handled, +1 per
                                           * executed instruction (#228) */
static bool            g_at_entry;       /* stopped at an entry (vs. inside a segment) */
static pending_entry_t g_pending;
static machine_stop_t  g_stop;
static bool            g_started;

static uint64_t        g_ticks;
static uint32_t        g_slice;
static bool            g_need_resched;
static volatile bool   g_stop_request;

static sched_record_t  g_sr;
static uint64_t        g_sr_points[SCHED_POINTS_MAX];

/* Replay target. */
static bool     g_has_target;
static uint64_t g_target_step;
static uint64_t g_target_insn;
static uint64_t g_max_step;

/* #228: single-stepping and hardware breakpoints. */
static bool           g_stepping;        /* TF armed on the current segment */
static bool           g_count_insns;
static uint64_t       g_counted;
static uint32_t       g_seg_hits;        /* breakpoint hits in the current segment */
static machine_hit_hook_fn g_hit_hook;
static void*               g_hit_hook_ctx;
static machine_hwbp_t g_hwbp[MACHINE_MAX_HWBP];
static bool           g_hwbp_armed;      /* some slot is set */
static bool           g_hwbp_active;     /* a search or continue wants them on */
static uint64_t       g_dr_enabled;      /* DR6 B0-B3 bits of the slots DR7 enables now */
static int            g_dr_bp[MACHINE_MAX_HWBP];     /* the breakpoint each is for */
static uint64_t       g_dr_addr[MACHINE_MAX_HWBP];   /* and where */

static bool           g_dr_settle;       /* Intel and KVM: an exit follows each access to the registers */

/* #245: the slot of the armed preemption point's breakpoint (-1: none), and
 * single-stepping the whole segment for it (no slot free). */
static int            g_pm_slot = -1;
/* #245 with the branch counter: the armed point's breakpoint waits for the
 * counter's overflow NMI (see include/pmatch.h). */
static volatile bool  g_pm_deferred;
static bool           g_pm_stepping;
static bool           g_det_tf;          /* recording a seeded run: stepping to the quantum's end (#283) */
static bool           g_pm_moved;        /* its breakpoint waits past a string instruction */
/* Stepping over an execution breakpoint: RF for the instruction, and under
 * some QEMUs' TCG (cpu_probe_rf_lingers) a single step right after it (TCG applies RF to a whole
 * translated block, so without the step a breakpoint in a loop would not hit
 * again). Elsewhere RF alone, one trap per hit instead of two (#255). */
static bool           g_stepping_over;
static bool           g_rf_per_block;
static bool           g_rf_over;         /* RF alone was set since the last entry */
static bool           g_step_over;       /* entering: step over the breakpoints at rip */
/* #245: a user breakpoint reported at the instruction where a preemption
 * point then matched is not reported again when that process resumes there. */
static bool           g_bp_reported;
static uint64_t       g_bp_rip;
/* Replay: the program trapped itself (a step its tracer asked for, its own trap
 * flag, int1), and the machine stopped for a debugger before that became the
 * entry it was: it is the next thing to happen. */
static bool           g_owed_trap;
static bool           g_user_tf;         /* the program's own trap flag */
static bool           g_our_tf;          /* the one in the CPU is ours, theirs or not */
static uint64_t       g_step_from;       /* the instruction a single step runs */
static insn_regs_t    g_step_regs;       /*   and the registers before it */
static uint32_t       g_over_pid;
static uint64_t       g_over_rip;

/* Positions from the instruction counter (#284). While it runs, the segment's
 * completed instructions are g_ic_base + its count - g_ic_returns: the IRETQ
 * that returns to user mode retires there, and counts. It is used once it has
 * agreed with IC_TRIAL single steps, each of which is such a return. */
#define IC_MARGIN 2048                   /* where the single steps start: the interrupt comes late */
#define IC_TRIAL  256
static bool           g_ic_on;
static uint64_t       g_ic_base, g_ic_returns;
static uint64_t       g_ic_near;         /* running free until this many are complete; 0: not */
static bool           g_ic_rang;         /* the counter's interrupt came */
static bool           g_ic_trying;
static int            g_ic_trust;        /* 0: not tried yet, 1: exact, -1: not */
static bool           g_ic_off;          /* the caller wants single steps throughout */
static bool           g_ic_late;         /* the last run overshot its target */
static bool           g_ic_measure;
static uint64_t       g_ic_measured;
static uint64_t       g_hit_sig, g_hit_rip;

/* Scans (#226): called at every replayed entry, before the stop checks. */
static machine_entry_hook_fn g_entry_hook;
static void*                 g_entry_hook_ctx;
static machine_entry_hook_fn g_segment_hook;
static void*                 g_segment_hook_ctx;

/* #241: per-instruction hook while single-stepping (leak diagnosis). */
static machine_insn_hook_fn g_insn_hook;
static void*                g_insn_hook_ctx;

/* #241: rolling hash of the registers at every entry of this epoch, journaled
 * every KJ_TRACE_EVERY steps; on replay, the first step whose hash differs. */
static uint64_t g_trace;
static bool     g_trace_bad;
static uint64_t g_trace_bad_step;

/* ---- Accessors ---- */

void machine_init(void) {
    uint32_t r[4];
    cpu_cpuid(0, 0, r);
    g_dr_settle = r[1] == 0x756E6547 && pmu_hypervisor()[0] == 'K' && pmu_hypervisor()[3] == 'K';    /* "Genu"ineIntel */
    g_rf_per_block = cpu_probe_rf_lingers();
    kprintf("boot: breakpoints are stepped over with %s\n",
            g_rf_per_block ? "RF and a single step (RF alone misses hits here, as on QEMU 8's TCG)" : "RF");
    sched_record_init(&g_sr, SCHED_REC_RECORD, g_sr_points, SCHED_POINTS_MAX);
}

machine_mode_t machine_mode(void) { return g_mode; }
void machine_set_mode(machine_mode_t m) {
    g_mode = m;
    sched_record_set_mode(&g_sr, m != MACHINE_LIVE ? SCHED_REC_REPLAY :
                                 machine_norecord() ? SCHED_REC_OFF : SCHED_REC_RECORD);
    ktime_set_mode(m == MACHINE_LIVE ? TIME_REC_RECORD : TIME_REC_REPLAY);
    kentropy_set_mode(m == MACHINE_LIVE ? ENTROPY_REC_RECORD : ENTROPY_REC_REPLAY);
    if (m == MACHINE_LIVE) {
        preempt_disarm();
        g_pm_stepping = false;
    }
}
process_t* machine_current(void) { return g_cur; }
void machine_set_current(process_t* p) { g_cur = p; }
uint64_t machine_epoch(void) { return g_epoch; }
/* Position semantics (#228): at an entry, (step, 0); inside the segment that
 * follows entry s after i instructions, (s, i). */
uint64_t machine_step(void) { return g_at_entry ? g_step : g_step - 1; }
uint64_t machine_insn(void) { return g_at_entry ? 0 : g_insn; }
bool machine_at_entry(void) { return g_at_entry; }
void machine_set_position(uint64_t epoch, uint64_t step) {
    g_epoch = epoch;
    g_step = step;
    g_insn = 0;
    g_at_entry = true;
    preempt_disarm();
    g_pm_stepping = false;
    g_over_pid = 0;
    g_owed_trap = false;
    if (step == 0) {
        g_trace = 0;
        g_trace_bad = false;
    }
}

bool machine_trace_mismatch(uint64_t* step) {
    if (g_trace_bad && step) *step = g_trace_bad_step;
    return g_trace_bad;
}

void machine_set_insn_hook(machine_insn_hook_fn fn, void* ctx) {
    g_insn_hook = fn;
    g_insn_hook_ctx = ctx;
}
const pending_entry_t* machine_pending(void) { return &g_pending; }
void machine_set_pending(const pending_entry_t* e) { g_pending = *e; }
const machine_stop_t* machine_last_stop(void) { return &g_stop; }
bool machine_started(void) { return g_started; }
sched_record_t* machine_sched_record(void) { return &g_sr; }
bool machine_quiet(void) { return g_mode == MACHINE_REPLAY; }

uint64_t machine_device_write(uint32_t device, const void* buf, uint64_t len) {
    if (machine_quiet()) return len;          /* the recording already did it */
    switch (device) {
    case MACHINE_DEV_CONSOLE: console_write((const char*)buf, (uint32_t)len); break;
    case MACHINE_DEV_NET:     e1000_send((const uint8_t*)buf, (uint32_t)len); break;
    default: break;
    }
    return len;
}
void machine_request_stop(void) { g_stop_request = true; }
static uint32_t g_check_pid;
void machine_set_check_pid(uint32_t pid) { g_check_pid = pid; }
static bool g_lenient;
void machine_set_lenient(bool on) { g_lenient = on; }
static bool g_norecord;
void machine_set_norecord(bool on) {
    g_norecord = on;
    if (g_mode == MACHINE_LIVE) sched_record_set_mode(&g_sr, on ? SCHED_REC_OFF : SCHED_REC_RECORD);
}
bool machine_norecord(void) { return g_norecord; }
void machine_set_step_over_tf(bool tf) { g_rf_per_block = tf; }

void machine_set_target(uint64_t step, uint64_t insn, uint64_t max_step) {
    g_has_target = true;
    g_target_step = step;
    g_target_insn = insn;
    g_max_step = max_step;
}
void machine_clear_target(void) { g_has_target = false; }

void machine_set_count_insns(bool on) { g_count_insns = on; g_counted = 0; }

static bool want_stepping(void);
void machine_stop_counting(void) {
    g_count_insns = false;
    if (!want_stepping()) g_stepping = false;   /* the next #DB does not re-arm TF */
}
void machine_set_hit_hook(machine_hit_hook_fn fn, void* ctx) {
    g_hit_hook = fn;
    g_hit_hook_ctx = ctx;
}
void machine_set_segment_hook(machine_entry_hook_fn fn, void* ctx) {
    g_segment_hook = fn;
    g_segment_hook_ctx = ctx;
}
void machine_set_entry_hook(machine_entry_hook_fn fn, void* ctx) {
    g_entry_hook = fn;
    g_entry_hook_ctx = ctx;
}
uint64_t machine_counted_insns(void) { return g_counted; }
bool machine_insn_fast(void) { return pmu_insn_available() && g_ic_trust >= 0 && !g_ic_off; }
void machine_set_insn_fast(bool on) { g_ic_off = !on; }
bool machine_insn_late(void) { return g_ic_late; }
void machine_set_measure(bool on) { g_ic_measure = on; if (on) g_ic_measured = 0; }
uint64_t machine_measured(void) { return g_ic_measured; }
uint64_t machine_hit_sig(uint64_t* rip) { *rip = g_hit_rip; return g_hit_sig; }

uint64_t machine_context_sig(const process_context_t* c) {
    const uint64_t v[] = { c->rip, c->rsp, c->rax, c->rbx, c->rcx, c->rdx, c->rsi, c->rdi, c->rbp,
                           c->r8, c->r9, c->r10, c->r11, c->r12, c->r13, c->r14, c->r15 };
    uint64_t h = 0xCBF29CE484222325ULL;
    for (uint32_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) h = ((h ^ v[i]) * 0x9E3779B97F4A7C15ULL) ^ (h >> 29);
    return h;
}

/* Scheduler hooks the replay-engine adapter calls (replay_engine_sync.c). */
void scheduler_preempt_set_mode(sched_rec_mode_t mode) { sched_record_set_mode(&g_sr, mode); }
int scheduler_preempt_load(uint64_t epoch, const uint64_t* pts, uint32_t n) {
    return sched_record_load(&g_sr, epoch, pts, n);
}
uint32_t scheduler_preempt_points(const uint64_t** out) { return sched_record_points(&g_sr, out); }

/* ---- Hardware breakpoints (#228) ---- */

void machine_set_hwbp(int slot, const machine_hwbp_t* bp) {
    if (slot < 0 || slot >= MACHINE_MAX_HWBP) return;
    if (bp) g_hwbp[slot] = *bp; else g_hwbp[slot].active = false;
    g_hwbp_armed = false;
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) g_hwbp_armed |= g_hwbp[i].active;
}

void machine_set_hwbp_active(bool on) { g_hwbp_active = on; }
bool machine_hwbps_set(void) { return g_hwbp_armed; }

void machine_get_hwbps(machine_hwbp_t out[MACHINE_MAX_HWBP]) {
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) out[i] = g_hwbp[i];
}

void machine_put_hwbps(const machine_hwbp_t in[MACHINE_MAX_HWBP]) {
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) machine_set_hwbp(i, &in[i]);
}

void machine_clear_hwbps(void) {
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) g_hwbp[i].active = false;
    g_hwbp_armed = false;
}

/* KVM inside another hypervisor can bring back an older copy of DR0-3 and DR6
 * on some Intel CPUs (Xeon 8573C and 6973P-C). KVM leaves the registers in the
 * CPU from the guest's access to them until its next exit and keeps what it
 * finds there; at some exits by a debug trap or a page fault that is what they
 * held before. A breakpoint is then at its old address, and a replay runs past
 * its preemption point. So: what they should hold is kept here; every debug
 * trap, timer tick, and page fault puts it back; and after an
 * access an exit of our own (CPUID, at which this was never seen) comes before
 * the program runs. */
static uint64_t g_dr[MACHINE_MAX_HWBP];

static void set_dr(int slot, uint64_t addr) {
    g_dr[slot] = addr;
    write_dr(slot, addr);
}

/* How often they were not what they should be: at any time, and other than at a
 * debug trap, when a breakpoint may have been passed without one. What ran
 * then runs again (core/timetravel.c). */
static uint64_t g_dr_lost, g_dr_silent;
uint64_t machine_drs_lost(void) { return g_dr_lost; }
uint64_t machine_drs_lost_silently(void) { return g_dr_silent; }

static bool restore_drs(void) {
    bool lost = false;
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
        if (read_dr(i) == g_dr[i]) continue;
        write_dr(i, g_dr[i]);
        lost = true;
    }
    if (lost) g_dr_lost++;
    return lost;
}

static void settle_drs(void) {
    uint32_t r[4];
    if (g_dr_settle) cpu_cpuid(0, 0, r);
}

/* The test of running again: at every so many loads the addresses vanish at once. */
static uint32_t g_sabotage_drs;
void machine_sabotage_drs(uint32_t every) { g_sabotage_drs = every; }

static void sabotage_drs(void) {
    static uint32_t loads;
    if (!g_sabotage_drs || ++loads % g_sabotage_drs) return;
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) write_dr(i, 0);
}

static void enable_slot(int slot, int bp, uint64_t addr, uint64_t* dr7) {
    const machine_hwbp_t* b = &g_hwbp[bp];
    uint64_t rw = b->kind & 3;
    uint64_t ln = b->len == 8 ? 2 : b->len == 4 ? 3 : b->len == 2 ? 1 : 0;
    if (rw == 0) ln = 0;
    set_dr(slot, addr);
    *dr7 |= (1ULL << (slot * 2));                      /* local enable */
    *dr7 |= (rw | (ln << 2)) << (16 + slot * 4);
    g_dr_enabled |= 1ULL << slot;
    g_dr_bp[slot] = bp;
    g_dr_addr[slot] = addr;
}

/* Watched memory that is shared changes through its other mappings too, this
 * process's or another's: they get the slots that are left. */
static void watch_aliases(const process_t* p, uint64_t* dr7) {
    int slot = 0;
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
        const machine_hwbp_t* b = &g_hwbp[i];
        if (!b->active || !(b->kind & 3) || !b->pid) continue;
        const process_t* of = proc_by_pid(b->pid);
        uint64_t a;
        for (uint32_t n = 0; of && (a = files_shared_alias(of->address_space, b->addr, p->address_space, n)); n++) {
            while (slot < MACHINE_MAX_HWBP && (g_dr_enabled & (1ULL << slot))) slot++;
            if (slot == MACHINE_MAX_HWBP) return;
            enable_slot(slot, i, a, dr7);
        }
    }
}

/* The breakpoints whose slots DR6 reports. */
static uint64_t hit_bps(uint64_t dr6) {
    uint64_t r = dr6 & ~0xFULL;
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
        if (dr6 & (1ULL << i)) r |= 1ULL << g_dr_bp[i];
    }
    return r;
}

/* The armed preemption point (#245) in a slot the debugger leaves free. */
static void arm_point(const process_t* p, uint64_t* dr7) {
    uint64_t rip;
    if (g_mode != MACHINE_REPLAY || g_pm_slot >= 0 || !preempt_armed_for(p, &rip)) return;
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
        if (g_dr_enabled & (1ULL << i)) continue;
        set_dr(i, rip);
        *dr7 |= 1ULL << (i * 2);                    /* execution, length 1 */
        g_pm_slot = i;
        break;
    }
    if (g_pm_slot < 0) g_pm_stepping = true;      /* every slot is the debugger's */
}

static void arm_point_now(void) {
    uint64_t dr7;
    __asm__ volatile("mov %%dr7, %0" : "=r"(dr7));
    arm_point(g_cur, &dr7);
    write_dr(7, dr7);
    settle_drs();
    sabotage_drs();
}

/* Program DR0-3/DR7 for the process about to run (breakpoints are per pid),
 * and the armed preemption point (#245) in a slot the debugger leaves free. */
static void load_hwbps(const process_t* p) {
    uint64_t dr7 = 0;
    g_dr_enabled = 0;
    g_pm_slot = -1;
    g_pm_stepping = false;
    g_pm_moved = false;
    g_stepping_over = false;
    if (g_mode != MACHINE_REPLAY || !g_hwbp_active) {
        /* Breakpoints and watchpoints apply to recorded history, and only
         * while a continue or a search runs; plain navigation ignores them
         * (#228). The addresses are cleared too: a CPU may flag a matching
         * breakpoint in DR6 even when DR7 does not enable it. */
        write_dr(7, 0);
        for (int i = 0; i < MACHINE_MAX_HWBP; i++) set_dr(i, 0);
    } else {
        for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
            const machine_hwbp_t* b = &g_hwbp[i];
            if (!g_hwbp_armed || !b->active || (b->pid && p && b->pid != p->tgid)) continue;
            enable_slot(i, i, b->addr, &dr7);
        }
        if (g_hwbp_armed && p) watch_aliases(p, &dr7);
    }
    bool deferred = g_pm_deferred;
    if (!deferred) arm_point(p, &dr7);
    write_dr(6, 0);
    write_dr(7, dr7);
    if (dr7) {
        settle_drs();
        sabotage_drs();
    }
    if (deferred && !g_pm_deferred) arm_point_now();   /* the overflow came meanwhile */
}

/* The next instruction to run is a single step's. */
static void step_begins(const trap_frame_t* f) {
    const lp_arch_t* a = proc_arch(g_cur);
    g_step_from = f->rip;
    g_step_regs = (insn_regs_t){ f->rip, { f->rax, f->rcx, f->rdx, f->rbx, f->rsp, f->rbp, f->rsi, f->rdi,
                                           f->r8, f->r9, f->r10, f->r11, f->r12, f->r13, f->r14, f->r15 },
                                 a->fs_base, a->gs_base };
}

static bool read_user(void* ctx, uint64_t va, void* to, uint32_t n) {
    (void)ctx;
    return uaccess_read(g_cur->address_space, va, to, n);
}

/* The test of debug_cause: at every 97th #DB the debug registers are as before
 * breakpoints were set. */
static bool g_sabotage_dr6;
void machine_sabotage_dr6(void) { g_sabotage_dr6 = true; }

/* `sabotage=dr6old`: DR6 still has what the trap before was for. */
static bool g_sabotage_old;
void machine_sabotage_dr6_old(void) { g_sabotage_old = true; }

/* The breakpoints on instructions: those at `rip`, or the others. */
static uint64_t exec_bps(uint64_t rip, bool here) {
    uint64_t dr7, r = 0;
    __asm__ volatile("mov %%dr7, %0" : "=r"(dr7));
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
        if (!(dr7 & (1ULL << (i * 2))) || ((dr7 >> (16 + i * 4)) & 3)) continue;
        if ((g_dr[i] == rip) == here) r |= 1ULL << i;
    }
    return r;
}

/* What DR6 cannot be saying of this trap, so an older copy of it does: a
 * breakpoint on another instruction than the next one, and, before a breakpoint,
 * a single step where nobody stepped or nothing ran. */
static uint64_t dr6_stale(const trap_frame_t* f, uint64_t raw) {
    uint64_t stale = raw & exec_bps(f->rip, false);
    bool stood = f->rip == g_step_from && f->rcx == g_step_regs.r[1];
    bool stepping = g_our_tf || (f->rflags & RFLAGS_TF);
    if ((raw & (1ULL << 14)) && (stood || !stepping) && (raw & exec_bps(f->rip, true))) stale |= 1ULL << 14;
    return stale;
}

/* What a #DB from user mode is for: DR6, cleared for the next one. Where an
 * older copy of the debug registers comes back (see g_dr), it is empty at 20 to
 * 250 traps in a million, and a step not counted is a wrong position, a
 * breakpoint not taken a replay that runs past its preemption point. The trap itself always comes, so what it is for can be worked out. */
static uint64_t debug_cause(const trap_frame_t* f) {
    static uint32_t traps;
    static bool told;
    uint64_t raw = read_dr6(), dr7;
    write_dr(6, 0);
    if (g_sabotage_dr6 && ++traps % 97 == 0) {
        raw &= ~0x400FULL;
        for (int i = 0; i < MACHINE_MAX_HWBP; i++) write_dr(i, 0);
    }
    if (g_sabotage_old) {
        static uint64_t before;
        uint64_t now = raw;
        raw |= before & (exec_bps(f->rip, false) | (now & exec_bps(f->rip, true) ? 1ULL << 14 : 0));
        before = now & 0x400F;
    }
    restore_drs();
    raw &= ~dr6_stale(f, raw);
    if (raw & 0x400F) return raw;
    bool stepping = g_our_tf || (f->rflags & RFLAGS_TF);
    uint64_t exec = 0, data = 0;
    __asm__ volatile("mov %%dr7, %0" : "=r"(dr7));
    for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
        if (!(dr7 & (1ULL << (i * 2)))) continue;
        if ((dr7 >> (16 + i * 4)) & 3) data |= 1ULL << i;
        else if (g_dr[i] == f->rip) exec |= 1ULL << i;
    }
    uint8_t op = 0;
    /* At the preemption point's breakpoint it is that: an INT1 before it would
     * have ended the segment in the recording. */
    bool point = g_pm_slot >= 0 && (exec & (1ULL << g_pm_slot));
    if (!point && (!stepping || g_step_from == f->rip - 1) &&
        uaccess_read(g_cur->address_space, f->rip - 1, &op, 1) && op == 0xF1) {
        return raw;                                             /* INT1 sets nothing */
    }
    uint64_t cause = 0;
    if (stepping && (f->rip != g_step_from || f->rcx != g_step_regs.r[1] || !exec)) {
        /* The instruction ran. A breakpoint where it leads traps by itself. */
        cause = 1ULL << 14;
        for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
            static const uint8_t bytes[4] = { 1, 2, 8, 4 };
            if (!(data & (1ULL << i))) continue;
            uint32_t how = (uint32_t)(dr7 >> (16 + i * 4)) & 15;
            if (insn_touches(&g_step_regs, read_user, 0, g_dr[i], bytes[how >> 2], (how & 3) == 1)) cause |= 1ULL << i;
        }
    } else if (exec && (!data || point)) {
        cause = exec;                                           /* before the instruction */
    } else {
        /* A watchpoint, and which instruction ran before is not known: of
         * several, all may be it. */
        cause = data;
    }
    if (cause && !told) {
        told = true;
        kprintf("machine: DR6 is empty at some debug traps here (a hypervisor's fault): worked out from the instruction\n");
    }
    return raw | cause;
}

static void step_over(trap_frame_t* f) {
    step_begins(f);
    f->rflags |= RFLAGS_RF;
    if (!g_rf_per_block) {
        g_rf_over = true;
        return;
    }
    f->rflags |= RFLAGS_TF;
    g_our_tf = true;
    g_stepping_over = true;
}

/* ---- x87/SSE/AVX ownership (#237) ---- */

/* The process whose state the FPU registers hold (see core/fpu.h). */
static process_t* g_fpu_owner;
/* FS/GS base (#238): written to the MSRs when a different process runs, or
 * when arch_prctl changes them. */
static process_t* g_seg_owner;

void machine_fpu_flush(void) {
    if (g_fpu_owner) fpu_save(proc_arch(g_fpu_owner)->fpu);
}

void machine_fpu_forget(process_t* p) {
    if (g_fpu_owner == p) g_fpu_owner = 0;
    if (g_seg_owner == p) g_seg_owner = 0;
}

void machine_load_segment_bases(process_t* p) {
    wrmsr(MSR_FS_BASE, proc_arch(p)->fs_base);
    wrmsr(MSR_GS_BASE, proc_arch(p)->gs_base);
    g_seg_owner = p;
}

void machine_segments_changed(const process_t* p) { if (g_seg_owner == p) g_seg_owner = 0; }

static void fpu_switch_to(process_t* p) {
    if (g_fpu_owner == p) return;
    if (g_fpu_owner) fpu_save(proc_arch(g_fpu_owner)->fpu);
    fpu_restore(proc_arch(p)->fpu);
    g_fpu_owner = p;
}

/* ---- Stops ---- */

static void stop_here(stop_reason_t reason, uint64_t code) {
    memset(&g_stop, 0, sizeof(g_stop));
    g_stop.reason = reason;
    g_stop.pid = g_cur ? (uint32_t)g_cur->pid : 0;
    g_stop.vector = g_pending.vector;
    g_stop.error = g_pending.error;
    g_stop.cr2 = g_pending.cr2;
    g_stop.code = code;
    g_stepping = false;
    g_ic_near = 0;
    g_ic_trying = false;
    g_ic_on = false;
    pmu_insn_stop();
    write_dr(7, 0);
    machine_fpu_flush();   /* debuggers read the saved areas */
}

/* ---- Entering user mode ---- */

static trap_frame_t* frame_slot(void) {
    return (trap_frame_t*)(cpu_trap_stack_top() - sizeof(trap_frame_t));
}

/* Load the current process's registers into `f` and its address space. */
static void load_current(trap_frame_t* f) {
    ctx_to_frame(&g_cur->context, f);
    g_user_tf = (f->rflags & RFLAGS_TF) != 0;
    g_our_tf = false;
    step_begins(f);
    fpu_switch_to(g_cur);
    if (g_seg_owner != g_cur) machine_load_segment_bases(g_cur);
    vmm_switch_address_space(g_cur->address_space);
    load_hwbps(g_cur);
    if (g_step_over) step_over(f);
    g_step_over = false;
    if (g_over_pid && g_over_pid == (uint32_t)g_cur->pid) {
        /* Resuming where a reported breakpoint became a preemption point:
         * the instruction has not run yet, and is not reported twice
         * (unless the next preemption point is there too). */
        uint64_t rip;
        bool armed_here = preempt_armed_for(g_cur, &rip) && rip == g_over_rip;
        if (f->rip == g_over_rip && !armed_here) step_over(f);
        g_over_pid = 0;
    }
    if (g_stepping || g_pm_stepping || g_det_tf || ptrace_stepping(g_cur)) {
        f->rflags |= RFLAGS_TF;
        g_our_tf = true;
    }
}

/* Inside machine_enter: machine_exit returns to the monitor stack. */
static bool g_in_machine;
/* Replay: the segment about to run starts at its own preemption point, and
 * the state there matches (set by start_segment). */
static bool g_point_at_start;
static bool take_points_at_start(void);
/* A divergence noticed outside it (an entry handled by machine_resume, a
 * replayed wake): the entry path stops there instead. */
static bool g_diverged;

static uint64_t g_last_tick;           /* TSC */

/* KVM keeps the ticks that came while interrupts were off, seconds of them
 * after a stop, and then delivers them in a burst. Setting the timer again
 * drops them. */
static void drop_held_ticks(void) {
    uint64_t now = rdtsc();
    if (now - g_last_tick < clock_base()->tsc_hz / 20) return;
    pit_init(MACHINE_TIMER_HZ);
    g_last_tick = now;
}

static void enter(void) {
    if (!take_points_at_start()) return;
    drop_held_ticks();
    trap_frame_t* f = frame_slot();
    load_current(f);
    g_cur->state = PROCESS_STATE_RUNNING;
    g_in_machine = true;
    g_ic_returns++;
    machine_enter(f);
    g_in_machine = false;
    /* Back on the monitor stack: the machine stopped. */
    vmm_switch_address_space(0);
}

/* ---- Handling an entry ---- */

void machine_stop_diverged(void) {
    stop_here(STOP_DIVERGED, 0);
    if (!g_in_machine) {
        g_diverged = true;               /* the caller returns; complete_entry stops */
        return;
    }
    machine_exit();
    for (;;) {}
}

/* p is gone: with a living parent it waits as a zombie for wait4 (#248);
 * its own children go to pid 1, or are destroyed if no one can reap them. */
static void end_process(process_t* p, uint32_t status) {
    tt_before_process_exit(p);
    ptrace_tracer_gone(p);
    sim_process_ends(p, status);
    process_t* init = p->node ? sim_init_process(p) : proc_by_pid(1);
    bool init_reaps = init && init != p && init->state != PROCESS_STATE_ZOMBIE;
    for (uint32_t i = 0; i < proc_count();) {
        process_t* c = proc_at(i);
        if (c->ppid != p->pid || c == p) { i++; continue; }
        c->ppid = init_reaps ? init->pid : 0;
        if (!init_reaps && c->state == PROCESS_STATE_ZOMBIE) {
            proc_destroy(c);                 /* the table shifted: same index */
            continue;
        }
        if (init_reaps && c->state == PROCESS_STATE_ZOMBIE) pctl_child_exited(c);
        i++;
    }
    process_t* next = proc_next_ready(p);
    if (next == p) next = 0;
    if (g_cur == p) g_cur = next;
    process_t* parent = p->ppid ? proc_by_pid((uint32_t)p->ppid) : 0;
    process_t* tracer = ptrace_tracer(p) ? proc_by_pid(ptrace_tracer(p)) : 0;
    if (parent && parent->state == PROCESS_STATE_ZOMBIE) parent = 0;
    if (tracer && tracer->state == PROCESS_STATE_ZOMBIE) tracer = 0;
    if (!parent && !tracer) {
        proc_destroy(p);
        return;
    }
    /* A zombie keeps its pid and status, and nothing else. */
    files_proc_gone(p);
    machine_fpu_forget(p);
    vm_space_t* empty = vmm_create_address_space((uint32_t)p->pid);
    vmm_destroy_address_space(p->address_space);
    p->address_space = empty;
    p->state = PROCESS_STATE_ZOMBIE;
    p->wait_status = status;
    p->wait_reason = 0;
    p->wait_obj = 0;
    p->wait_deadline = 0;
    p->wait_aux = 0;
    uint64_t pid = (uint64_t)p->pid;
    pctl_child_exited(p);
    /* The parent, or first its tracer, hears of it (default: ignored). */
    ksig_send(tracer ? tracer : parent, SIG_SIGCHLD, (status & 0x7F) ? 2 /* CLD_KILLED */ : 1 /* CLD_EXITED */,
              pid);
}

/* ---- Thread groups (#251) ---- */

static bool parked(const process_t* t) {
    return t->state == PROCESS_STATE_BLOCKED && t->wait_reason == WAIT_GROUP;
}

/* The group's threads that still run (not its parked leader, not zombies). */
static uint32_t running_threads(uint32_t tgid) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < proc_count(); i++) {
        process_t* t = proc_at(i);
        n += t->tgid == tgid && t->state != PROCESS_STATE_ZOMBIE && !parked(t);
    }
    return n;
}

/* Remove a thread that is not its group's leader. */
static void drop_thread(process_t* t) {
    ptrace_tracer_gone(t);
    if (g_cur == t) {
        process_t* next = proc_next_ready(t);
        g_cur = next == t ? 0 : next;
    }
    proc_destroy(t);
}

/* The whole group ends with `status`: its other threads go, the leader
 * exits (and waits as a zombie for its parent). */
static void end_group(process_t* p, uint32_t status) {
    process_t* leader = proc_by_pid(p->tgid);
    for (uint32_t i = 0; i < proc_count();) {
        process_t* t = proc_at(i);
        if (t->tgid == p->tgid && t != leader) {
            if (g_cur == t) g_cur = leader;   /* end_process moves past the leader */
            ptrace_tracer_gone(t);
            proc_destroy(t);
            i = 0;
            continue;
        }
        i++;
    }
    if (!leader) return;
    if (g_cur == 0) g_cur = leader;
    end_process(leader, status);
}

void machine_terminate(process_t* p, int code) {
    end_group(p, ((uint32_t)code & 0xFF) << 8);
}

void machine_kill(process_t* p, uint32_t sig) {
    end_group(p, sig & 0x7F);
}

void machine_thread_exit(process_t* p, int code) {
    uint32_t status = ((uint32_t)code & 0xFF) << 8;
    if (running_threads(p->tgid) <= 1) {
        end_group(p, status);              /* the last thread: the process ends */
        return;
    }
    if (p->pid == (pid_t)p->tgid) {
        /* The leader's thread ends, the group goes on: the leader stays,
         * holding the group's pid and address space, until the last. */
        process_t* next = proc_next_ready(p);
        p->state = PROCESS_STATE_BLOCKED;
        p->wait_reason = WAIT_GROUP;
        p->wait_obj = 0;
        p->wait_deadline = 0;
        p->wait_status = status;
        if (g_cur == p) g_cur = next == p ? 0 : next;
        return;
    }
    drop_thread(p);
}

/* The signal a user fault raises (#250), with si_code and si_addr. */
static uint32_t fault_signal(int32_t* code, uint64_t* addr) {
    uint64_t rip = g_cur ? g_cur->context.rip : 0;
    *addr = 0;
    *code = SI_KERNEL;
    switch (g_pending.vector) {
    case 0:  *code = 1; *addr = rip; return SIG_SIGFPE;          /* #DE: FPE_INTDIV */
    case 16: case 19: *code = 0; *addr = rip; return SIG_SIGFPE; /* #MF, #XM */
    case 1: *code = 2; *addr = rip; return SIG_SIGTRAP;          /* #DB: TRAP_TRACE */
    case 3: return SIG_SIGTRAP;                                  /* int3 */
    case 6:  *code = 2; *addr = rip; return SIG_SIGILL;          /* #UD: ILL_ILLOPN */
    case 17: *code = 1; return SIG_SIGBUS;                       /* #AC: BUS_ADRALN */
    case VEC_PAGE_FAULT: {
        vm_region_t* r = g_cur ? vmm_find_region(g_cur->address_space, g_pending.cr2) : 0;
        if (r && files_shared_region(r) && !(g_pending.error & 1) && vm_zero_backed(g_cur->address_space, g_pending.cr2)) {
            *code = 2;                                           /* past the end of the file: BUS_ADRERR */
            *addr = g_pending.cr2;
            return SIG_SIGBUS;
        }
        *code = (g_pending.error & 1) ? 2 : 1;                   /* SEGV_ACCERR, SEGV_MAPERR */
        *addr = g_pending.cr2;
        return SIG_SIGSEGV;
    }
    default: return SIG_SIGSEGV;                                 /* #GP and the rest */
    }
}

uint32_t machine_fault_signal(void) {
    int32_t code;
    uint64_t addr;
    return fault_signal(&code, &addr);
}

/* ---- Blocking and idle (#246) ---- */

#define WAKE_TIMER 1                  /* kio_event nr: a deadline passed */

void machine_block(process_t* p, uint32_t reason, uint64_t obj, uint64_t deadline_ns) {
    p->state = PROCESS_STATE_BLOCKED;
    p->wait_reason = reason;
    p->wait_obj = obj;
    p->wait_deadline = deadline_ns;
    if (g_cur == p) {
        process_t* next = proc_next_ready(p);
        g_cur = next != p ? next : 0;
    }
}

void machine_wake(process_t* p, int64_t ret) {
    if (p->state != PROCESS_STATE_BLOCKED) return;
    p->context.rax = (uint64_t)ret;
    p->state = PROCESS_STATE_READY;
    p->wait_reason = 0;
    p->wait_obj = 0;
    p->wait_deadline = 0;
}

int64_t machine_timeout_result(uint32_t reason) {
    return reason == WAIT_SLEEP || reason == WAIT_POLL ? 0 : -110;   /* ETIMEDOUT */
}

/* A deadline passed: the wait ends with its timeout result. */
static void wake_timed_out(process_t* p) {
    if (p->wait_reason == WAIT_POLL) files_poll_timed_out(p);
    machine_wake(p, machine_timeout_result(p->wait_reason));
}

static bool any_deadline(void) {
    for (uint32_t i = 0; i < proc_count(); i++) {
        process_t* p = proc_at(i);
        if (p->state == PROCESS_STATE_BLOCKED && p->wait_deadline) return true;
        uint64_t d;
        if (ksig_next_deadline(p, &d)) return true;     /* a timer (#250) */
    }
    uint64_t d;
    return sim_deadline(&d);
}

#define WAKE_SIGTIMER 2               /* kio_event nr: a signal timer fired */
#define WAKE_SIM      3               /* the simulated cluster moves on to a time (#288) */
static uint64_t g_wake_step;
/* Wakes at an entry and while the machine idles before it carry the same step:
 * the top byte of the event's argument tells the rounds apart. 0 is the entry,
 * then one for each time the idle machine found something to run. A replay that
 * took a later round's wake early would run another process first. */
#define WAKE_ROUND 56
#define WAKE_ARG   ((1ULL << WAKE_ROUND) - 1)
static uint64_t g_wake_round, g_idle_rounds;
static void journal_timer(uint32_t pid, uint32_t index) {
    kio_event(IOREC_DEVICE, WAKE_SIGTIMER, (uint64_t)pid | ((uint64_t)index << 32) | g_wake_round << WAKE_ROUND,
              g_wake_step);
}

static bool any_blocked(void) {
    for (uint32_t i = 0; i < proc_count(); i++) {
        if (proc_at(i)->state == PROCESS_STATE_BLOCKED) return true;
    }
    return false;
}

/* Wakes due at `step`. Recording: deadlines that passed, by the clock, each
 * journaled, then console input (#249). Replaying: the journaled ones for
 * this step, in their order. `idle`: called while the machine waits for a
 * wake, before the entry `step` (console input is told apart by it). */
static void deliver_wakes(uint64_t step, bool idle) {
    g_wake_round = idle ? (g_idle_rounds & 0x7F) + 1 : 0;
    if (g_mode == MACHINE_LIVE) {
        if (any_deadline()) {
            uint64_t now = clock_now_unrecorded();
            g_wake_step = step;
            for (uint32_t i = 0; i < proc_count(); i++) {
                process_t* p = proc_at(i);
                if (p->state != PROCESS_STATE_BLOCKED || !p->wait_deadline || p->wait_deadline > now) continue;
                kio_event(IOREC_DEVICE, WAKE_TIMER, (uint64_t)p->pid | g_wake_round << WAKE_ROUND, step);
                wake_timed_out(p);
            }
            g_wake_step = step;
            for (uint32_t i = 0; i < proc_count(); i++) ksig_fire_due(proc_at(i), now, journal_timer);
            uint64_t due;
            if (sim_deadline(&due) && due <= now) {
                kio_event(IOREC_DEVICE, WAKE_SIM, (now & WAKE_ARG) | g_wake_round << WAKE_ROUND, step);
                sim_fire(now & WAKE_ARG);
                files_retry_waiters();
            }
        }
        bool got = tty_deliver(step, idle);
        got |= net_deliver(step, idle);
        if (got) files_retry_waiters();
        return;
    }
    uint32_t nr;
    uint64_t arg;
    for (;;) {
        if (kio_record_peek(IOREC_DEVICE, step, &arg) && arg >> WAKE_ROUND == g_wake_round &&
            kio_event_next(IOREC_DEVICE, step, &nr, &arg)) {
            arg &= WAKE_ARG;
            if (nr == WAKE_SIM) {
                sim_fire(arg);
                files_retry_waiters();
                continue;
            }
            process_t* p = proc_by_pid((uint32_t)arg);
            if (nr == WAKE_SIGTIMER && p) {
                ksig_fire(p, (uint32_t)(arg >> 32));
                continue;
            }
            if (nr != WAKE_TIMER || !p || p->state != PROCESS_STATE_BLOCKED) {
                kio_diverged(IOREC_DEVICE, step);   /* named in "inputs" */
                return;
            }
            wake_timed_out(p);
            continue;
        }
        if (tty_deliver(step, idle) || net_deliver(step, idle)) {
            files_retry_waiters();
            continue;
        }
        return;
    }
}

static stop_reason_t g_pick_stop = STOP_IDLE;

/* A replay that stops where no entry arrives (everything waits, or a fatal
 * signal): the recording ended here. It is the target if asked for, and
 * the position is visited like an entry. */
static stop_reason_t replay_stop_here(void) {
    if (g_has_target && g_step == g_target_step && g_target_insn == 0) {
        if (g_entry_hook) g_entry_hook(g_entry_hook_ctx, g_step);
        return STOP_TARGET;
    }
    return STOP_END;
}

/* A seeded run waits for nothing: its clock jumps to the next deadline (#283). */
static void skip_to_deadline(void) {
    uint64_t now = clock_now_unrecorded(), next = 0;
    for (uint32_t i = 0; i < proc_count(); i++) {
        process_t* p = proc_at(i);
        uint64_t d;
        if (p->state == PROCESS_STATE_BLOCKED && p->wait_deadline && (!next || p->wait_deadline < next)) {
            next = p->wait_deadline;
        }
        if (ksig_next_deadline(p, &d) && (!next || d < next)) next = d;
    }
    uint64_t d;
    if (sim_deadline(&d) && (!next || d < next)) next = d;
    if (next > now) det_advance_to(det_now() + (next - now));
}

/* Recording, nothing runnable: halt until a wake (or a debugger's request).
 * No steps pass. */
static bool idle_until_wake(void) {
    for (;;) {
        if (g_stop_request) {
            g_stop_request = false;
            g_pick_stop = STOP_REQUEST;
            return false;
        }
        if (sim_ended() || (!any_deadline() && !files_input_waited())) {
            g_pick_stop = STOP_IDLE;          /* nothing can ever wake them */
            return false;
        }
        if (det_on() && any_deadline()) {
            skip_to_deadline();               /* the ticks go on polling the devices */
        } else {
            tty_poll_uart();
            net_poll_nic();
        }
        deliver_wakes(g_step, true);
        if (proc_next_ready(0)) return true;
        /* A seeded clock has jumped: only a tick's interrupt is let in. */
        if (det_on() && any_deadline()) __asm__ volatile("sti; nop; cli" ::: "memory");
        else __asm__ volatile("sti; hlt; cli" ::: "memory");
    }
}

/* Choose the process to run next, idling if they all wait. False (with
 * g_pick_stop) when the machine must stop instead. */
static bool g_waited;                  /* during this entry nothing could run */

static bool pick_next(void) {
    if (g_cur && sim_paused(g_cur)) g_cur = proc_next_ready(g_cur);
    if (!g_cur) g_cur = proc_next_ready(0);
    while (!g_cur || sim_ended()) {
        g_waited = true;
        if (sim_ended()) {
            g_pick_stop = g_mode == MACHINE_LIVE ? STOP_IDLE : replay_stop_here();
            return false;
        }
        uint64_t d;
        if (!any_blocked() && !sim_deadline(&d)) {
            g_pick_stop = STOP_IDLE;
            return false;
        }
        if (g_mode == MACHINE_LIVE) {
            if (!idle_until_wake()) return false;
        } else {
            deliver_wakes(g_step, true);
            if (g_diverged) {
                g_pick_stop = STOP_DIVERGED;
                return false;
            }
            if (!proc_next_ready(0)) {
                /* The recording stopped here, everything waiting. */
                g_pick_stop = replay_stop_here();
                return false;
            }
        }
        g_cur = proc_next_ready(0);
        g_idle_rounds++;
    }
    return true;
}

void machine_yield(process_t* p) {
    process_t* next = proc_next_ready(p);
    if (next && next != p) {
        p->state = PROCESS_STATE_READY;
        g_cur = next;
    }
}

/* The pending entry ends its process: exit in either ABI. */
static bool entry_is_exit(void) {
    if (g_pending.vector == VEC_SYSCALL) return g_cur->context.rax == SYS_EXIT;
    if (g_pending.vector == VEC_LINUX_SYSCALL) return linux_is_exit(g_cur->context.rax);
    return false;
}

/* The pending exit ends the last process: everything else that lives is
 * the exiting thread's group, and the exit takes all of it (exit_group, or
 * the group's last running thread). */
static bool exit_ends_machine(void) {
    if (!entry_is_exit()) return false;
    if (g_check_pid && (uint32_t)g_cur->pid == g_check_pid) return true;   /* a recovery checker (#271) */
    bool group = g_pending.vector == VEC_SYSCALL || g_cur->context.rax != LX_exit ||
                 running_threads(g_cur->tgid) <= 1;
    for (uint32_t i = 0; i < proc_count(); i++) {
        process_t* t = proc_at(i);
        if (t->state == PROCESS_STATE_ZOMBIE || t == g_cur) continue;
        if (t->tgid != g_cur->tgid || !group) return false;
    }
    return true;
}

/* SYS_WRITE: copy out of user memory in chunks and print (unless replaying). */
static int64_t sys_write(process_t* p, uint64_t buf, uint64_t len) {
    char tmp[256];
    uint64_t done = 0;
    while (done < len) {
        uint64_t n = len - done < sizeof(tmp) ? len - done : sizeof(tmp);
        if (!uaccess_read(p->address_space, buf + done, tmp, n)) return done ? (int64_t)done : -1;
        machine_device_write(MACHINE_DEV_CONSOLE, tmp, n);
        done += n;
    }
    return (int64_t)done;
}

static int64_t sys_random(process_t* p, uint64_t buf, uint64_t len) {
    uint8_t tmp[256];
    if (len > sizeof(tmp)) return -1;
    if (kentropy_fill(tmp, (uint32_t)len) != ENTROPY_REC_OK) return -1;
    return uaccess_write(p->address_space, buf, tmp, len) ? 0 : -1;
}

/* ---- Emulated instructions (#241) ----
 *
 * CR4.TSD makes user RDTSC/RDTSCP raise #GP, and CPUID faulting does the same
 * for CPUID. The kernel answers them from the journaled clock and the recorded
 * CPUID table, so a program that reads the time stamp counter or the CPU's
 * identity directly replays exactly. Each one is a kernel entry, so a step. */

typedef enum { EMUL_NONE = 0, EMUL_RDTSC, EMUL_RDTSCP, EMUL_CPUID } emul_t;

static uint64_t g_entered_tsc;         /* the CPU's counter at this trap */
static emul_t   g_emulated;            /* what this trap emulated, recording */

static emul_t emulated_insn(process_t* p, uint64_t* len) {
    if (g_pending.vector != VEC_GPF || g_pending.error != 0) return EMUL_NONE;
    uint8_t b[3] = { 0, 0, 0 };
    if (!uaccess_read(p->address_space, p->context.rip, b, 2)) return EMUL_NONE;
    if (b[0] != 0x0F) return EMUL_NONE;
    if (b[1] == 0x31) { *len = 2; return EMUL_RDTSC; }
    if (b[1] == 0xA2) { *len = 2; return cpu_cpuid_faulting() ? EMUL_CPUID : EMUL_NONE; }
    if (b[1] == 0x01 && uaccess_read(p->address_space, p->context.rip + 2, &b[2], 1) &&
        b[2] == 0xF9) {
        *len = 3;
        return EMUL_RDTSCP;
    }
    return EMUL_NONE;
}

static void emulate(process_t* p, emul_t kind, uint64_t len) {
    process_context_t* c = &p->context;
    if (g_mode == MACHINE_LIVE) {
        clock_enter(p, g_entered_tsc, kind == EMUL_CPUID ? CLOCK_CPUID : CLOCK_READ);
        g_emulated = kind;
    }
    if (kind == EMUL_CPUID) {
        uint32_t r[4];
        cpu_cpuid_lookup((uint32_t)c->rax, (uint32_t)c->rcx, r);
        c->rax = r[0]; c->rbx = r[1]; c->rcx = r[2]; c->rdx = r[3];
    } else {
        uint64_t t = ktime_read_emulated();
        c->rax = (uint32_t)t;
        c->rdx = t >> 32;
        if (kind == EMUL_RDTSCP) c->rcx = 0;   /* IA32_TSC_AUX: CPU 0 */
    }
    c->rip += len;
}

bool machine_entry_is_fault(void) {
    uint64_t len;
    return g_cur && !vec_is_syscall(g_pending.vector) && g_pending.vector != VEC_TIMER &&
           emulated_insn(g_cur, &len) == EMUL_NONE;
}

/* ---- Register trace (#241) ---- */

static uint64_t mix64(uint64_t h, uint64_t v) {
    h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
    h ^= h >> 29;
    h *= 0xBF58476D1CE4E5B9ULL;
    return h ^ (h >> 32);
}

static void trace_entry(uint64_t step) {
    const process_context_t* c = &g_cur->context;
    const uint64_t regs[] = {
        step, (uint64_t)g_cur->pid, g_pending.vector,
        c->rax, c->rbx, c->rcx, c->rdx, c->rsi, c->rdi, c->rbp, c->rsp,
        c->r8, c->r9, c->r10, c->r11, c->r12, c->r13, c->r14, c->r15,
        c->rip, c->rflags & 0xED5ULL,
    };
    for (uint32_t i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) g_trace = mix64(g_trace, regs[i]);
    if ((step + 1) % KJ_TRACE_EVERY != 0) return;
    if (g_mode == MACHINE_LIVE) {
        if (!g_norecord) kj_append(KJ_EV_TRACE, step, g_trace, 0);
        return;
    }
    uint64_t want;
    if (!g_trace_bad && kj_find(KJ_EV_TRACE, step, &want) && want != g_trace) {
        g_trace_bad = true;
        g_trace_bad_step = step;
    }
}

typedef enum { AFTER_CONTINUE, AFTER_SWITCHED } after_t;

/* Handle the pending entry of g_cur. Returns AFTER_SWITCHED when the entry
 * itself changed the running process (yield, exit, termination), so no
 * preemption decision follows. */
static after_t handle_entry(void) {
    process_t* p = g_cur;
    process_context_t* c = &p->context;

    if (g_pending.vector == VEC_LINUX_SYSCALL) {
        if (ptrace_call_enter(p, c->rax)) return AFTER_SWITCHED;
        ptrace_insn_done(p);
        return linux_syscall(p) == LX_SWITCHED ? AFTER_SWITCHED : AFTER_CONTINUE;
    }
    if (g_pending.vector == VEC_TIMER) return AFTER_CONTINUE;   /* a preemption point (#245) */
    if (g_pending.vector != VEC_SYSCALL) {
        uint64_t len;
        emul_t kind = emulated_insn(p, &len);
        if (kind != EMUL_NONE) {
            emulate(p, kind, len);
            ptrace_insn_done(p);
            return AFTER_CONTINUE;
        }
        /* A fault: the signal it raises, for a handler, or the process
         * dies of it (#250). */
        int32_t code;
        uint64_t addr;
        uint32_t sig = fault_signal(&code, &addr);
        if (ksig_fault(p, sig, code, addr)) return AFTER_CONTINUE;
        machine_kill(p, sig);
        return AFTER_SWITCHED;
    }

    switch (c->rax) {
    case SYS_EXIT:
        machine_terminate(p, (int)c->rdi);
        return AFTER_SWITCHED;
    case SYS_BREAK:
        machine_terminate(p, -2);
        return AFTER_SWITCHED;
    case SYS_WRITE:
        c->rax = (uint64_t)sys_write(p, c->rdi, c->rsi);
        break;
    case SYS_YIELD:
        c->rax = 0;
        machine_yield(p);
        return AFTER_SWITCHED;
    case SYS_GETPID:
        c->rax = (uint64_t)p->pid;
        break;
    case SYS_TIME:
        c->rax = ktime_read();
        break;
    case SYS_RANDOM:
        c->rax = (uint64_t)sys_random(p, c->rdi, c->rsi);
        break;
    case SYS_FUZZ_SNAPSHOT:
        c->rax = (uint64_t)fuzz_sys_snapshot(p, c->rdi, c->rsi, c->rdx);
        break;
    case SYS_FUZZ_DONE:
        c->rax = (uint64_t)fuzz_sys_done(p, c->rdi);
        break;
    default:
        c->rax = (uint64_t)-1;
        break;
    }
    return AFTER_CONTINUE;
}

/* The preemption decision after an entry: the only place the scheduler
 * switches involuntarily. Live: a switch is wanted when the slice expired, and
 * the step is recorded. Replay: switches are forced at the recorded steps. */
static void preempt_decision(uint64_t step) {
    bool want = g_mode == MACHINE_LIVE && (fuzz_pinned() ? fuzz_preempt_due(g_cur) : g_need_resched);
    if (sched_record_decide(&g_sr, want, step)) {
        process_t* next = proc_next_ready(g_cur);
        if (next && next != g_cur) {
            g_cur->state = PROCESS_STATE_READY;
            g_cur = next;
        }
        g_need_resched = false;
        g_slice = 0;
    }
}

/* Single-step the current segment when the replay target lies inside it, or
 * while counting a segment's instructions (#228). */
static bool want_stepping(void) {
    if (g_mode != MACHINE_REPLAY) return false;
    if (g_count_insns) return true;
    return g_has_target && g_target_insn > 1 && g_step == g_target_step + 1 &&
           g_insn < g_target_insn;
}

/* Instructions of this segment that are complete. */
static bool ic_completed(uint64_t* done) {
    uint64_t n;
    if (!g_ic_on || !pmu_insn_count(&n)) return false;
    *done = g_ic_base + n - g_ic_returns;
    return true;
}

static void ic_start(uint64_t defer) {
    g_ic_base = g_insn - 1;
    g_ic_returns = 0;
    g_ic_near = defer ? g_ic_base + defer : 0;
    g_ic_rang = false;
    g_ic_on = pmu_insn_start(defer);
    if (!g_ic_on) g_ic_near = 0;
}

/* How the rest of the segment runs, from position g_insn: stepped, or free
 * with the counter saying where it is, or free until shortly before the
 * target. */
static void plan_segment(void) {
    g_stepping = want_stepping();
    g_ic_near = 0;
    g_ic_trying = false;
    g_ic_on = false;
    if (g_mode != MACHINE_REPLAY || !machine_insn_fast() || g_count_insns || g_insn < 1) return;
    bool far = g_stepping && g_target_insn - g_insn > IC_MARGIN + IC_TRIAL;
    if (!far && (g_stepping || !(g_hwbp_active || g_ic_measure))) return;
    if (!g_ic_trust) {
        g_ic_trying = true;
        g_stepping = true;
        ic_start(0);
    } else {
        g_stepping = false;
        ic_start(far ? g_target_insn - g_insn - IC_MARGIN : 0);
        if (far && !g_ic_on) g_stepping = true;
    }
}

/* Complete the pending entry: handle it, decide preemption, advance the clock.
 * Returns false when no process is left to run. */
static uint32_t g_stop_signal;

/* Before a process runs: deliver its next pending signal (#250). False when
 * the machine must stop: nothing left to run, or a core-dumping signal with
 * no handler. */
static bool deliver_signals(void) {
    while (g_cur) {
        if (ptrace_before_user(g_cur)) {
            if (!pick_next()) return false;
            continue;
        }
        uint32_t sig = 0;
        ksig_result_t r = ksig_deliver(g_cur, &sig);
        if (r == KSIG_NONE || r == KSIG_DELIVERED) return true;
        if (r == KSIG_KILLED) {
            if (!pick_next()) return false;
            continue;
        }
        /* KSIG_STOP: as at an unhandled fault, the machine stops here. */
        g_stop_signal = sig;
        if (g_mode == MACHINE_LIVE) {
            g_pick_stop = STOP_SIGNAL;
        } else {
            g_pick_stop = replay_stop_here();
        }
        return false;
    }
    return pick_next() && deliver_signals();
}

/* Replay: the process is about to execute c->rip; is that its armed
 * preemption point, in the recorded state? A string instruction's earlier
 * iterations are run first (#245). */
static bool at_armed_point(process_context_t* c) {
    uint64_t rip;
    if (g_mode != MACHINE_REPLAY || !preempt_armed_for(g_cur, &rip) || c->rip != rip) return false;
    pm_verdict_t v = preempt_look(g_cur, c);
    if (v == PM_STEP && preempt_rep_forward(g_cur, c)) v = preempt_look(g_cur, c);
    return v == PM_MATCH;
}

/* The current process starts its segment. Replay: arm the next entry's
 * preemption point if it is one (#245); false (STOP_DIVERGED) when the
 * journal's point is not this process's. */
static bool start_segment(void) {
    g_cur->state = PROCESS_STATE_RUNNING;
    g_at_entry = false;
    plan_segment();
    g_pm_stepping = false;
    g_bp_reported = false;
    if (g_segment_hook) g_segment_hook(g_segment_hook_ctx, g_step - 1);
    if (g_mode == MACHINE_REPLAY && preempt_arm(g_cur, g_step) == PREEMPT_BAD) {
        g_pick_stop = STOP_DIVERGED;
        return false;
    }
    /* The branch counter (#245): counts the segment's branches while
     * recording; in a replay, lets most of them pass before the point's
     * breakpoint is armed. */
    uint64_t defer = g_mode == MACHINE_REPLAY ? preempt_defer() : 0;
    g_pm_deferred = defer != 0;
    if (g_mode == MACHINE_LIVE && det_on()) {
        g_need_resched = false;
        g_det_tf = det_segment_start(g_cur);
    } else {
        pmu_segment_start(defer);
    }
    /* A point at the very instruction the segment starts with (#245): not
     * every CPU reports a breakpoint there (QEMU 10's TCG does not on the
     * first instruction after an IRET), so its state is checked now. */
    g_point_at_start = at_armed_point(&g_cur->context);
    if (g_stepping && g_insn_hook) g_insn_hook(g_insn_hook_ctx, g_cur, g_cur->context.rip);
    return true;
}

static bool complete_entry(void) {
    uint64_t step = g_step;
    g_idle_rounds = 0;
    pid_t pid = g_cur->pid;
    deliver_wakes(step, false);           /* before the entry: same order in a replay */
    if (g_cur && g_cur->pid == pid) {
        trace_entry(step);
        if (!g_diverged && handle_entry() == AFTER_CONTINUE && g_cur) preempt_decision(step);
    } else {
        g_waited = true;                  /* a simulated fault ended the process that came in (#288) */
    }
    if (g_diverged) {
        g_pick_stop = STOP_DIVERGED;
        return false;
    }
    g_step = step + 1;
    g_insn = 1;
    g_seg_hits = 0;
    if (!pick_next()) return false;
    if (!deliver_signals()) return false;
    return start_segment();
}

/* A replay target at the very start of the segment (entry handled, nothing
 * executed yet) is reached without running any instruction. */
static bool target_at_segment_start(void) {
    return g_mode == MACHINE_REPLAY && g_has_target && g_target_insn == 1 &&
           g_step == g_target_step + 1 && g_insn == 1;
}

/* Checks made when an entry arrives, before it is handled. Returns true (and
 * fills g_stop) when the machine must stop here. */
static bool stop_at_entry(void) {
    if (g_mode == MACHINE_REPLAY) {
        if (g_has_target && g_step == g_target_step && g_target_insn == 0) {
            stop_here(STOP_TARGET, 0);
            return true;
        }
        if (g_has_target && g_target_insn > 0 && g_step > g_target_step) {
            /* The segment ended before the requested instruction. */
            stop_here(STOP_END, 0);
            return true;
        }
        if (g_step >= g_max_step) {
            stop_here(STOP_END, 0);
            return true;
        }
        return false;
    }
    /* Live. */
    if (g_stop_request) {
        g_stop_request = false;
        stop_here(STOP_REQUEST, 0);
        return true;
    }
    if (machine_entry_is_fault() && !ksig_fault_handled(g_cur, machine_fault_signal())) {
        stop_here(STOP_FAULT, machine_fault_signal());
        return true;
    }
    if (g_pending.vector == VEC_SYSCALL && g_cur->context.rax == SYS_BREAK) {
        stop_here(STOP_BREAK, g_cur->context.rdi);
        return true;
    }
    uint64_t fz;
    if (fuzz_stop_wanted(&fz)) {               /* an iteration ended (#267) */
        stop_here(STOP_FUZZ, fz);
        return true;
    }
    if (exit_ends_machine()) {
        stop_here(STOP_EXITED, g_cur->context.rdi);
        return true;
    }
    return false;
}

/* An entry at the matched preemption point (#245), during replay. */
static void preemption_entry(void) {
    g_pending.vector = VEC_TIMER;
    g_pending.error = 0;
    g_pending.cr2 = 0;
    g_insn = 0;
    g_at_entry = true;
    preempt_take_flags(&g_cur->context);
    preempt_disarm();
    g_pm_stepping = false;
    if (g_bp_reported && g_bp_rip == g_cur->context.rip) {
        g_over_pid = (uint32_t)g_cur->pid;
        g_over_rip = g_bp_rip;
    }
}

/* Replay stopped inside a segment after the instruction whose trap ends it. */
static bool entry_at_owed_trap(void) {
    g_owed_trap = false;
    g_pending.vector = VEC_DEBUG;
    g_pending.error = 0;
    g_pending.cr2 = 0;
    g_insn = 0;
    g_at_entry = true;
    if (g_entry_hook) g_entry_hook(g_entry_hook_ctx, g_step);
    return !stop_at_entry();
}

/* Replay stopped inside a segment exactly at the armed preemption point: the
 * point becomes the entry. False (g_stop filled) when the machine stops at
 * it. */
static bool entry_at_preemption_point(void) {
    preemption_entry();
    if (g_entry_hook) g_entry_hook(g_entry_hook_ctx, g_step);
    return !stop_at_entry();
}

/* A segment that would start at its own preemption point takes that entry
 * now, without running (again if the next one does too). False (g_stop
 * filled) when the machine stops. */
static bool take_points_at_start(void) {
    while (g_point_at_start) {
        g_point_at_start = false;
        if (!entry_at_preemption_point()) return false;
        if (!complete_entry()) {
            stop_here(g_pick_stop, g_pick_stop == STOP_SIGNAL ? g_stop_signal : 0);
            return false;
        }
        if (target_at_segment_start()) {
            stop_here(STOP_TARGET, 0);
            return false;
        }
    }
    return true;
}

/* Whether the entry being handled ends the process's turn. A recording has it
 * in its schedule; a state kept to branch from (#292) has to keep it. */
bool machine_turn_over(void) { return g_need_resched; }
void machine_set_turn_over(bool on) { g_need_resched = on; }

/* ---- Public run entry points (monitor stack) ---- */

void machine_start(void) {
    g_diverged = false;
    g_point_at_start = false;
    g_cur = proc_next_ready(0);
    if (!g_cur) {
        stop_here(STOP_IDLE, 0);
        return;
    }
    g_started = false;
    g_mode = MACHINE_LIVE;
    enter();
}

void machine_resume(void) {
    g_diverged = false;
    g_ic_late = false;
    g_point_at_start = false;
    /* Console input typed while the machine was stopped is not delivered. */
    if (g_mode == MACHINE_LIVE) {
        tty_discard_pending();
        net_discard_pending();
    }
    if (!g_cur) {
        /* Stopped while everything waited: wait again, then run. */
        if (!pick_next() || !deliver_signals() || !start_segment()) {
            stop_here(g_pick_stop, g_pick_stop == STOP_SIGNAL ? g_stop_signal : 0);
            return;
        }
        if (target_at_segment_start()) {
            stop_here(STOP_TARGET, 0);
            return;
        }
        enter();
        return;
    }
    if (!g_at_entry) {
        uint64_t rip;
        if (g_owed_trap) {
            if (!entry_at_owed_trap()) return;
        } else if (g_mode == MACHINE_REPLAY && preempt_armed_for(g_cur, &rip) && g_cur->context.rip == rip &&
            preempt_check(g_cur, &g_cur->context) == PM_MATCH) {
            /* Stopped exactly at the recorded preemption point: it is the
             * entry (#245), handled below. */
            if (!entry_at_preemption_point()) return;
        } else {
            /* Stopped inside a segment (single-step target or breakpoint):
             * keep executing it, stepping over an execution breakpoint. */
            plan_segment();
            g_step_over = true;
            enter();
            return;
        }
    }
    if (g_mode == MACHINE_REPLAY && g_has_target &&
        g_step == g_target_step && g_target_insn == 0) {
        stop_here(STOP_TARGET, 0);
        return;
    }
    if (!complete_entry()) {
        stop_here(g_pick_stop, g_pick_stop == STOP_SIGNAL ? g_stop_signal : 0);
        return;
    }
    if (target_at_segment_start()) {
        stop_here(STOP_TARGET, 0);
        return;
    }
    enter();
}

/* ---- Trap dispatch ---- */

static void on_timer(void) {
    g_ticks++;
    g_last_tick = rdtsc();
    if (g_mode == MACHINE_LIVE) {
        if (!det_on()) {                       /* a seeded run counts its own work (#283) */
            if (++g_slice >= MACHINE_SLICE_TICKS) g_need_resched = true;
            tt_on_tick();
        }
        fuzz_tick();
        tty_poll_uart();
        net_poll_nic();
        if (serial_rx_ready(PORT_GDB) || serial_rx_ready(PORT_MCP)) g_stop_request = true;
    }
    pic_eoi(0);
}

/* A deadline (a waiting process's, or a signal timer's) has passed. */
static bool deadline_due(void) {
    if (!any_deadline()) return false;
    uint64_t now = clock_now_unrecorded();
    for (uint32_t i = 0; i < proc_count(); i++) {
        process_t* p = proc_at(i);
        if (p->state == PROCESS_STATE_BLOCKED && p->wait_deadline && p->wait_deadline <= now) return true;
        uint64_t d;
        if (ksig_next_deadline(p, &d) && d <= now) return true;
    }
    uint64_t d;
    return sim_deadline(&d) && d <= now;
}

/* Recording, a timer interrupt in user mode: does the machine want an entry
 * here (#245)? The slice expired and another process is ready, a deadline
 * passed, a keyframe is due, or a debugger asked to stop. */
static bool async_entry_wanted(void) {
    if (g_mode != MACHINE_LIVE || !g_cur) return false;
    if (det_on()) return g_stop_request || tty_pending() || net_pending();
    if (g_stop_request || tt_entry_wanted() || tty_pending() || net_pending() || fuzz_timed_out()) return true;
    if (g_need_resched && !fuzz_pinned()) {      /* fuzzing: the test case owns the schedule */
        process_t* next = proc_next_ready(g_cur);
        if (next && next != g_cur) return true;
    }
    return deadline_due();
}

/* A seeded quantum ended between two instructions (#283): is there anything an
 * entry here would do? */
static bool det_entry_wanted(void) {
    process_t* next = proc_next_ready(g_cur);
    return (next && next != g_cur) || tt_entry_wanted() || deadline_due();
}

static void kernel_trap(trap_frame_t* f) {
    /* The words at the top of the kernel stack: after a call through a bad
     * pointer, the first is the caller's return address. */
    const uint64_t* sp = (const uint64_t*)f->rsp;
    if (f->rsp >= LP_KERNEL_VMA || f->rsp >= LP_DIRECT_MAP) {
        kprintf("kernel stack at %lx: %lx %lx %lx %lx %lx %lx\n", f->rsp, sp[0], sp[1], sp[2], sp[3],
                sp[4], sp[5]);
    }
    panic("trap %lu in kernel mode: err %lx rip %lx cr2 %lx",
          f->vector, f->error, f->rip, read_cr2());
}

/* Save the interrupted registers without the debugger's trap and resume flags. */
static void save_segment_state(const trap_frame_t* f) {
    ctx_from_frame(&g_cur->context, f);
    g_cur->context.rflags &= ~(RFLAGS_TF | RFLAGS_RF);
    if (g_user_tf) g_cur->context.rflags |= RFLAGS_TF;      /* the program's stays */
}

/* Is this #DB the program's own, an entry in the recording too? A step for its
 * tracer is. So is every #DB while no one here single-steps: its trap flag, or
 * int1. While we do, its flag is followed through POPF, which sets it. */
static bool program_trap(const trap_frame_t* f, uint64_t dr6) {
    uint8_t op = 0;
    if (!(dr6 & 0x400F)) return uaccess_read(g_cur->address_space, f->rip - 1, &op, 1) && op == 0xF1;
    if (!(dr6 & (1ULL << 14))) return false;
    if (ptrace_stepping(g_cur)) return true;
    if (!g_our_tf) return true;
    bool own = g_user_tf;
    uint64_t flags = 0;
    uaccess_read(g_cur->address_space, g_step_from, &op, 1);
    if (op == 0x9D && f->rip == g_step_from + 1 && uaccess_read(g_cur->address_space, f->rsp - 8, &flags, 8)) {
        g_user_tf = (flags & RFLAGS_TF) != 0;
    }
    return own;
}

/* A string instruction traps after each iteration, with rip still on it: it is
 * one instruction, complete when rip has moved on (#284). */
static bool mid_string(uint64_t from, uint64_t rip) {
    return from == rip && preempt_rep_len(g_cur, rip) != 0;
}

/* The trial steps are over: does the counter agree? */
static void ic_verdict(void) {
    uint64_t done = 0;
    g_ic_trust = ic_completed(&done) && done == g_insn - 1 ? 1 : -1;
    if (g_ic_trust < 0) {
        kprintf("replay: the instruction counter says %lu after %lu instructions; not used\n", done, g_insn - 1);
    }
    plan_segment();
}

/* Before returning to user mode: the target is near, step from here on. */
static void ic_check(trap_frame_t* f) {
    uint64_t done;
    if (!g_ic_near || !ic_completed(&done)) return;
    if (done < g_ic_near) {
        /* The interrupt counts the returns to user mode too, so it comes
         * early by that many: ask for another if that is worth it. */
        if (!g_ic_rang) return;
        g_ic_rang = false;
        if (g_ic_near - done > IC_TRIAL) {
            g_insn = done + 1;
            ic_start(g_ic_near - done);
            if (g_ic_on) return;
        }
    }
    g_ic_near = 0;
    g_ic_on = false;
    pmu_insn_stop();
    g_insn = done + 1;
    if (g_insn >= g_target_insn) {
        g_ic_late = true;
        save_segment_state(f);
        stop_here(STOP_END, 0);
        machine_exit();
    }
    if (!g_our_tf) g_user_tf = (f->rflags & RFLAGS_TF) != 0;
    g_stepping = g_our_tf = true;
    step_begins(f);
    f->rflags |= RFLAGS_TF;
}

/* #DB from user mode during replay: single-step counting, a hardware
 * breakpoint or watchpoint (#228), the armed preemption point (#245), or the
 * program's own. */
typedef enum { DB_RESUME, DB_POINT, DB_PROGRAM } on_debug_t;
static on_debug_t on_debug(trap_frame_t* f) {
    uint64_t raw = debug_cause(f);
    bool stepped = (raw & (1ULL << 14)) != 0;
    bool pm_hit = g_pm_slot >= 0 && (raw & (1ULL << g_pm_slot)) != 0;
    /* Only enabled breakpoints count: B0-B3 may report matches that DR7
     * does not enable (Intel SDM 17.2.3). */
    uint64_t dr6 = (raw & ~0xFULL) | (raw & g_dr_enabled);
    uint64_t from = g_step_from;
    g_owed_trap = program_trap(f, raw);
    step_begins(f);
    bool skip = false;
    bool whole = stepped && !mid_string(from, f->rip);
    if (stepped) {
        g_stepping_over = false;
        g_bp_reported = false;
    }
    if (whole && g_stepping) {
        g_insn++;
        if (g_count_insns) g_counted++;
        if (g_insn_hook) g_insn_hook(g_insn_hook_ctx, g_cur, f->rip);
    }
    if (dr6 & 0xF) {
        /* QEMU's TCG keeps a data watchpoint's hit flag until the watchpoint
         * is set again (writing its address register), and would report it
         * with every later single step. */
        for (int i = 0; i < MACHINE_MAX_HWBP; i++) {
            if (dr6 & (1ULL << i)) set_dr(i, g_dr_addr[i]);
        }
        dr6 = hit_bps(dr6);
        uint64_t done;
        uint64_t at = g_stepping ? g_insn : ic_completed(&done) ? done + 1 : 0;
        process_context_t c;
        ctx_from_frame(&c, f);
        g_hit_sig = machine_context_sig(&c);
        g_hit_rip = f->rip;
        g_seg_hits++;
        g_bp_reported = true;
        g_bp_rip = f->rip;
        if (g_hit_hook) {
            /* Searching: note the hit and keep going, stepping over an
             * execution breakpoint. The hit may also be the replay target,
             * which is checked below. */
            pmu_watch_hit();
            g_hit_hook(g_hit_hook_ctx, g_step - 1, g_seg_hits, at, dr6);
            skip = true;
            goto target_check;
        }
        save_segment_state(f);
        stop_here(STOP_BREAKPOINT, 0);
        g_stop.dr6 = dr6;
        g_stop.vector = VEC_DEBUG;
        g_stop.code = g_seg_hits;
        g_stop.insn = at;
        if (at) g_insn = at;
        machine_exit();
    }
target_check:
    if (whole && g_stepping && g_has_target && g_step == g_target_step + 1 && g_insn == g_target_insn) {
        save_segment_state(f);
        stop_here(STOP_TARGET, 0);
        machine_exit();
    }
    if (whole && g_ic_trying && g_insn >= g_ic_base + IC_TRIAL) ic_verdict();
    if (g_owed_trap) {
        g_owed_trap = false;
        return DB_PROGRAM;
    }
    uint64_t rip;
    bool armed = preempt_armed_for(g_cur, &rip);
    if (pm_hit && g_pm_moved) {
        /* Past a string instruction that could not reach the point: watch
         * the point again. */
        set_dr(g_pm_slot, rip);
        g_pm_moved = false;
        pm_hit = false;
    }
    if ((pm_hit || stepped) && armed && f->rip == rip) {
        process_context_t c;
        ctx_from_frame(&c, f);
        pm_verdict_t v = preempt_check(g_cur, &c);
        if (v == PM_STEP) {
            /* An earlier iteration of the recorded string instruction: run
             * the iterations up to the recorded count, and look again. */
            bool done = preempt_rep_forward(g_cur, &c);
            f->rcx = c.rcx;
            f->rsi = c.rsi;
            f->rdi = c.rdi;
            if (done) v = preempt_check(g_cur, &c);
        }
        if (v == PM_MATCH) return DB_POINT;
        if (preempt_cycled()) {
            /* Looping where the point cannot be reached: the replay has left
             * the recording. Verifying, the point is taken here, as at an
             * entry that comes first. */
            if (!g_lenient) {
                stop_here(STOP_DIVERGED, 0);
                machine_exit();
            }
            return DB_POINT;
        }
        uint32_t len;
        if (v == PM_NO && g_pm_slot >= 0 && (len = preempt_rep_len(g_cur, rip)) != 0) {
            /* A string instruction that cannot reach the point: let it
             * finish, with the breakpoint just past it. */
            set_dr(g_pm_slot, rip + len);
            g_pm_moved = true;
        } else if (g_pm_slot >= 0) {
            skip = true;                          /* run one step and look again */
        }
    }
    if (skip) step_over(f);
    g_our_tf = g_stepping || g_pm_stepping || g_stepping_over;
    /* Between single steps the next trap comes before anything is missed. */
    if (!g_our_tf && (g_pm_slot >= 0 || g_dr_enabled)) settle_drs();
    if (g_our_tf || g_user_tf) f->rflags |= RFLAGS_TF;
    else f->rflags &= ~RFLAGS_TF;
    return DB_RESUME;
}

/* Replay: f is exactly at the armed preemption point (#245). */
/* The process resumes at f->rip without a breakpoint having been checked
 * there (after a transparent fault, or an interrupt that is not an entry):
 * is it the armed point? A string instruction's earlier iterations run here,
 * as on_debug runs them. */
static bool preemption_point_here(trap_frame_t* f) {
    process_context_t c;
    ctx_from_frame(&c, f);
    bool here = at_armed_point(&c);
    f->rcx = c.rcx;
    f->rsi = c.rsi;
    f->rdi = c.rdi;
    return here;
}

/* Recording a seeded run, a single step of user code. True: the machine enters
 * here; *vector says as what. */
static bool det_debug(trap_frame_t* f, uint64_t* vector) {
    uint64_t raw = debug_cause(f), from = g_step_from;
    bool own = program_trap(f, raw);
    step_begins(f);
    bool end = (raw & (1ULL << 14)) && det_stepped(g_cur, from);
    if (own) return true;
    if (end) {
        if (det_entry_wanted()) {
            *vector = VEC_TIMER;
            return true;
        }
        g_det_tf = det_renew();
        g_our_tf = g_det_tf;
    }
    if (g_det_tf || g_user_tf) f->rflags |= RFLAGS_TF;
    else f->rflags &= ~RFLAGS_TF;
    return false;
}

static void dispatch(trap_frame_t* f);

void trap_dispatch(trap_frame_t* f) {
    dispatch(f);
    if ((f->cs & 3) == 3) {
        ic_check(f);
        g_ic_returns++;
    }
    /* The quantum's end came near while the CPU ran free: from here on it
     * steps. (Whether or not the counter's interrupt has arrived.) */
    if (g_mode == MACHINE_LIVE && det_on() && (f->cs & 3) == 3 && !g_det_tf && det_near()) {
        if (!g_our_tf) g_user_tf = (f->rflags & RFLAGS_TF) != 0;
        g_det_tf = g_our_tf = true;
        step_begins(f);
        f->rflags |= RFLAGS_TF;
    }
}

/* A replay came into the kernel without a debug trap: are its breakpoints still there? */
static void check_drs(void) {
    if (g_mode != MACHINE_REPLAY || (g_pm_slot < 0 && !g_dr_enabled)) return;
    if (restore_drs()) g_dr_silent++;
    settle_drs();
}

static void dispatch(trap_frame_t* f) {
    uint64_t entered = rdtsc();
    bool from_user = (f->cs & 3) == 3;
    uint64_t vector = f->vector, error = f->error;
    bool irq_at_point = false;
    if (f->vector == VEC_NMI) {
        /* The branch counter's overflow (#245): the point is near, arm its
         * breakpoint. Any other NMI is ignored. */
        if (pmu_take_overflow()) {
            if (g_mode == MACHINE_LIVE && det_on()) det_overflow();
            if (g_pm_deferred) {
                g_pm_deferred = false;
                arm_point_now();
                if (g_pm_stepping && !g_our_tf) {
                    /* No slot was free (gdb takes three for itself): step to
                     * the point, from this very instruction on. */
                    trap_frame_t* u = from_user ? f : frame_slot();
                    g_user_tf = (u->rflags & RFLAGS_TF) != 0;
                    g_our_tf = true;
                    step_begins(u);
                    u->rflags |= RFLAGS_TF;
                }
            }
        }
        if (pmu_insn_take_overflow() && g_ic_near) {
            g_ic_rang = true;
            if (!from_user) {
                /* It came inside the kernel, perhaps after the look at the
                 * counter on the way out: trap once more at once. */
                g_our_tf = true;
                frame_slot()->rflags |= RFLAGS_TF;
            }
        }
        return;
    }
    if (f->vector == VEC_TIMER) {
        on_timer();
        /* In user mode, the interrupted instruction becomes an entry when
         * the machine wants one (#245). A replay resumes it, unless it is
         * the armed point (no breakpoint is checked on the instruction an
         * IRET returns to, on QEMU 10's TCG). */
        if (!from_user) return;
        check_drs();
        if (!async_entry_wanted()) {
            bool here = g_mode == MACHINE_REPLAY && preemption_point_here(f);
            if (g_mode == MACHINE_REPLAY && !here) {
                process_context_t c;
                ctx_from_frame(&c, f);
                here = preempt_tick(g_cur, &c) && preempt_cycled();   /* it left the recording */
                if (here && !g_lenient) {
                    stop_here(STOP_DIVERGED, 0);
                    machine_exit();
                }
            }
            if (!here) {
                clock_interrupted(entered);
                return;
            }
            irq_at_point = true;
        }
        error = 0;
    } else if (f->vector >= VEC_IRQ_BASE && f->vector < VEC_IRQ_BASE + 16) {
        pic_eoi((uint8_t)(f->vector - VEC_IRQ_BASE));
        return;
    }
    if (!from_user) {
        /* The kernel sets no breakpoints of its own. A #DB here is the second
         * half of a user instruction that both completed a single step and hit
         * a data watchpoint: real CPUs report the two in one #DB, QEMU's TCG
         * delivers a second one at the first instruction of the handler for
         * the first. DR6 already holds both causes for that handler, so return
         * without touching it. */
        if (f->vector == VEC_DEBUG) {
            cpu_probe_trap(f);
            return;
        }
        if (cpu_msr_probe_recover(f) || (f->vector == 6 && cpu_probe_trap(f))) return;
        kernel_trap(f);
    }

    if (!g_our_tf) g_user_tf = (f->rflags & RFLAGS_TF) != 0;
    bool preempted = irq_at_point;
    bool handled = false;
    if (f->vector == VEC_PAGE_FAULT && (f->error & 0x3) == 0x3) {
        /* A user write to a present page: a snapshot-COW capture is invisible
         * to the program and is not a step. */
        uint64_t cr2 = read_cr2();
        handled = vmm_user_write_fault(g_cur->address_space, cr2);
    }
    if (!handled && f->vector == VEC_PAGE_FAULT && !(f->error & 0x1)) {
        /* First touch of a page in a region that allows the access (#239):
         * a function of the program and of which pages are present, so like
         * a capture it is not a step. */
        handled = vm_fault_in(g_cur->address_space, read_cr2(), (f->error & 0x2) != 0);
    }
    if (handled) {
        check_drs();
        /* The faulting instruction runs again, but a recording may have been
         * preempted in between, with the page in place (#245). */
        if (!preemption_point_here(f)) {
            clock_interrupted(entered);
            return;
        }
        preempted = true;
    }
    if (f->vector == 6 && cpu_int1_undefined()) {
        uint8_t op = 0;
        if (uaccess_read(g_cur->address_space, f->rip, &op, 1) && op == 0xF1) {
            f->rip++;                  /* the trap it should have been */
            vector = VEC_DEBUG;
        }
    }
    if (f->vector == VEC_DEBUG && cpu_int1_stays() && !(read_dr6() & 0x400F)) {
        uint8_t op = 0;
        if (uaccess_read(g_cur->address_space, f->rip, &op, 1) && op == 0xF1) f->rip++;
    }
    if (f->vector == VEC_DEBUG && g_mode == MACHINE_REPLAY) {
        on_debug_t d = on_debug(f);
        if (d == DB_RESUME) return;
        preempted = d == DB_POINT; /* the recorded preemption point (#245) */
    }

    if (f->vector == VEC_DEBUG && g_mode == MACHINE_LIVE && g_det_tf) {
        if (!det_debug(f, &vector)) return;
        if (vector == VEC_TIMER) error = 0;
    }

    /* The end of a segment that should have come to its point, or that a
     * breakpoint or watchpoint was on. */
    uint64_t missed;
    if (g_dr_enabled || (g_mode == MACHINE_REPLAY && !preempted && preempt_armed(&missed))) check_drs();

    /* A kernel entry: one step of the machine. */
    if (g_ic_near) g_ic_late = true;       /* no interrupt before the segment's end */
    if (g_ic_measure && !ic_completed(&g_ic_measured)) g_ic_measured = 0;
    g_ic_near = 0;
    g_ic_trying = false;
    g_ic_on = false;
    g_entered_tsc = entered;
    const process_t* before = g_cur;
    g_emulated = EMUL_NONE;
    g_waited = false;
    save_segment_state(f);
    if (vector == VEC_LINUX_SYSCALL && (g_stepping || g_stepping_over || g_pm_stepping || g_det_tf || ptrace_stepping(g_cur))) {
        /* SYSCALL saved RFLAGS in r11, with the trap flag a debugger's or
         * a preemption point's single step set: not the program's. */
        g_cur->context.r11 &= ~(RFLAGS_TF | RFLAGS_RF);
    }
    if (vector == VEC_LINUX_SYSCALL && g_rf_over) g_cur->context.r11 &= ~RFLAGS_RF;
    g_rf_over = false;
    g_stepping_over = false;
    g_stepping = false;
    g_det_tf = false;
    g_pending.vector = vector;
    g_pending.error = error;
    g_pending.cr2 = vector == VEC_PAGE_FAULT ? read_cr2() : 0;
    g_insn = 0;
    g_at_entry = true;

    if (g_mode == MACHINE_LIVE) {
        g_started = true;
        if (det_on() && det_entry()) g_need_resched = true;
        /* Journaled before a keyframe can close the epoch: the point is
         * the epoch's last step. */
        if (vector == VEC_TIMER && !g_norecord) preempt_record(g_cur, g_step);
        fuzz_on_entry(g_cur, vector);   /* fuzzing: countdowns, kernel-entry edges (#268) */
        tt_on_live_entry();        /* keyframes and writeback happen here */
        if (vector == VEC_LINUX_SYSCALL) clock_enter(g_cur, entered, CLOCK_CALL);
    } else {
        uint64_t pm_step;
        if (preempted) {
            preemption_entry();
        } else if (preempt_armed(&pm_step)) {
            /* A real entry before the recorded preemption point: the replay
             * has left the recording. */
            kio_note_diverged(IOREC_PREEMPT, pm_step);
            preempt_disarm();
            if (!g_lenient) {
                stop_here(STOP_DIVERGED, 0);
                machine_exit();
            }
            /* Verifying: take the point just before this entry (the system
             * call runs again when the process resumes), keeping the
             * recording's steps. */
            if (vec_is_syscall(vector)) g_cur->context.rip -= 2;   /* syscall, int 0x80 */
            g_pending.vector = VEC_TIMER;
            g_pending.error = 0;
            g_pending.cr2 = 0;
        }
        if (g_entry_hook) g_entry_hook(g_entry_hook_ctx, g_step);
    }
    if (stop_at_entry()) machine_exit();
    if (!complete_entry()) {
        stop_here(g_pick_stop, g_pick_stop == STOP_SIGNAL ? g_stop_signal : 0);
        machine_exit();
    }
    if (target_at_segment_start()) {
        stop_here(STOP_TARGET, 0);
        machine_exit();
    }
    if (!take_points_at_start()) machine_exit();
    load_current(f);
    if (g_mode != MACHINE_LIVE) return;
    if (g_cur != before || g_waited) clock_break();
    else if (g_emulated != EMUL_NONE) clock_leave(g_cur, g_emulated == EMUL_CPUID ? CLOCK_CPUID : CLOCK_READ);
    else if (vector == VEC_LINUX_SYSCALL) clock_leave(g_cur, CLOCK_CALL);
    else if (vector == VEC_TIMER) clock_interrupted(entered);   /* a keyframe, say */
    else clock_break();
}
