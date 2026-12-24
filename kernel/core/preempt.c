/* Laplace core: preemption at any user instruction, without a counter (#245).
 * See include/core/preempt.h and include/pmatch.h. */

#include "core/preempt.h"
#include "core/kio.h"
#include "core/machine.h"
#include "core/mm.h"
#include "core/proc.h"
#include "core/fpu.h"
#include "core/files.h"
#include "core/console.h"
#include "core/pmu.h"
#include "core/cpu.h"
#include "core/clock.h"
#include "iorec.h"
#include "crc32_ieee.h"

void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);
int   memcmp(const void* a, const void* b, size_t n);

static pm_builder_t    g_b;
static uint8_t*        g_buf;            /* a record's payload (8-byte aligned) */
static uint32_t        g_cap;
static bool            g_armed;
static uint32_t        g_pid;
static uint64_t        g_step;
static pm_view_t       g_view;
static uint32_t        g_hint;
static bool            g_stepped;        /* the armed point needed string-instruction steps */
static preempt_stats_t g_stats;
static uint8_t         g_scratch[PM_PAGE] __attribute__((aligned(8)));
/* Replay: the process's whole state at the last power-of-two check, to
 * notice a loop that cannot reach the point (see preempt_cycled). */
static struct {
    uint64_t checks;
    bool     have, have_mem, cycled;
    uint64_t regs[PM_NREGS], fs, gs;
    uint32_t fpu, mem;
} g_cyc;
/* The same at timer ticks, wherever the process is (see preempt_tick). */
#define TICKS_BEFORE   64                /* most points come sooner */
#define TICKS_SAME     2048              /* this long at one state: an instruction that jumps to itself */
#define BRANCHES_PAST  (1ULL << 20)
static struct {
    uint64_t ticks, saved, tsc;
    bool     have, have_mem, moved;
    uint64_t regs[PM_NREGS], fs, gs;
    uint32_t fpu, mem;
} g_tick;

static void* alloc(uint64_t n) { return kmalloc(n); }
static void release(void* p) { kfree(p); }

void preempt_init(void) { pm_builder_init(&g_b, alloc, release); }
const preempt_stats_t* preempt_stats(void) { return &g_stats; }

static void reserve(uint32_t n) {
    if (n <= g_cap) return;
    uint32_t cap = g_cap ? g_cap : 4096;
    while (cap < n) cap *= 2;
    if (g_buf) kfree(g_buf);
    g_buf = (uint8_t*)kmalloc(cap);
    if (!g_buf) panic("preempt: out of memory for a %u-byte record", n);
    g_cap = cap;
}

static void ctx_regs(const process_context_t* c, uint64_t* r) {
    r[PM_RAX] = c->rax; r[PM_RBX] = c->rbx; r[PM_RCX] = c->rcx; r[PM_RDX] = c->rdx;
    r[PM_RSI] = c->rsi; r[PM_RDI] = c->rdi; r[PM_RBP] = c->rbp; r[PM_RSP] = c->rsp;
    r[PM_R8] = c->r8;   r[PM_R9] = c->r9;   r[PM_R10] = c->r10; r[PM_R11] = c->r11;
    r[PM_R12] = c->r12; r[PM_R13] = c->r13; r[PM_R14] = c->r14; r[PM_R15] = c->r15;
    r[PM_RIP] = c->rip; r[PM_RFLAGS] = c->rflags;
}

/* The instruction bytes at rip (fewer at the end of the mapped code). */
static uint32_t insn_at(process_t* p, uint64_t rip, uint8_t* b) {
    if (uaccess_read(p->address_space, rip, b, 15)) return 15;
    uint32_t n = (uint32_t)(PM_PAGE - (rip & (PM_PAGE - 1)));
    if (n > 15) n = 15;
    return uaccess_read(p->address_space, rip, b, n) ? n : 0;
}

static uint32_t fpu_crc_of(process_t* p) {
    machine_fpu_flush();
    return fpu_checksum(0, proc_arch(p)->fpu);
}

/* A candidate: the process and its rip. */
typedef struct {
    process_t* p;
    uint64_t   rip;
} cand_t;

static uint32_t fpu_crc(void* ctx) { return fpu_crc_of(((cand_t*)ctx)->p); }

static uint32_t insn_cb(void* ctx, uint8_t* buf) {
    cand_t* c = (cand_t*)ctx;
    return insn_at(c->p, c->rip, buf);
}

/* ---- Recording ---- */

typedef struct {
    bool ok;
    bool current;      /* the space is loaded: flush the cleared entries */
} walk_t;

/* A page the CPU marked dirty, or one mapped on demand: hash it, and clear
 * the marks for the next record. */
static void dirty_page(void* ctx, uint64_t va, pte_t* pte) {
    walk_t* w = (walk_t*)ctx;
    if (!(*pte & PAGE_USER) || !(*pte & (PAGE_DIRTY | PAGE_PM_NEW))) return;
    if (!pm_builder_add(&g_b, va, (const uint8_t*)P2V(*pte & LP_PTE_ADDR_MASK))) w->ok = false;
    *pte &= ~(pte_t)(PAGE_DIRTY | PAGE_PM_NEW);
    if (w->current) vmm_flush_tlb_page(va);
}

void preempt_record(process_t* p, uint64_t step) {
    pm_builder_reset(&g_b);
    walk_t w = { true, vmm_get_current_space() == p->address_space };
    vmm_for_each_pte(p->address_space, dirty_page, &w);
    if (!w.ok) panic("preempt: out of memory hashing pages");

    pm_record_t h;
    memset(&h, 0, sizeof(h));
    h.pid = (uint32_t)p->pid;
    ctx_regs(&p->context, h.regs);
    h.fs_base = proc_arch(p)->fs_base;
    h.gs_base = proc_arch(p)->gs_base;
    h.fpu_crc = fpu_crc_of(p);
    uint8_t insn[15];
    h.rep = pm_is_rep_string(insn, insn_at(p, p->context.rip, insn)) ? 1 : 0;
    uint64_t branches;
    if (pmu_segment_count(&branches)) h.branches = branches + 1;   /* 0 stays "no counter" */

    uint32_t n = pm_encoded_size(&g_b);
    reserve(n);
    pm_encode(&h, &g_b, g_buf, g_cap);
    kio_record(IOREC_PREEMPT, step, pm_digest(g_buf, n), g_buf, n);
    g_stats.recorded++;
    g_stats.recorded_rep += h.rep;
    g_stats.record_pages += g_b.npages;
}

/* ---- Replay ---- */

void preempt_disarm(void) { g_armed = false; }

bool preempt_armed(uint64_t* step) {
    if (g_armed && step) *step = g_step;
    return g_armed;
}

static bool g_counter = true;
bool preempt_use_counter(bool on) {
    bool was = g_counter;
    g_counter = on;
    return was;
}

/* The armed point's segment so far, if the counter is there and to be used. */
static bool counted(uint64_t* branches) { return g_counter && pmu_segment_count(branches); }

uint64_t preempt_defer(void) {
    uint64_t n = g_armed && g_counter && pmu_counting() ? pm_branch_defer(g_view.hdr.branches) : 0;
    if (n) g_stats.deferred++;
    return n;
}

bool preempt_armed_for(const process_t* p, uint64_t* rip) {
    if (!g_armed || !p || (uint32_t)p->pid != g_pid) return false;
    *rip = g_view.hdr.regs[PM_RIP];
    return true;
}

preempt_arm_t preempt_arm(process_t* p, uint64_t step) {
    g_armed = false;
    uint64_t args;
    uint32_t len = 0;
    while (!kio_record_next(IOREC_PREEMPT, step, &args, g_buf, g_cap, &len)) {
        if (len <= g_cap) return PREEMPT_NONE;
        reserve(len);
    }
    if (pm_digest(g_buf, len) != args || !pm_decode(g_buf, len, &g_view) || !p ||
        g_view.hdr.pid != (uint32_t)p->pid) {
        kio_note_diverged(IOREC_PREEMPT, step);
        return PREEMPT_BAD;
    }
    g_armed = true;
    g_pid = g_view.hdr.pid;
    g_step = step;
    memset(&g_cyc, 0, sizeof(g_cyc));
    memset(&g_tick, 0, sizeof(g_tick));
    g_hint = 0;
    g_stepped = false;
    return PREEMPT_ARMED;
}

uint32_t preempt_rep_len(process_t* p, uint64_t rip) {
    uint8_t insn[15];
    pm_rep_t r;
    return pm_rep_decode(insn, insn_at(p, rip, insn), &r) ? r.len : 0;
}

bool preempt_rep_forward(process_t* p, process_context_t* c) {
    uint8_t insn[15];
    pm_rep_t r;
    if (!g_armed || !pm_rep_decode(insn, insn_at(p, c->rip, insn), &r) || r.addr32) return false;
    if ((r.op != PM_REP_MOVS && r.op != PM_REP_STOS) || (c->rflags & 0x400)) return false;
    uint64_t want = g_view.hdr.regs[PM_RCX];
    if (c->rcx < want) return false;
    uint64_t n = (c->rcx - want) * r.size;
    while (n) {
        uint64_t chunk = n < PM_PAGE ? n : PM_PAGE;
        if (r.op == PM_REP_MOVS) {
            /* Overlapping forward copies read what earlier elements wrote:
             * never copy further than the gap at once. */
            uint64_t gap = c->rdi > c->rsi ? c->rdi - c->rsi : 0;
            if (gap && gap < chunk) chunk = gap;
            chunk -= chunk % r.size;
            if (!chunk) chunk = r.size;
            if (!uaccess_read(p->address_space, c->rsi, g_scratch, chunk)) return false;
        } else {
            for (uint64_t i = 0; i < chunk; i++) g_scratch[i] = (uint8_t)(c->rax >> (8 * (i % r.size)));
        }
        if (!uaccess_write(p->address_space, c->rdi, g_scratch, chunk)) return false;
        c->rdi += chunk;
        if (r.op == PM_REP_MOVS) c->rsi += chunk;
        c->rcx -= chunk / r.size;
        n -= chunk;
    }
    g_stats.forwarded++;
    return true;
}

/* A page as the record saw it: present or not (uaccess_read would give an
 * untouched page as zeros, but the record tells the two apart). */
static bool read_page(void* ctx, uint64_t va, uint8_t* page) {
    vm_space_t* s = ((process_t*)ctx)->address_space;
    pte_t* pte = vmm_get_page_table(s, va, PT_LEVEL, false);
    vm_region_t* r = vmm_find_region(s, va);
    if (r && files_shared_region(r)) {                 /* mapped here yet or not */
        return files_shared_exists(r, va) && files_shared_read(r, va, page, PM_PAGE);
    }
    if (!pte || !(*pte & PAGE_PRESENT) || !(*pte & PAGE_USER)) return false;
    memcpy(page, P2V(*pte & LP_PTE_ADDR_MASK), PM_PAGE);
    return true;
}

static void mem_page(void* ctx, uint64_t va, uint64_t phys, pte_t pte) {
    (void)pte;
    uint32_t* crc = (uint32_t*)ctx;
    *crc = crc32_ieee(*crc, &va, sizeof(va));
    *crc = crc32_ieee(*crc, P2V(phys), PM_PAGE);
}

/* A candidate that is not the point. From the 1024th on, every 2^k-th has
 * its state compared with the previous 2^k-th: registers first, the user
 * memory only when they are the same. The same state at two moments means
 * the process, which runs alone and without an entry until its point,
 * repeats what it did in between forever and never reaches a state it did
 * not already show (a keyframe restored wrongly, say, under a loop that
 * waits for a signal). Only checks at the point's breakpoint or after a step
 * count: each is another execution of the instruction. */
static void note_miss(process_t* p, const pm_state_t* s) {
    uint64_t n = ++g_cyc.checks;
    if (n < 1024 || (n & (n - 1))) return;
    uint32_t fpu = fpu_crc_of(p);
    bool same = g_cyc.have && g_cyc.fs == s->fs_base && g_cyc.gs == s->gs_base && g_cyc.fpu == fpu &&
                memcmp(g_cyc.regs, s->regs, sizeof(g_cyc.regs)) == 0;
    uint32_t mem = 0;
    if (same) vmm_for_each_page(p->address_space, mem_page, &mem);
    if (same && g_cyc.have_mem && g_cyc.mem == mem) g_cyc.cycled = true;
    memcpy(g_cyc.regs, s->regs, sizeof(g_cyc.regs));
    g_cyc.fs = s->fs_base;
    g_cyc.gs = s->gs_base;
    g_cyc.fpu = fpu;
    g_cyc.mem = mem;
    g_cyc.have = true;
    g_cyc.have_mem = same;
}

void preempt_take_flags(process_context_t* c) {
    if (g_armed) c->rflags = (c->rflags & ~PM_RFLAGS_MASK) | (g_view.hdr.regs[PM_RFLAGS] & PM_RFLAGS_MASK);
}

bool preempt_cycled(void) {
    if (!g_armed || !g_cyc.cycled) return false;
    kio_note_diverged(IOREC_PREEMPT, g_step);
    return true;
}

/* With the counter: far more branches than the point had. Without it: the whole
 * state of an earlier tick again, with another state in between. (Two ticks can
 * come without an instruction between them, so the same state alone says
 * nothing.) */
bool preempt_tick(process_t* p, const process_context_t* c) {
    if (!g_armed || g_cyc.cycled || !p || (uint32_t)p->pid != g_pid) return false;
    uint64_t branches = 0;
    if (g_view.hdr.branches && counted(&branches)) {
        g_cyc.cycled = branches > g_view.hdr.branches + BRANCHES_PAST;
        return g_cyc.cycled;
    }
    /* Ticks held back (by a busy host, or while the machine was stopped) come
     * in a burst, and the process gets nowhere in between. */
    uint64_t now = rdtsc();
    if (now - g_tick.tsc < clock_base()->tsc_hz / (2 * MACHINE_TIMER_HZ)) return false;
    g_tick.tsc = now;
    uint64_t n = ++g_tick.ticks;
    if (n < TICKS_BEFORE) return false;
    uint64_t regs[PM_NREGS];
    memset(regs, 0, sizeof(regs));
    ctx_regs(c, regs);
    uint64_t fs = proc_arch(p)->fs_base, gs = proc_arch(p)->gs_base;
    if (g_tick.have) {
        if (g_tick.fs != fs || g_tick.gs != gs || memcmp(g_tick.regs, regs, sizeof(regs)) != 0) {
            g_tick.moved = true;
        } else if ((g_tick.moved || n - g_tick.saved >= TICKS_SAME) && g_tick.fpu == fpu_crc_of(p)) {
            uint32_t mem = 0;
            vmm_for_each_page(p->address_space, mem_page, &mem);
            if (g_tick.have_mem && g_tick.mem == mem) {
                g_cyc.cycled = true;
                return true;
            }
            g_tick.mem = mem;
            g_tick.have_mem = true;
            g_tick.moved = false;
            g_tick.saved = n;
        }
    }
    if ((n & (n - 1)) == 0) {
        memcpy(g_tick.regs, regs, sizeof(regs));
        g_tick.fs = fs;
        g_tick.gs = gs;
        g_tick.fpu = fpu_crc_of(p);
        g_tick.saved = n;
        g_tick.have = true;
        g_tick.have_mem = g_tick.moved = false;
    }
    return false;
}

static pm_verdict_t check(process_t* p, const process_context_t* c, bool pass) {
    if (!g_armed || (uint32_t)p->pid != g_pid || c->rip != g_view.hdr.regs[PM_RIP]) return PM_NO;
    uint64_t branches = 0;
    bool have = counted(&branches);
    if (pm_branch_gate(g_view.hdr.branches, have, branches) == PM_BR_EARLY) {
        g_stats.skipped++;                  /* an earlier iteration: the counter says so */
        return PM_NO;
    }
    g_stats.candidates++;
    pm_state_t s;
    memset(&s, 0, sizeof(s));
    ctx_regs(c, s.regs);
    s.fs_base = proc_arch(p)->fs_base;
    s.gs_base = proc_arch(p)->gs_base;
    cand_t cand = { p, c->rip };
    s.insn = insn_cb;
    s.fpu_crc = fpu_crc;
    s.ctx = &cand;
    pm_mem_t mem = { read_page, p };
    pm_verdict_t v = pm_check(&g_view, &s, &mem, g_scratch, &g_hint);
    if (v == PM_STEP) g_stepped = true;
    if (v == PM_NO && pass) note_miss(p, &s);
    if (v == PM_MATCH) {
        g_stats.matched++;
        /* A point the record places inside a string instruction, whether the
         * replay stepped its iterations or met it at the instruction itself
         * (interrupted before its first iteration): the same kind as
         * recorded_rep counts. */
        if (g_stepped || g_view.hdr.rep) g_stats.matched_rep++;
    }
    return v;
}

pm_verdict_t preempt_check(process_t* p, const process_context_t* c) { return check(p, c, true); }
pm_verdict_t preempt_look(process_t* p, const process_context_t* c) { return check(p, c, false); }
