/* Laplace core: in-RAM fuzzing iterations (#267). See include/core/fuzz.h
 * and, for the guest's side, include/laplace/fuzz.h. */

#include "core/fuzz.h"
#include "core/branch.h"
#include "core/machine.h"
#include "core/timetravel.h"
#include "core/kfpages.h"
#include "core/kio.h"
#include "core/proc.h"
#include "core/mm.h"
#include "core/fpu.h"
#include "core/clock.h"
#include "core/console.h"
#include "core/linux.h"
#include "core/kstate.h"
#include "divergence.h"
#include "divergence_scan.h"
#include "iorec.h"
#include "laplace/syscalls.h"
#include "laplace/fuzz.h"
#include "core/fuzzshm.h"
#include "fuzz_proto.h"

void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);
int   memcmp(const void* a, const void* b, size_t n);

#define LX_EINVAL 22
#define LX_ENOSYS 38
#define LX_EFAULT 14

static fuzz_config_t g_cfg = { 0, 0, 4096, 0, 0, false };

/* The pinned base, in RAM. */
typedef struct {
    uint32_t pid;
    uint8_t* rec;               /* proc_context_record's page */
    uint32_t len;
} base_ctx_t;

static struct {
    bool        pinned;
    uint64_t    epoch;
    uint8_t*    blob;
    uint32_t    blob_len;
    base_ctx_t* ctx;
    uint32_t    nctx;
    uint32_t    ids[DIVERGE_MAX_COMPONENTS], sums[DIVERGE_MAX_COMPONENTS];
    uint32_t    nsums;
} g_base;

static uint64_t     g_next_case;     /* the test case fuzz_snapshot hands out next */
static uint64_t     g_iter_ticks;
static bool         g_timeout;
static fuzz_stats_t g_st;
static uint8_t      g_case[FZ_INPUT_MAX] __attribute__((aligned(8)));   /* a fuzz-case.v1 */
static uint8_t      g_gen[FUZZ_INPUT_MAX];

/* The target's own coverage map (fuzz_snapshot's third argument), copied
 * into the shared one when an iteration ends. */
static uint32_t     g_cov_pid;
static uint64_t     g_cov_addr;
static uint32_t     g_prev_loc;      /* kernel-entry edges */
static uint32_t     g_base_crc;      /* the pinned machine's checksums, folded */
static bool         g_stop_host;     /* the host asked to stop */
static uint32_t     g_target_pid;    /* the process that pinned the machine */

/* The running test case's journal overrides (#268), live only. */
static struct {
    bool       on;
    uint32_t   preempt[FZ_CASE_MAX_OVERRIDES], n_preempt, i_preempt, countdown;
    int64_t    clock[FZ_CASE_MAX_OVERRIDES];
    uint32_t   n_clock, i_clock;
    uint64_t   entropy[FZ_CASE_MAX_OVERRIDES];
    uint32_t   n_entropy, i_entropy;
    fz_fault_t fault[FZ_CASE_MAX_OVERRIDES];
    uint32_t   seen[FZ_CASE_MAX_OVERRIDES];
    uint32_t   n_fault;
    uint64_t   stream;            /* entropy past the overrides */
} g_ov;

#define LAT_MAX 8192
static uint64_t g_lat[LAT_MAX];      /* reset latencies (ns), a ring */
static uint32_t g_nlat;

void fuzz_configure(const fuzz_config_t* cfg) {
    g_cfg = *cfg;
    if (!g_cfg.dirty_max) g_cfg.dirty_max = 4096;
}

const fuzz_stats_t* fuzz_stats(void) { return &g_st; }
bool fuzz_pinned(void) { return g_base.pinned; }
bool fuzz_enabled(void) { return g_cfg.enabled || (fzshm_present() && !branch_on()); }

/* ---- The calls ---- */

bool fuzz_entry_is_snapshot(const process_t* p, uint64_t vector) {
    if (!p) return false;
    if (vector == VEC_SYSCALL) return p->context.rax == SYS_FUZZ_SNAPSHOT;
    if (vector == VEC_LINUX_SYSCALL) return p->context.rax == LP_NR_FUZZ_SNAPSHOT;
    return false;
}

bool fuzz_entry_is_done(const process_t* p, uint64_t vector) {
    if (!p) return false;
    if (vector == VEC_SYSCALL) return p->context.rax == SYS_FUZZ_DONE;
    if (vector == VEC_LINUX_SYSCALL) return p->context.rax == LP_NR_FUZZ_DONE;
    return false;
}

static uint64_t splitmix(uint64_t* s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static uint32_t put_str(char* b, uint32_t n, uint32_t cap, const char* s) {
    while (*s && n < cap) b[n++] = *s++;
    return n;
}

static uint32_t put_u64(char* b, uint32_t n, uint32_t cap, uint64_t v) {
    char t[24];
    int k = 0;
    do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (k && n < cap) b[n++] = t[--k];
    return n;
}

/* The built-in test case i (until a host supplies them, #268): an HTTP
 * request for item i, with a few generated headers. */
static uint32_t gen_request(uint64_t i, char* b, uint32_t cap) {
    uint64_t s = i * 0x2545F4914F6CDD1DULL + 1;
    uint32_t n = 0;
    n = put_str(b, n, cap, "GET /item/");
    n = put_u64(b, n, cap, i);
    n = put_str(b, n, cap, " HTTP/1.0\r\n");
    uint32_t headers = (uint32_t)(splitmix(&s) % 4);
    for (uint32_t h = 0; h < headers; h++) {
        n = put_str(b, n, cap, "X-");
        n = put_u64(b, n, cap, splitmix(&s) % 1000);
        n = put_str(b, n, cap, ": ");
        n = put_u64(b, n, cap, splitmix(&s));
        n = put_str(b, n, cap, "\r\n");
    }
    n = put_str(b, n, cap, "\r\n");
    return n;
}

/* The next test case, as a fuzz-case.v1: from the host when it supplies
 * them, else the built-in request generator. */
static int64_t take_case(void* ctx, void* buf, uint32_t cap) {
    if (fzshm_present()) {
        int64_t n = fzshm_take((uint8_t*)buf, cap);
        if (n < 0) g_stop_host = true;
        return n < 0 ? 0 : n;
    }
    fz_case_t c;
    memset(&c, 0, sizeof(c));
    c.payload = g_gen;
    c.payload_len = gen_request(*(uint64_t*)ctx, (char*)g_gen, sizeof(g_gen));
    return fz_case_encode(&c, (uint8_t*)buf, cap);
}

static void install_overrides(const fz_case_t* c, uint32_t crc) {
    memset(&g_ov, 0, sizeof(g_ov));
    g_ov.on = true;
    g_ov.stream = 0x4C415046555A5A00ULL ^ crc;
    g_ov.n_preempt = c->n_preempt;
    memcpy(g_ov.preempt, c->preempt, c->n_preempt * sizeof(uint32_t));
    g_ov.countdown = g_ov.n_preempt ? g_ov.preempt[0] : 0;
    g_ov.n_clock = c->n_clock;
    memcpy(g_ov.clock, c->clock, c->n_clock * sizeof(int64_t));
    g_ov.n_entropy = c->n_entropy;
    memcpy(g_ov.entropy, c->entropy, c->n_entropy * sizeof(uint64_t));
    g_ov.n_fault = c->n_fault;
    memcpy(g_ov.fault, c->fault, c->n_fault * sizeof(fz_fault_t));
}

int64_t fuzz_sys_snapshot(process_t* p, uint64_t buf, uint64_t cap, uint64_t cov) {
    bool live = machine_mode() == MACHINE_LIVE;
    if (live && !g_base.pinned) return -LX_ENOSYS;     /* not fuzzing, or not recording */
    uint64_t rec_args;
    if (!live && !kio_record_peek(IOREC_SYSCALL, machine_step(), &rec_args)) {
        return -LX_ENOSYS;                              /* the recording was not fuzzing either */
    }
    if (cap > FUZZ_INPUT_MAX) cap = FUZZ_INPUT_MAX;
    if (live && cov) {
        g_cov_pid = (uint32_t)p->pid;
        g_cov_addr = cov;
    }
    uint64_t i = g_next_case;
    int64_t n = kio_input(IOREC_SYSCALL, LP_NR_FUZZ_SNAPSHOT, cap, take_case, &i, g_case, sizeof(g_case));
    if (live) g_next_case++;
    fz_case_t c;
    if (n <= 0 || fz_case_decode(g_case, (uint32_t)n, &c) != FZ_OK) {
        if (live && g_stop_host) machine_request_stop();   /* the host is done */
        return 0;
    }
    if (live) install_overrides(&c, ((const fz_case_hdr_t*)g_case)->crc);
    uint64_t len = c.payload_len < cap ? c.payload_len : cap;
    if (len && !uaccess_write(p->address_space, buf, c.payload, len)) return -LX_EFAULT;
    return (int64_t)len;
}

/* ---- Overrides and coverage, live (#268) ---- */

uint64_t fuzz_clock_override(uint64_t v) {
    if (!g_ov.on || g_ov.i_clock >= g_ov.n_clock) return v;
    return v + (uint64_t)g_ov.clock[g_ov.i_clock++];
}

/* An iteration's entropy is the test case's: its overrides first, then a
 * stream derived from the case itself, so a case gives the same random bytes
 * every time it runs (which a minimizer needs). */
void fuzz_entropy_override(void* buf, uint32_t len) {
    if (!g_ov.on) return;
    if (g_ov.i_entropy < g_ov.n_entropy) {
        uint64_t v = g_ov.entropy[g_ov.i_entropy++];
        for (uint32_t i = 0; i < len; i++) ((uint8_t*)buf)[i] = (uint8_t)(v >> (8 * (i % 8)));
        return;
    }
    for (uint32_t i = 0; i < len; i += 8) {
        uint64_t v = splitmix(&g_ov.stream);
        for (uint32_t k = 0; k < 8 && i + k < len; k++) ((uint8_t*)buf)[i + k] = (uint8_t)(v >> (8 * k));
    }
}

/* While fuzzing, the test case owns the schedule: a switch happens when a
 * preemption countdown runs out, and any other process gives the CPU back to
 * the next one at its next entry once the countdowns are spent. The time
 * slice does not preempt anyone, so a test case runs the same way every
 * time. */
bool fuzz_preempt_due(const process_t* cur) {
    if (!g_base.pinned) return false;
    if (g_ov.on && g_ov.i_preempt < g_ov.n_preempt) {
        if (g_ov.countdown) return false;
        g_ov.i_preempt++;
        g_ov.countdown = g_ov.i_preempt < g_ov.n_preempt ? g_ov.preempt[g_ov.i_preempt] : 0;
        return true;
    }
    return cur && (uint32_t)cur->pid != g_target_pid;
}

void fuzz_on_entry(const process_t* p, uint64_t vector) {
    if (!g_base.pinned || vector == VEC_TIMER || !p) return;
    if (g_ov.on && g_ov.countdown) g_ov.countdown--;
    uint8_t* cov = fzshm_cov();
    if (!cov) return;
    /* An edge between consecutive kernel entries: where they came from and
     * what they asked for. A function of the program alone, so the same test
     * case gives the same map. */
    uint64_t h = p->context.rip * 0x9E3779B97F4A7C15ULL ^ (vec_is_syscall(vector) ? p->context.rax : vector + 1000);
    uint32_t loc = (uint32_t)((h ^ (h >> 29)) & (FZ_COV_SIZE - 1));
    uint32_t e = (loc ^ g_prev_loc) & (FZ_COV_SIZE - 1);
    if (cov[e] != 0xFF) cov[e]++;
    g_prev_loc = loc >> 1;
}

bool fuzz_fault(process_t* p, uint64_t nr, int64_t* ret) {
    if (machine_mode() != MACHINE_LIVE) {
        uint32_t rnr;
        uint64_t err;
        if (!kio_event_next(IOREC_FAULT, machine_step(), &rnr, &err)) return false;
        *ret = -(int64_t)err;
        return true;
    }
    (void)p;
    if (!g_ov.on) return false;
    for (uint32_t i = 0; i < g_ov.n_fault; i++) {
        if (g_ov.fault[i].nr != nr) continue;
        if (++g_ov.seen[i] != g_ov.fault[i].nth) continue;
        kio_event(IOREC_FAULT, (uint32_t)nr, (uint64_t)(uint32_t)g_ov.fault[i].err, machine_step());
        *ret = -(int64_t)g_ov.fault[i].err;
        return true;
    }
    return false;
}

int64_t fuzz_sys_done(process_t* p, uint64_t status) {
    (void)p;
    (void)status;
    /* Live, the entry stops the machine before it is handled (see
     * fuzz_stop_wanted); a replay ends at it. */
    return g_base.pinned || machine_mode() != MACHINE_LIVE ? 0 : -LX_EINVAL;
}

/* ---- Pin ---- */

bool fuzz_wants_pin(void) {
    if (g_base.pinned || !fuzz_enabled()) return false;
    process_t* p = machine_current();
    return p && fuzz_entry_is_snapshot(p, machine_pending()->vector);
}

void fuzz_pin(uint64_t epoch) {
    machine_fpu_flush();
    g_base.blob = kstate_encode(epoch, &g_base.blob_len);
    if (!g_base.blob) panic("fuzz: cannot keep the kernel state of keyframe %lu", epoch);
    g_base.nctx = proc_count();
    g_base.ctx = (base_ctx_t*)kzalloc((size_t)g_base.nctx * sizeof(base_ctx_t));
    if (!g_base.ctx) panic("fuzz: out of memory");
    for (uint32_t i = 0; i < g_base.nctx; i++) {
        process_t* p = proc_at(i);
        g_base.ctx[i].pid = (uint32_t)p->pid;
        g_base.ctx[i].rec = (uint8_t*)kmalloc(PAGE_SIZE);
        if (!g_base.ctx[i].rec) panic("fuzz: out of memory");
        g_base.ctx[i].len = proc_context_record(p, g_base.ctx[i].rec);
    }
    g_base.nsums = kdiverge_sums_now(g_base.ids, g_base.sums);
    g_base_crc = divergence_checksum(0, g_base.sums, g_base.nsums * sizeof(uint32_t));
    fzshm_note(0, 0, epoch, g_base_crc);
    g_base.epoch = epoch;
    g_base.pinned = true;
    g_target_pid = machine_current() ? (uint32_t)machine_current()->pid : 0;
    kfp_fuzz_track(true, g_cfg.dirty_max);
    g_st.pinned_epoch = epoch;
    g_st.disk_writes_at_pin = boot_disk_bytes_written();
    g_iter_ticks = 0;
    g_timeout = false;
    kprintf("fuzz: pinned the machine at keyframe %lu (%u processes, %u-byte kernel state); "
            "iterations reset in RAM; test cases from %s\n", epoch, g_base.nctx, g_base.blob_len,
            fzshm_present() ? "the host (ivshmem)" : "the built-in generator");
}

/* ---- Iterations ---- */

void fuzz_tick(void) {
    if (!g_base.pinned) return;
    g_iter_ticks++;
    if (g_cfg.timeout_ticks && g_iter_ticks >= g_cfg.timeout_ticks) g_timeout = true;
}

bool fuzz_timed_out(void) { return g_base.pinned && g_timeout; }

bool fuzz_stop_wanted(uint64_t* code) {
    if (!g_base.pinned) return false;
    process_t* p = machine_current();
    if (g_timeout) {
        *code = FUZZ_STOP_TIMEOUT;
        return true;
    }
    if (!fuzz_entry_is_done(p, machine_pending()->vector)) return false;
    uint64_t status = p->context.rdi;
    if (status == FUZZ_CRASH) {
        *code = FUZZ_STOP_CRASH;
    } else if (status == FUZZ_KEEP) {
        *code = FUZZ_STOP_KEEP;
    } else if (g_cfg.iterations && g_st.resets + 1 >= g_cfg.iterations) {
        *code = FUZZ_STOP_END;
    } else {
        *code = FUZZ_STOP_RESET;
    }
    return true;
}

static void load_contexts(void* c) {
    (void)c;
    for (uint32_t i = 0; i < g_base.nctx; i++) {
        process_t* p = proc_by_pid(g_base.ctx[i].pid);
        if (p) proc_context_load(p, g_base.ctx[i].rec);
    }
}

static const char* component_name(uint32_t id) {
    switch (id) {
    case KDIVERGE_PROCTABLE: return "process table";
    case KDIVERGE_SCHEDULER: return "scheduler";
    case KDIVERGE_USER_PAGES: return "user pages";
    case KDIVERGE_CONTEXTS: return "registers";
    default: return kstate_subsys_name(id);
    }
}

/* The register bank of the first process whose state is not the pinned one. */
static bool find_bank(uint32_t* pid, const char** bank) {
    static uint8_t now[PAGE_SIZE] __attribute__((aligned(16)));
    machine_fpu_flush();
    for (uint32_t i = 0; i < g_base.nctx; i++) {
        process_t* p = proc_by_pid(g_base.ctx[i].pid);
        *pid = g_base.ctx[i].pid;
        if (!p) {
            *bank = "process missing";
            return true;
        }
        proc_context_record(p, now);
        const uint8_t* was = g_base.ctx[i].rec;
        if (memcmp(now, was, sizeof(process_context_t)) != 0) {
            *bank = "general registers";
            return true;
        }
        const lp_arch_t* a = (const lp_arch_t*)(now + LP_CTX_ARCH_OFFSET);
        const lp_arch_t* b = (const lp_arch_t*)(was + LP_CTX_ARCH_OFFSET);
        if (fpu_checksum(0, a->fpu) != fpu_checksum(0, b->fpu)) {
            *bank = "x87/SSE/AVX state";
            return true;
        }
        if (a->fs_base != b->fs_base || a->gs_base != b->gs_base) {
            *bank = "FS/GS base";
            return true;
        }
    }
    return false;
}

/* After a reset: is the machine the pinned one? Prints the failure. */
static bool verify_reset(void) {
    uint32_t pid;
    uint64_t va, frame;
    bool overflow;
    kfp_fuzz_dirty(&overflow);
    bool audit = overflow || (g_cfg.audit_every && g_st.resets % g_cfg.audit_every == 0);
    if (!kfp_fuzz_check(&pid, &va, &frame) || (audit && !kfp_fuzz_audit(&pid, &va, &frame))) {
        kprintf("fuzz: snapshot_reset_divergence after reset %lu: physical frame %lx (pid %u, page %lx) "
                "is not the pinned keyframe's\n", g_st.resets, frame, pid, va);
        return false;
    }
    uint32_t ids[DIVERGE_MAX_COMPONENTS], sums[DIVERGE_MAX_COMPONENTS];
    uint32_t n = kdiverge_sums_now(ids, sums);
    for (uint32_t i = 0; i < n || i < g_base.nsums; i++) {
        if (i < n && i < g_base.nsums && ids[i] == g_base.ids[i] && sums[i] == g_base.sums[i]) continue;
        uint32_t comp = i < n ? ids[i] : g_base.ids[i];
        const char* bank = 0;
        if (comp == KDIVERGE_CONTEXTS && find_bank(&pid, &bank)) {
            kprintf("fuzz: snapshot_reset_divergence after reset %lu: register bank \"%s\" of pid %u "
                    "is not the pinned keyframe's\n", g_st.resets, bank, pid);
        } else if (comp == KDIVERGE_USER_PAGES && !kfp_fuzz_audit(&pid, &va, &frame)) {
            kprintf("fuzz: snapshot_reset_divergence after reset %lu: physical frame %lx (pid %u, page %lx) "
                    "is not the pinned keyframe's\n", g_st.resets, frame, pid, va);
        } else {
            kprintf("fuzz: snapshot_reset_divergence after reset %lu: component %u (%s) is %x, pinned %x\n",
                    g_st.resets, comp, component_name(comp), i < n ? sums[i] : 0,
                    i < g_base.nsums ? g_base.sums[i] : 0);
        }
        return false;
    }
    return true;
}

static void note_latency(uint64_t ns) {
    g_lat[g_nlat % LAT_MAX] = ns;
    g_nlat++;
    if (ns > g_st.max_ns) g_st.max_ns = ns;
}

/* The k-th smallest of a[0..n) (reorders a). */
static uint64_t kth(uint64_t* a, uint32_t n, uint32_t k) {
    uint32_t lo = 0, hi = n - 1;
    while (lo < hi) {
        uint64_t pivot = a[(lo + hi) / 2];
        uint32_t i = lo, j = hi;
        while (i <= j) {
            while (a[i] < pivot) i++;
            while (a[j] > pivot) j--;
            if (i <= j) {
                uint64_t t = a[i]; a[i] = a[j]; a[j] = t;
                i++;
                if (j == 0) break;
                j--;
            }
        }
        if (k <= j) hi = j;
        else if (k >= i) lo = i;
        else break;
    }
    return a[k];
}

static void percentiles(void) {
    static uint64_t tmp[LAT_MAX];
    uint32_t n = g_nlat < LAT_MAX ? g_nlat : LAT_MAX;
    if (!n) return;
    memcpy(tmp, g_lat, n * sizeof(uint64_t));
    g_st.median_ns = kth(tmp, n, n / 2);
    memcpy(tmp, g_lat, n * sizeof(uint64_t));
    g_st.p99_ns = kth(tmp, n, (uint32_t)((uint64_t)n * 99 / 100));
}

void fuzz_report(const char* why) {
    percentiles();
    uint64_t written = boot_disk_bytes_written() - g_st.disk_writes_at_pin;
    kprintf("fuzz: %s: %lu resets, %lu kept, median reset %lu.%03lu us, p99 %lu.%03lu us, max %lu.%03lu us, "
            "%lu dirty pages (peak %u per iteration), %lu disk sectors written since the pin\n",
            why, g_st.resets, g_st.kept, g_st.median_ns / 1000, g_st.median_ns % 1000,
            g_st.p99_ns / 1000, g_st.p99_ns % 1000, g_st.max_ns / 1000, g_st.max_ns % 1000,
            g_st.dirty_pages, g_st.dirty_peak, written / 512);
}

static bool reset(bool* halt) {
    bool sabotage = g_cfg.sabotage_at && g_st.resets + 1 == g_cfg.sabotage_at;
    uint32_t dirty = kfp_fuzz_dirty(0);
    g_st.dirty_pages += dirty;
    if (dirty > g_st.dirty_peak) g_st.dirty_peak = dirty;
    uint64_t t0 = clock_host_ns();
    if (sabotage) kfp_fuzz_sabotage_save();
    int rc = tt_fuzz_restore(g_base.epoch, g_base.blob, g_base.blob_len, load_contexts, 0);
    if (rc != TT_OK) {
        kprintf("fuzz: snapshot_reset_divergence: reset %lu could not restore keyframe %lu (%d)\n",
                g_st.resets + 1, g_base.epoch, rc);
        *halt = true;
        return false;
    }
    if (sabotage) {
        kfp_fuzz_sabotage_apply();
        kprintf("fuzz: sabotage: reset %lu leaves one dirty page as the iteration wrote it\n", g_st.resets + 1);
    }
    g_st.resets++;
    bool ok = verify_reset();
    uint64_t ns = clock_host_ns() - t0;
    if (!ok) {
        *halt = true;
        return false;
    }
    note_latency(ns);
    fzshm_note(g_st.resets, ns, g_base.epoch, g_base_crc);
    kfp_fuzz_clear();
    g_iter_ticks = 0;
    g_timeout = false;
    g_ov.on = false;
    g_prev_loc = 0;
    if (g_st.resets % 1000 == 0) fuzz_report("progress");
    return true;
}

/* The target's own coverage map, added into the shared one. */
static void merge_target_cov(void) {
    static uint8_t map[FZ_COV_SIZE];
    uint8_t* cov = fzshm_cov();
    process_t* p = g_cov_addr ? proc_by_pid(g_cov_pid) : 0;
    if (!cov || !p || !uaccess_read(p->address_space, g_cov_addr, map, FZ_COV_SIZE)) return;
    for (uint32_t i = 0; i < FZ_COV_SIZE; i++) {
        uint32_t v = (uint32_t)cov[i] + map[i];
        cov[i] = (uint8_t)(v > 0xFF ? 0xFF : v);
    }
}

static void crash_meta(const machine_stop_t* st, uint32_t reason, fz_crash_t* m) {
    memset(m, 0, sizeof(*m));
    process_t* p = proc_by_pid(st->pid);
    m->pid = st->pid;
    m->signal = st->reason == STOP_FAULT || st->reason == STOP_SIGNAL ? (uint32_t)st->code : 0;
    m->rip = p ? p->context.rip : 0;
    m->addr = st->cr2;
    m->epoch = machine_epoch();
    m->step = machine_step();
    m->insn = machine_insn();
    m->base_checksum = g_base_crc;
    m->exit_reason = reason;
}

bool fuzz_after_stop(const machine_stop_t* st, bool* halt) {
    *halt = false;
    if (!g_base.pinned) return false;
    bool host = fzshm_present();
    uint32_t reason = FZ_EXIT_OK;
    bool flush = false, crash = false;
    switch (st->reason) {
    case STOP_FUZZ:
        switch ((fuzz_stop_t)st->code) {
        case FUZZ_STOP_RESET: break;
        case FUZZ_STOP_KEEP: flush = true; break;
        case FUZZ_STOP_CRASH: reason = FZ_EXIT_ASSERT; flush = crash = true; break;
        case FUZZ_STOP_TIMEOUT: reason = FZ_EXIT_TIMEOUT; flush = crash = true; break;
        case FUZZ_STOP_END:
        default: return false;
        }
        break;
    case STOP_FAULT:
    case STOP_SIGNAL:
        reason = FZ_EXIT_CRASH;
        flush = crash = true;
        break;
    case STOP_BREAK:
        reason = FZ_EXIT_ASSERT;
        flush = crash = true;
        break;
    case STOP_EXITED:
        if (!host) return false;       /* the target exited: an ordinary end of an iteration */
        break;
    default:
        return false;                  /* a debugger, the host's stop, nothing left to run */
    }
    /* Without a host, a crash or a timeout ends fuzzing: the machine stops
     * there, and the stop writes the iteration's journal. */
    if (crash && !host) return false;
    fz_crash_t meta;
    if (crash) crash_meta(st, reason, &meta);
    if (host) merge_target_cov();
    if (flush) {
        if (tt_fuzz_flush() != TT_OK) {
            *halt = true;
            return false;
        }
        g_st.kept++;
        if (crash) {
            kprintf("fuzz: iteration %lu: %s at rip %lx (pid %u); its journal is on the disk\n", g_st.resets,
                    reason == FZ_EXIT_TIMEOUT ? "timeout" : reason == FZ_EXIT_ASSERT ? "assertion" : "crash",
                    meta.rip, meta.pid);
        }
    }
    bool ok = reset(halt);
    if (host) fzshm_done(ok ? reason : FZ_EXIT_DIVERGENCE, flush, crash ? &meta : 0);
    return ok;
}
