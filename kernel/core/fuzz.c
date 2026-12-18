/* Laplace core: in-RAM fuzzing iterations (#267). See include/core/fuzz.h
 * and, for the guest's side, include/laplace/fuzz.h. */

#include "core/fuzz.h"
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

void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);
int   memcmp(const void* a, const void* b, size_t n);

#define LX_EINVAL 22
#define LX_ENOSYS 38
#define LX_EFAULT 14

static fuzz_config_t g_cfg = { 0, 0, 4096, 0, 0 };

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
static uint8_t      g_case[FUZZ_INPUT_MAX];

#define LAT_MAX 8192
static uint64_t g_lat[LAT_MAX];      /* reset latencies (ns), a ring */
static uint32_t g_nlat;

void fuzz_configure(const fuzz_config_t* cfg) {
    g_cfg = *cfg;
    if (!g_cfg.dirty_max) g_cfg.dirty_max = 4096;
}

const fuzz_stats_t* fuzz_stats(void) { return &g_st; }
bool fuzz_pinned(void) { return g_base.pinned; }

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
static int64_t make_case(void* ctx, void* buf, uint32_t cap) {
    uint64_t i = *(uint64_t*)ctx;
    uint64_t s = i * 0x2545F4914F6CDD1DULL + 1;
    char* b = (char*)buf;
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
    return (int64_t)n;
}

int64_t fuzz_sys_snapshot(process_t* p, uint64_t buf, uint64_t cap) {
    if (machine_mode() == MACHINE_LIVE && !g_base.pinned) return -LX_ENOSYS;   /* not recording */
    if (cap > FUZZ_INPUT_MAX) cap = FUZZ_INPUT_MAX;
    uint64_t i = g_next_case;
    int64_t n = kio_input(IOREC_SYSCALL, LP_NR_FUZZ_SNAPSHOT, cap, make_case, &i, g_case, (uint32_t)cap);
    if (machine_mode() == MACHINE_LIVE) g_next_case++;
    if (n < 0) return n;
    if (n > (int64_t)cap) n = (int64_t)cap;
    if (n && !uaccess_write(p->address_space, buf, g_case, (uint64_t)n)) return -LX_EFAULT;
    return n;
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
    if (g_base.pinned) return false;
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
    g_base.epoch = epoch;
    g_base.pinned = true;
    kfp_fuzz_track(true, g_cfg.dirty_max);
    g_st.pinned_epoch = epoch;
    g_st.disk_writes_at_pin = boot_disk_bytes_written();
    g_iter_ticks = 0;
    g_timeout = false;
    kprintf("fuzz: pinned the machine at keyframe %lu (%u processes, %u-byte kernel state); "
            "iterations reset in RAM\n", epoch, g_base.nctx, g_base.blob_len);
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
    uint64_t t0 = clock_now_unrecorded();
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
    uint64_t ns = clock_now_unrecorded() - t0;
    if (!ok) {
        *halt = true;
        return false;
    }
    note_latency(ns);
    kfp_fuzz_clear();
    g_iter_ticks = 0;
    g_timeout = false;
    if (g_st.resets % 1000 == 0) fuzz_report("progress");
    return true;
}

bool fuzz_after_stop(uint64_t code, bool* halt) {
    *halt = false;
    switch ((fuzz_stop_t)code) {
    case FUZZ_STOP_KEEP:
        if (tt_fuzz_flush() != TT_OK) {
            *halt = true;
            return false;
        }
        g_st.kept++;
        return reset(halt);
    case FUZZ_STOP_RESET:
        return reset(halt);
    case FUZZ_STOP_CRASH:
    case FUZZ_STOP_TIMEOUT:
    case FUZZ_STOP_END:
    default:
        return false;
    }
}
