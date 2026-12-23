/* Laplace core: many futures of one simulated cluster (#292). See
 * include/core/branch.h. */

#include "core/branch.h"
#include "core/sim.h"
#include "core/machine.h"
#include "core/timetravel.h"
#include "core/kfpages.h"
#include "core/proc.h"
#include "core/mm.h"
#include "core/fpu.h"
#include "core/clock.h"
#include "core/console.h"
#include "core/kstate.h"
#include "core/fuzzshm.h"

void* memcpy(void* dst, const void* src, size_t n);

typedef struct {
    uint32_t pid, len;
    uint8_t* rec;
} ctx_t;

typedef struct {
    bool     used, turn_over;
    uint64_t epoch;
    uint8_t* blob;
    uint32_t blob_len, nctx;
    ctx_t*   ctx;
} base_t;

static bool     g_on;
static base_t   g_base[BRANCH_BASES];
static bool     g_started;               /* base 0 is there */
static bool     g_keep;                  /* keep a state at the first entry from g_keep_at on */
static uint64_t g_keep_at;
static uint32_t g_kept;
static uint32_t g_out;                   /* bytes of console text */
static uint8_t  g_req[FZ_INPUT_MAX] __attribute__((aligned(8)));

void branch_configure(void) { g_on = true; }
bool branch_on(void) { return g_on; }

void branch_line(const char* s, uint32_t n) {
    uint8_t* out = fzshm_cov();
    if (!g_started || !out) return;
    if (n > FZ_COV_SIZE - 1 - g_out) n = FZ_COV_SIZE - 1 - g_out;
    memcpy(out + g_out, s, n);
    g_out += n;
}

/* ---- Bases ---- */

static void drop(base_t* b) {
    kfp_branch_drop(b->epoch);
    for (uint32_t i = 0; i < b->nctx; i++) kfree(b->ctx[i].rec);
    kfree(b->ctx);
    kfree(b->blob);
    b->used = false;
}

static uint32_t keep(void) {
    uint32_t i = 0;
    while (i < BRANCH_BASES && g_base[i].used) i++;
    if (i == BRANCH_BASES) return i;
    base_t* b = &g_base[i];
    b->epoch = tt_branch_take();
    b->blob = kstate_encode(b->epoch, &b->blob_len);
    b->nctx = proc_count();
    b->ctx = (ctx_t*)kzalloc((size_t)(b->nctx ? b->nctx : 1) * sizeof(ctx_t));
    if (!b->blob || !b->ctx) panic("explore: out of memory");
    for (uint32_t k = 0; k < b->nctx; k++) {
        process_t* p = proc_at(k);
        b->ctx[k].pid = (uint32_t)p->pid;
        b->ctx[k].rec = (uint8_t*)kmalloc(PAGE_SIZE);
        if (!b->ctx[k].rec) panic("explore: out of memory");
        b->ctx[k].len = proc_context_record(p, b->ctx[k].rec);
    }
    b->turn_over = machine_turn_over();
    b->used = true;
    return i;
}

static void load_contexts(void* c) {
    const base_t* b = (const base_t*)c;
    for (uint32_t i = 0; i < b->nctx; i++) {
        process_t* p = proc_by_pid(b->ctx[i].pid);
        if (p) proc_context_load(p, b->ctx[i].rec);
    }
}

void branch_on_entry(void) {
    if (!g_on || !fzshm_present()) return;
    if (!g_started) {
        machine_fpu_flush();
        keep();
        g_started = true;
        kprintf("explore: base 0 is kept (%u processes, %u bytes of kernel state); the host leads on\n",
                g_base[0].nctx, g_base[0].blob_len);
        machine_request_stop();
    } else if (g_keep && clock_now_unrecorded() >= g_keep_at) {
        machine_fpu_flush();
        g_kept = keep();
        g_keep = false;
        machine_request_stop();
    }
}

/* ---- Requests ---- */

static bool number(const char** s, const char* end, uint64_t* v) {
    while (*s < end && **s == ' ') (*s)++;
    if (*s == end || **s < '0' || **s > '9') return false;
    for (*v = 0; *s < end && **s >= '0' && **s <= '9'; (*s)++) *v = *v * 10 + (uint64_t)(**s - '0');
    return true;
}

static bool verb(const char** s, const char* end, const char* w) {
    const char* p = *s;
    while (*w && p < end && *p == *w) { p++; w++; }
    if (*w || p == end || *p != ' ') return false;
    *s = p;
    return true;
}

/* True: the machine is set up to run on. */
static bool request(const char* s, uint32_t len, bool* ok) {
    const char* end = s + len;
    uint64_t id, until;
    *ok = false;
    bool k = verb(&s, end, "keep");
    if (k || verb(&s, end, "go")) {
        if (!number(&s, end, &id) || !number(&s, end, &until) || s == end || *s++ != '\n') return false;
        if (id >= BRANCH_BASES || !g_base[id].used) return false;
        const char* why = 0;
        uint32_t line = sim_new_plan(s, (uint32_t)(end - s), &why);
        if (line) {
            kprintf("explore: line %u of the plan: %s\n", line, why);
            return false;
        }
        base_t* b = &g_base[id];
        int rc = tt_fuzz_restore(b->epoch, b->blob, b->blob_len, load_contexts, b);
        if (rc != TT_OK) panic("explore: base %lu does not restore (%d)", id, rc);
        machine_set_turn_over(b->turn_over);
        kfp_fuzz_clear();
        g_keep = k;
        g_keep_at = until;
        g_kept = 0;
        sim_until(k ? 0 : until);
        return *ok = true;
    }
    if (verb(&s, end, "drop") && number(&s, end, &id) && id && id < BRANCH_BASES && g_base[id].used) {
        drop(&g_base[id]);
        *ok = true;
    }
    return false;
}

bool branch_after_stop(void) {
    static bool waiting;                 /* the host waits for this run's end */
    for (;;) {
        if (waiting) {
            waiting = false;
            uint64_t t = clock_now_unrecorded();
            /* A keep whose run ended before its time kept nothing. */
            fzshm_note(t, 0, g_keep ? 0 : g_kept, sim_reached_end());
            fzshm_done(FZ_EXIT_OK, false, 0);
        }
        int64_t n = fzshm_take(g_req, sizeof(g_req));
        if (n < 0) return false;
        g_out = 0;
        fz_case_t c;
        bool ok = false;
        if (fz_case_decode(g_req, (uint32_t)n, &c) == FZ_OK && request((const char*)c.payload, c.payload_len, &ok)) {
            waiting = true;
            return true;
        }
        fzshm_note(0, 0, 0, 0);
        fzshm_done(ok ? FZ_EXIT_OK : FZ_EXIT_PROTOCOL, false, 0);
    }
}
