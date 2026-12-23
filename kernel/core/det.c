/* Laplace core: seeded, deterministic live runs. See include/core/det.h. */

#include "core/det.h"
#include "core/sim.h"
#include "core/kstate.h"
#include "core/console.h"
#include "core/mm.h"
#include "core/pmu.h"
#include "core/timetravel.h"
#include "core/machine.h"
#include "insn.h"

#define NS_PER_BRANCH   2
#define NS_PER_ENTRY    1000
#define QUANTUM_ENTRIES 256           /* a quantum also ends after at most so many entries */
#define QUANTUM_NODES   5000          /* a cluster's: normally a process waits long before */
#define QUANTUM_DEFAULT 20000
#define SKID            64            /* branches single-stepped before the quantum's end */
#define NS_PER_TICK     1000000

typedef struct {
    uint64_t stream[DET_STREAMS];
    uint64_t now;                     /* the virtual clock */
    uint64_t work;                    /* the same without idle jumps: keyframe ticks */
    int64_t  left;                    /* branches left of the quantum */
    uint32_t tail;                    /* and instructions after them */
    uint32_t entries;                 /* or entries left, whichever is first */
    uint32_t pid;                     /* whose quantum */
    uint64_t entropy[SIM_NODES + 1];  /* each simulated node's */
} det_state_t;

static det_config_t g_cfg;
static det_state_t  g_s, g_sealed;
static bool         g_have_sealed;
static det_stats_t  g_stats;
/* The segment running now. */
static bool         g_pmu;            /* the counter runs */
static uint64_t     g_soft;           /* conditional branches seen by stepping, without one */
static uint64_t     g_counted;        /* branches accounted so far */
static bool         g_armed;          /* the counter is set for this quantum */
static bool         g_ending;         /* the quantum's last branch ran: its tail is left */

static uint64_t mix(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

bool det_on(void) { return g_cfg.on; }
const det_stats_t* det_stats(void) { return &g_stats; }

void det_configure(const det_config_t* c) {
    g_cfg = *c;
    if (!g_cfg.quantum) g_cfg.quantum = QUANTUM_DEFAULT;
    for (uint32_t i = 0; i <= SIM_NODES; i++) g_s.entropy[i] = mix(mix(c->seed) + i);
    for (uint32_t i = 0; i < DET_STREAMS; i++) g_s.stream[i] = mix(c->seed + 0x9E3779B97F4A7C15ULL * (i + 1));
}

uint64_t det_rand(det_stream_t s) { return mix(g_s.stream[s] += 0x9E3779B97F4A7C15ULL); }

void det_fill(void* buf, uint32_t len) {
    uint8_t* out = (uint8_t*)buf;
    uint64_t v = 0;
    uint32_t n = g_cfg.nodes ? sim_current() : 0;
    for (uint32_t i = 0; i < len; i++) {
        if (i % 8 == 0) v = g_cfg.nodes ? mix(g_s.entropy[n] += 0x9E3779B97F4A7C15ULL) : det_rand(DET_ENTROPY);
        out[i] = (uint8_t)(v >> (8 * (i % 8)));
    }
}

uint64_t det_now(void) { return g_s.now; }
void det_advance_to(uint64_t ns) { if (ns > g_s.now) g_s.now = ns; }

/* ---- Quanta ---- */

/* Races need a switch inside a window of a few instructions, and also threads
 * that get far ahead of each other: a third of the quanta are tiny, a third
 * middling, a third long, each uniform. */
static void new_quantum(void) {
    uint64_t r = det_rand(DET_SCHED);
    uint32_t max = g_cfg.quantum, kind = (uint32_t)(r % 3);
    uint32_t top = kind == 0 ? 32 : kind == 1 ? max / 32 : max;
    if (top < 2) top = 2;
    if (top > max) top = max;
    g_s.left = (int64_t)((r >> 8) % top) + 1;
    g_s.tail = (uint32_t)(r >> 60) & 15;
    r = det_rand(DET_SCHED);
    g_s.entries = (uint32_t)(r >> 8) % (r % 3 == 0 ? 4 : r % 3 == 1 ? 32 : QUANTUM_ENTRIES) + 1;
    if (g_cfg.nodes) g_s.entries = QUANTUM_NODES;
    g_armed = false;
}

static uint64_t counted(void) {
    uint64_t n;
    return g_pmu && pmu_segment_count(&n) ? n : g_soft;
}

/* Work done: the clocks move on, and a keyframe tick passes every millisecond
 * of it. */
static void account(uint64_t branches, uint64_t ns) {
    ns += branches * NS_PER_BRANCH;
    uint64_t ticks = (g_s.work + ns) / NS_PER_TICK - g_s.work / NS_PER_TICK;
    g_s.now += ns;
    g_s.work += ns;
    g_s.left -= (int64_t)branches;
    while (ticks--) tt_on_tick();
}

static void take_count(void) {
    uint64_t n = counted();
    account(n - g_counted, 0);
    g_counted = n;
}

static uint64_t runs_free(void) {     /* branches before the stepping starts */
    return g_pmu && g_s.left > SKID ? (uint64_t)g_s.left - SKID : 0;
}

bool det_segment_start(const process_t* p) {
    g_soft = 0;
    g_counted = 0;
    g_ending = false;
    g_pmu = false;
    if (g_s.left <= 0 || !g_s.entries || g_s.pid != (uint32_t)p->pid) {
        g_s.pid = (uint32_t)p->pid;
        new_quantum();
    }
    if (!g_cfg.insn) return false;
    g_pmu = pmu_counting();
    /* Setting the counter is slow under a hypervisor: once a quantum. */
    if (g_armed) pmu_segment_continue();
    else pmu_segment_start(runs_free());
    g_armed = g_pmu;
    return runs_free() == 0;
}

bool det_renew(void) {
    take_count();
    g_ending = false;
    new_quantum();
    if (g_pmu) pmu_segment_rearm(runs_free());
    g_armed = g_pmu;
    return runs_free() == 0;
}

void det_overflow(void) {
    if (!g_pmu) return;
    uint64_t at = (uint64_t)g_s.left - SKID + g_counted, n = counted();
    if (n > at && n - at > g_stats.worst_skid) g_stats.worst_skid = n - at;
}

bool det_near(void) {
    if (!g_cfg.insn) return false;
    return !g_pmu || (int64_t)(counted() - g_counted) >= g_s.left - SKID;
}

/* The instruction that ran was a conditional branch (without a counter). */
static bool was_branch(process_t* p, uint64_t rip) {
    uint8_t b[INSN_MAX];
    uint32_t n = INSN_MAX;
    insn_t in;
    if (!uaccess_read(p->address_space, rip, b, n)) {
        n = (uint32_t)(PAGE_SIZE - (rip & (PAGE_SIZE - 1)));
        if (n > INSN_MAX || !uaccess_read(p->address_space, rip, b, n)) return false;
    }
    if (!insn_decode(b, n, &in)) return false;
    if (in.kind == INSN_JCC) return true;
    uint32_t i = 0;                                       /* LOOP, LOOPE, LOOPNE */
    while (i < n && (b[i] == 0x66 || b[i] == 0x67 || b[i] == 0xF2 || b[i] == 0xF3 || (b[i] & 0xF0) == 0x40)) i++;
    return i < n && b[i] >= 0xE0 && b[i] <= 0xE2;
}

bool det_stepped(process_t* p, uint64_t from) {
    g_stats.steps++;
    if (!g_pmu && was_branch(p, from)) g_soft++;
    int64_t over = (int64_t)(counted() - g_counted) - g_s.left;
    if (over < 0) return false;
    if (!g_ending) {
        g_ending = true;
        if (over > 0 && g_stats.overruns++ == 0) {
            kprintf("det: the branch counter's interrupt came %ld branches late; this run is not its seed's\n",
                    (long)over);
        }
    }
    if (g_s.tail) {
        g_s.tail--;
        return false;
    }
    g_stats.quanta++;
    return true;
}

bool det_entry(void) {
    if (g_cfg.insn) take_count();
    account(0, NS_PER_ENTRY);
    if (g_s.entries) g_s.entries--;
    return g_s.left <= 0 || !g_s.entries;
}

/* ---- Keyframes ---- */

static void save(ksf_writer_t* w, void* ctx) {
    (void)ctx;
    ksf_put_u32(w, g_cfg.on);
    ksf_put(w, &g_s, sizeof(g_s));
}

static int restore(ksf_reader_t* r, uint32_t version, void* ctx) {
    (void)ctx;
    det_state_t s;
    if (version != 2) return -1;
    uint32_t on = ksf_get_u32(r);
    if (!ksf_get(r, &s, sizeof(s))) return -1;
    /* A replay uses none of it. A run resumed from here goes on with it, when
     * it is a seeded one too. */
    if (on && g_cfg.on) g_s = s;
    g_armed = false;
    return 0;
}

void det_seal(void) {
    g_sealed = g_s;
    g_have_sealed = true;
}

void det_unseal(void) {
    if (g_have_sealed) g_s = g_sealed;
    g_armed = false;
}

void det_init(void) {
    static const ksf_subsys_t sub = { KS_ID_DET, "det", 2, save, restore, 0, 0 };
    if (kstate_register(&sub) != KSF_OK) panic("det: cannot register its keyframe section");
}
