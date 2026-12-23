/* Laplace core: a simulated cluster in one machine. See include/core/sim.h. */

#include "core/sim.h"
#include "core/branch.h"
#include "core/det.h"
#include "core/machine.h"
#include "core/proc.h"
#include "core/files.h"
#include "core/kstate.h"
#include "core/console.h"
#include "core/clock.h"
#include "core/mm.h"
#include "divergence.h"
#include "vdisk.h"

void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);

#define PLAN_PATH "/etc/sim.plan"
#define LINE      240
#define RTO       200000000ULL
#define RTO_MAX   120000000000ULL
#define SYN_LIMIT 127000000000ULL               /* as Linux: how long until a sender gives up */
#define DATA_LIMIT 924000000000ULL
#define FIRED     0xFFFFFFFFu
#define NONE      0xFFFFFFFFu

enum { N_NONE = 0, N_UP, N_DOWN, N_GONE };       /* gone: its program ended */

typedef struct {
    char     cmd[256];
    uint64_t boot_at;                           /* N_DOWN; 0: never */
    uint64_t pause_until;                       /* 0: not paused */
    int64_t  skew;
    uint64_t slow_until, slow_by;               /* what it sends takes longer */
    uint32_t state, pid;                        /* its program */
    uint32_t cuts;                              /* power cuts so far */
    uint32_t ops[SIM_OPS];
    uint32_t msgs[SIM_NODES + 1], ctls[SIM_NODES + 1];   /* sent to each node */
    uint32_t nline;
    char     line[LINE + 4];
} sim_node_t;

typedef struct {
    uint64_t   seed, seq;
    uint32_t   nodes, ended;
    uint32_t   at_next;                         /* in g_order */
    uint32_t   npend, npkt;
    uint32_t   pend[64];                        /* faults triggered, to happen at the next entry, */
    uint8_t    pend_it[64];                     /* and by which node */
    uint64_t   cut[SIM_NODES + 1][SIM_NODES + 1];   /* until when; SIM_FOREVER */
    char       env[256];
    sim_node_t node[SIM_NODES + 1];             /* from 1 */
} sim_state_t;

static bool          g_on;
static sim_state_t   g_s;
static vdisk_t       g_disk[SIM_NODES + 1];
static sim_packet_t* g_pkt;
static uint32_t      g_cpkt;
/* The plan: constant; only g_seen is state (how often a line was said, or FIRED). */
static sim_plan_t    g_plan;
static uint32_t*     g_seen;
static uint32_t*     g_order;                   /* the timed faults, by time */
static uint32_t      g_norder;
#define KEYS (3 * (SIM_NODES + 1) * (SIM_NODES + 1))
static uint32_t      g_head[KEYS];              /* the other faults, by what triggers them */
static uint32_t*     g_link;
/* Not state. */
static uint64_t      g_next;                    /* sim_deadline's answer, when g_known */
static bool          g_known;
static uint32_t      g_booting;                 /* a node, while its program is loaded */
static uint64_t      g_until;                   /* sim_until */
static bool          g_cut_short;               /* ... was reached */
static bool          g_ending;                  /* the simulator ends processes itself */

bool sim_on(void) { return g_on; }
bool sim_ended(void) { return g_on && g_s.ended; }
bool sim_paused(const process_t* p) { return g_on && p->node && g_s.node[p->node].pause_until; }
int64_t sim_skew(const process_t* p) { return g_on ? g_s.node[p->node].skew : 0; }

uint32_t sim_current(void) {
    if (g_booting) return g_booting;
    process_t* p = machine_current();
    return p ? p->node : 0;
}

static uint64_t mix(uint64_t z) {
    z += 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static uint64_t hash(uint32_t a, uint32_t b, uint64_t n) {
    return mix(mix(g_s.seed ^ mix(((uint64_t)a << 32) | b)) ^ mix(n));
}

/* ---- Lines ---- */

static void put_line(uint64_t now, uint32_t node, const char* text) {
    char out[LINE + 48];
    int n = node ? ksnprintf(out, sizeof(out), "%lu.%09lu n%u| %s\n", now / 1000000000, now % 1000000000, node, text)
                 : ksnprintf(out, sizeof(out), "%lu.%09lu sim| %s\n", now / 1000000000, now % 1000000000, text);
    if (n > (int)sizeof(out) - 1) n = (int)sizeof(out) - 1;
    if (branch_on()) branch_line(out, (uint32_t)n);
    else machine_device_write(MACHINE_DEV_CONSOLE, out, (uint64_t)n);
}

static void trigger(uint32_t f, uint32_t it) {
    g_seen[f] = FIRED;
    if (g_s.npend == sizeof(g_s.pend) / sizeof(g_s.pend[0])) {
        kprintf("sim: too many faults at once; line %u of the plan is left out\n", g_plan.faults[f].line);
        return;
    }
    g_s.pend_it[g_s.npend] = (uint8_t)it;
    g_s.pend[g_s.npend++] = f;
    g_known = false;
}

static uint32_t key(uint32_t trig, uint32_t from, uint32_t to) {
    return ((trig - SIM_MSG) * (SIM_NODES + 1) + from) * (SIM_NODES + 1) + to;
}

static bool contains(const char* s, const char* t) {
    for (; *s; s++) {
        uint32_t i = 0;
        while (t[i] && s[i] == t[i]) i++;
        if (!t[i]) return true;
    }
    return false;
}

static void end_line(uint64_t now, uint32_t i) {
    sim_node_t* n = &g_s.node[i];
    n->line[n->nline] = 0;
    put_line(now, i, n->line);
    for (uint32_t any = 0; any < 2; any++) {
        for (uint32_t f = g_head[key(SIM_SAY, any ? SIM_IT : i, 0)]; f != NONE; f = g_link[f]) {
            if (g_seen[f] == FIRED || !contains(n->line, g_plan.faults[f].text)) continue;
            if (++g_seen[f] == g_plan.faults[f].nth) trigger(f, i);
        }
    }
    memset(n->line, 0, sizeof(n->line));
    n->nline = 0;
}

void sim_console(process_t* p, const char* s, uint32_t len) {
    sim_node_t* n = &g_s.node[p->node];
    uint64_t now = clock_monotonic_ns();
    for (uint32_t i = 0; i < len; i++) {
        if (s[i] == '\r') continue;
        if (s[i] != '\n') n->line[n->nline++] = s[i];
        if (s[i] == '\n' || n->nline == LINE) end_line(now, p->node);
    }
}

/* ---- Disks ---- */

static void disk_op(uint32_t i, sim_op_t op) {
    uint32_t nth = ++g_s.node[i].ops[op];
    for (uint32_t f = g_head[key(SIM_DISK, i, op)]; f != NONE; f = g_link[f]) {
        if (g_seen[f] != FIRED && g_plan.faults[f].nth == nth) trigger(f, i);
    }
}

static void disk_result(uint32_t node, int rc) {
    if (rc < 0) kprintf("sim: node %u's disk: error %d; what a power cut leaves is not right any more\n", node, rc);
}

void sim_disk_name(process_t* p, uint32_t dir, const char* name, uint32_t ino, bool linked) {
    vdisk_t* v = &g_disk[p->node];
    if (!p->node || !vdisk_has(v, dir)) return;
    disk_result(p->node, !ino ? vdisk_unlinked(v, dir, name) : linked ? vdisk_linked(v, dir, name, ino)
                                                                      : vdisk_created(v, dir, name, ino));
    disk_op(p->node, ino ? SIM_OP_CREATE : SIM_OP_UNLINK);
}

void sim_disk_rename(process_t* p, uint32_t dir, const char* name, uint32_t dir2, const char* name2) {
    vdisk_t* v = &g_disk[p->node];
    if (!p->node || !vdisk_has(v, dir) || !vdisk_has(v, dir2)) return;
    disk_result(p->node, vdisk_renamed(v, dir, name, dir2, name2));
    disk_op(p->node, SIM_OP_RENAME);
}

void sim_disk_write(process_t* p, uint32_t ino) {
    if (p->node && vdisk_knows(&g_disk[p->node], ino)) disk_op(p->node, SIM_OP_WRITE);
}

void sim_disk_fsync(process_t* p, uint32_t ino) {
    if (!p->node || !vdisk_knows(&g_disk[p->node], ino)) return;
    disk_result(p->node, vdisk_fsync(&g_disk[p->node], ino));
    disk_op(p->node, SIM_OP_FSYNC);
}

void sim_disk_sync(process_t* p) {
    if (!p->node) return;
    disk_result(p->node, vdisk_sync(&g_disk[p->node]));
    disk_op(p->node, SIM_OP_FSYNC);
}

/* ---- Packets ---- */

static bool is_stream(const sim_packet_t* p) { return p->kind != SIM_DGRAM; }

static void drop_packet(uint32_t i) {
    if (g_pkt[i].data) kfree(g_pkt[i].data);
    g_pkt[i] = g_pkt[--g_s.npkt];
    g_known = false;
}

static void queue_packet(const sim_packet_t* p) {
    if (g_s.npkt == g_cpkt) {
        uint32_t cap = g_cpkt ? g_cpkt * 2 : 64;
        sim_packet_t* b = (sim_packet_t*)kmalloc((size_t)cap * sizeof(sim_packet_t));
        if (!b) panic("sim: no memory for packets");
        memcpy(b, g_pkt, g_s.npkt * sizeof(sim_packet_t));
        if (g_pkt) kfree(g_pkt);
        g_pkt = b;
        g_cpkt = cap;
    }
    sim_packet_t* q = &g_pkt[g_s.npkt];
    *q = *p;
    q->data = 0;
    if (p->len) {
        q->data = (uint8_t*)kmalloc(p->len);
        if (!q->data) panic("sim: no memory for packets");
        memcpy(q->data, p->data, p->len);
    }
    g_s.npkt++;
    g_known = false;
}

static void say_fault(uint64_t now, uint32_t f) {
    char text[160];
    simplan_format(&g_plan.faults[f], text, sizeof(text));
    put_line(now, 0, text);
}

void sim_send(const sim_packet_t* sent) {
    sim_packet_t p = *sent;
    sim_node_t* a = &g_s.node[p.from];
    uint64_t now = clock_monotonic_ns(), range = g_plan.lat_max - g_plan.lat_min + 1;
    bool counts = p.kind == SIM_DGRAM || p.kind == SIM_DATA, twice = false;
    uint32_t nth = counts ? ++a->msgs[p.to] : ++a->ctls[p.to];
    uint64_t h = hash(p.from + (counts ? 0u : 100u), p.to, nth);
    p.first = now;
    p.tries = 0;
    p.at = now + g_plan.lat_min + h % range + (a->slow_until > now ? a->slow_by : 0);
    for (uint32_t f = counts ? g_head[key(SIM_MSG, p.from, p.to)] : NONE; f != NONE; f = g_link[f]) {
        const sim_fault_t* x = &g_plan.faults[f];
        if (g_seen[f] == FIRED || x->nth != nth) continue;
        if (x->action != SIM_DROP && x->action != SIM_DELAY && x->action != SIM_DUP) {
            trigger(f, p.from);
            continue;
        }
        g_seen[f] = FIRED;
        say_fault(now, f);
        if (x->action == SIM_DELAY) p.at += (uint64_t)x->ns;
        else if (x->action == SIM_DUP) twice = !is_stream(&p);
        else if (!is_stream(&p)) return;
        else { p.at += RTO; p.tries = 1; }
    }
    if (!is_stream(&p) && g_s.cut[p.from][p.to] > now) return;
    p.seq = ++g_s.seq;
    queue_packet(&p);
    if (twice) {
        p.at = now + g_plan.lat_min + mix(h) % range;
        p.seq = ++g_s.seq;
        queue_packet(&p);
    }
}

uint32_t sim_in_flight(int32_t dst, uint32_t dgen) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < g_s.npkt; i++) {
        if (g_pkt[i].kind == SIM_DATA && g_pkt[i].dst == dst && g_pkt[i].dgen == dgen) n += g_pkt[i].len;
    }
    return n;
}

static void arrive(uint64_t now, uint32_t i) {
    sim_packet_t p = g_pkt[i];
    if (is_stream(&p) && p.kind != SIM_SYN) {
        /* A stream stays in order: behind the segments sent before. */
        for (uint32_t k = 0; k < g_s.npkt; k++) {
            sim_packet_t* q = &g_pkt[k];
            if (q->seq >= p.seq || !is_stream(q) || q->kind == SIM_SYN || q->dst != p.dst || q->dgen != p.dgen) continue;
            if (q->at > g_pkt[i].at) g_pkt[i].at = q->at;
            g_known = false;
            if (q->at >= p.at) return;
        }
    }
    bool lost = g_s.cut[p.from][p.to] > now || g_s.node[p.to].state == N_DOWN;
    if (!lost && net_sim_deliver(&p)) lost = false;
    else if (is_stream(&p)) {
        uint64_t wait = p.tries < 10 ? RTO << p.tries : RTO_MAX;
        if (wait > RTO_MAX) wait = RTO_MAX;
        if (now - p.first > (p.kind == SIM_SYN ? SYN_LIMIT : DATA_LIMIT)) {
            net_sim_give_up(&p);
        } else {
            /* net_sim_deliver may have queued a packet, but moves none. */
            g_pkt[i].tries++;
            g_pkt[i].at = now + wait;
            g_known = false;
            return;
        }
    }
    for (i = 0; i < g_s.npkt; i++) {
        if (g_pkt[i].seq == p.seq) {
            drop_packet(i);
            return;
        }
    }
}

/* ---- Nodes ---- */

static void boot_node(uint64_t now, uint32_t i) {
    sim_node_t* n = &g_s.node[i];
    static char cmd[256], env[256], self[2][16];
    const char *argv[32], *envp[34];
    memcpy(cmd, n->cmd, sizeof(cmd));
    memcpy(env, g_s.env, sizeof(env));
    uint32_t argc = 0, envc = 0;
    for (char* s = cmd; *s && argc < 32;) {
        while (*s == ' ') *s++ = 0;
        if (*s) argv[argc++] = s;
        while (*s && *s != ' ') s++;
    }
    ksnprintf(self[0], sizeof(self[0]), "NODE=%u", i);
    ksnprintf(self[1], sizeof(self[1]), "NODES=%u", g_s.nodes);
    envp[envc++] = self[0];
    envp[envc++] = self[1];
    for (char* s = env; *s && envc < 34;) {
        while (*s == ' ') *s++ = 0;
        if (*s) envp[envc++] = s;
        while (*s && *s != ' ') s++;
    }
    n->boot_at = 0;
    n->state = N_GONE;
    const lp_image_t* img = argc ? proc_find_image(argv[0]) : 0;
    char text[LINE];
    if (!img) {
        ksnprintf(text, sizeof(text), "node %u: no program named '%s'", i, argc ? argv[0] : "");
        put_line(now, 0, text);
        return;
    }
    g_booting = i;
    process_t* p = proc_spawn_args(img, argc, argv, envc, envp);
    g_booting = 0;
    if (!p) panic("sim: cannot start %s", argv[0]);
    p->node = i;
    n->pid = (uint32_t)p->pid;
    n->state = N_UP;
    ksnprintf(text, sizeof(text), "node %u starts %s", i, n->cmd);
    put_line(now, 0, text);
}

static process_t* node_process(uint32_t i) {
    for (uint32_t k = 0; k < proc_count(); k++) if (proc_at(k)->node == i) return proc_at(k);
    return 0;
}

/* Every process of the node ends; its connections are closed, or with `power`
 * cut off, and its disk keeps what vdisk.h says. */
static void stop_node(uint64_t now, uint32_t i, bool power, int64_t down) {
    sim_node_t* n = &g_s.node[i];
    if (n->state != N_UP && n->state != N_GONE) return;
    if (n->nline) end_line(now, i);
    g_ending = true;
    net_sim_silent(power);
    for (process_t* p; (p = node_process(i)) != 0;) {
        if (p->state == PROCESS_STATE_ZOMBIE) proc_destroy(p);
        else machine_kill(p, 9);
    }
    net_sim_silent(false);
    g_ending = false;
    n->pause_until = 0;
    n->pid = 0;
    n->state = N_DOWN;
    n->boot_at = down < 0 ? 0 : now + (uint64_t)down;
    g_known = false;
    if (!power) return;
    /* Segments it was going to send again are lost with it. */
    for (uint32_t k = 0; k < g_s.npkt;) {
        if (g_pkt[k].from == i && is_stream(&g_pkt[k]) && g_pkt[k].tries) drop_packet(k);
        else k++;
    }
    vdisk_cut_t w;
    disk_result(i, vdisk_power_cut(&g_disk[i], hash(200, i, ++n->cuts), &w));
    files_node_clear_tmp(i);
    char text[LINE];
    ksnprintf(text, sizeof(text), "node %u's disk: %u of %u unsynced names and %u of %u unsynced pages lost, %u torn, %u sizes lost",
              i, w.names_lost, w.names, w.pages_lost, w.pages, w.pages_torn, w.sizes_lost);
    put_line(now, 0, text);
}

static void set_cut(uint32_t a, uint32_t b, bool both, uint64_t until) {
    for (uint32_t i = 1; i <= g_s.nodes; i++) {
        for (uint32_t j = 1; j <= g_s.nodes; j++) {
            if (i == j || (a != SIM_ALL && a != i) || (b != SIM_ALL && b != j)) continue;
            g_s.cut[i][j] = until;
            if (both) g_s.cut[j][i] = until;
        }
    }
}

/* it: the node that triggered it, or 0. */
static void happen(uint64_t now, uint32_t f, uint32_t it) {
    sim_fault_t now_x = g_plan.faults[f];
    sim_fault_t* x = &now_x;
    g_seen[f] = FIRED;
    say_fault(now, f);
    if (x->a == SIM_IT) x->a = (uint8_t)it;
    if (x->b == SIM_IT) x->b = (uint8_t)it;
    if (x->action != SIM_CUT && x->action != SIM_HEAL && x->action != SIM_RESEED && (!x->a || x->a > g_s.nodes)) return;
    sim_node_t* n = &g_s.node[x->a > g_s.nodes ? 0 : x->a];
    switch (x->action) {
    case SIM_CUT:   set_cut(x->a, x->b, x->both, x->ns ? now + (uint64_t)x->ns : SIM_FOREVER); break;
    case SIM_HEAL:  set_cut(x->a, x->b, x->both, 0); break;
    case SIM_POWER: case SIM_KILL: stop_node(now, x->a, x->action == SIM_POWER, x->ns); break;
    case SIM_PAUSE: if (n->state == N_UP) n->pause_until = now + (uint64_t)x->ns; break;
    case SIM_RESEED: g_s.seed = (uint64_t)x->by; break;
    case SIM_SKEW:  n->skew += x->ns; break;
    case SIM_SLOW:  n->slow_until = now + (uint64_t)x->ns; n->slow_by = (uint64_t)x->by; break;
    default: break;
    }
}

process_t* sim_init_process(const process_t* p) {
    return g_s.node[p->node].pid ? proc_by_pid(g_s.node[p->node].pid) : 0;
}

void sim_process_ends(const process_t* p, uint32_t status) {
    if (!g_on || g_ending || !p->node) return;
    sim_node_t* n = &g_s.node[p->node];
    if (n->pid != (uint32_t)p->pid) return;
    uint64_t now = clock_monotonic_ns();
    if (n->nline) end_line(now, p->node);
    char text[LINE];
    if (status & 0x7F) ksnprintf(text, sizeof(text), "node %u's program died of signal %u", p->node, status & 0x7F);
    else ksnprintf(text, sizeof(text), "node %u's program exited with status %u", p->node, (status >> 8) & 0xFF);
    put_line(now, 0, text);
    n->pid = 0;
    n->state = N_GONE;
    if (g_plan.end_node == p->node || (g_plan.end_fail && status)) g_s.ended = 1;
}

/* ---- What happens next ---- */

enum { E_NONE = 0, E_PEND, E_FAULT, E_BOOT, E_WAKE, E_PACKET, E_END, E_UNTIL };

/* The earliest event: at which time, and which. Equal times in this order;
 * packets by the order they were sent in. */
static int next_event(uint64_t* at, uint32_t* which) {
    int kind = E_NONE;
    *at = SIM_FOREVER;
    *which = 0;
    if (g_s.npend) {
        *at = 0;
        return E_PEND;
    }
    if (g_s.at_next < g_norder) {
        *at = g_plan.faults[g_order[g_s.at_next]].at;
        kind = E_FAULT;
    }
    for (uint32_t i = 1; i <= g_s.nodes; i++) {
        const sim_node_t* n = &g_s.node[i];
        if (n->state == N_DOWN && n->boot_at && n->boot_at < *at) { *at = n->boot_at; *which = i; kind = E_BOOT; }
        if (n->pause_until && n->pause_until < *at) { *at = n->pause_until; *which = i; kind = E_WAKE; }
    }
    uint64_t seq = 0;
    for (uint32_t i = 0; i < g_s.npkt; i++) {
        const sim_packet_t* p = &g_pkt[i];
        if (p->at < *at || (kind == E_PACKET && p->at == *at && p->seq < seq)) {
            *at = p->at;
            *which = i;
            seq = p->seq;
            kind = E_PACKET;
        }
    }
    if (g_plan.end_at && g_plan.end_at <= *at) { *at = g_plan.end_at; kind = E_END; }
    if (g_until && g_until < *at) { *at = g_until; kind = E_UNTIL; }
    return kind;
}

/* Nothing but the end of the plan is left to come: only faults, which need a
 * living node to matter, or packets, boots, and wakes. */
bool sim_deadline(uint64_t* ns) {
    if (!g_on || g_s.ended) return false;
    if (!g_known) {
        uint32_t which;
        g_next = next_event(&g_next, &which) == E_NONE ? SIM_FOREVER : g_next;
        g_known = true;
    }
    *ns = g_next;
    return g_next != SIM_FOREVER;
}

void sim_fire(uint64_t now) {
    for (;;) {
        uint64_t at;
        uint32_t which;
        int kind = next_event(&at, &which);
        g_known = false;
        if (kind == E_NONE || at > now || g_s.ended) return;
        switch (kind) {
        case E_PEND: {
            which = g_s.pend[0];
            uint32_t it = g_s.pend_it[0];
            g_s.npend--;
            for (uint32_t i = 0; i < g_s.npend; i++) {
                g_s.pend[i] = g_s.pend[i + 1];
                g_s.pend_it[i] = g_s.pend_it[i + 1];
            }
            happen(now, which, it);
            break;
        }
        case E_FAULT: happen(now, g_order[g_s.at_next++], 0); break;
        case E_BOOT: boot_node(now, which); break;
        case E_WAKE: g_s.node[which].pause_until = 0; break;
        case E_PACKET: arrive(now, which); break;
        case E_UNTIL: g_cut_short = true; g_s.ended = 1; break;
        default:
            put_line(now, 0, "the end");
            g_s.ended = 1;
        }
    }
}

/* ---- Keyframes ---- */

static void save(ksf_writer_t* w, void* ctx) {
    (void)ctx;
    ksf_put_u32(w, g_on);
    if (!g_on) return;
    ksf_put(w, &g_s, sizeof(g_s));
    ksf_put_u32(w, g_plan.n);
    ksf_put(w, g_seen, g_plan.n * sizeof(uint32_t));
    for (uint32_t i = 0; i < g_s.npkt; i++) {
        sim_packet_t p = g_pkt[i];
        p.data = 0;
        ksf_put(w, &p, sizeof(p));
        ksf_put(w, g_pkt[i].data, p.len);
    }
    for (uint32_t i = 1; i <= g_s.nodes; i++) vdisk_save(&g_disk[i], w);
}

static void read_plan(void);

static int restore(ksf_reader_t* r, uint32_t version, void* ctx) {
    (void)ctx;
    if (version != 1) return -1;
    while (g_s.npkt) drop_packet(g_s.npkt - 1);
    g_known = false;
    g_on = ksf_get_u32(r) != 0;
    if (!g_on) return r->ok ? 0 : -1;
    if (!ksf_get(r, &g_s, sizeof(g_s)) || g_s.nodes > SIM_NODES) return -1;
    uint32_t n = g_s.npkt;
    g_s.npkt = 0;
    if (!g_plan.faults) read_plan();            /* a recording inspected without `nodes` */
    uint32_t planned = ksf_get_u32(r);
    if (branch_on() ? planned > g_plan.n : planned != g_plan.n) {
        kprintf("sim: the recording was made with another plan\n");
        return -1;
    }
    ksf_get(r, g_seen, planned * (uint32_t)sizeof(uint32_t));
    g_cut_short = false;
    static uint8_t data[65536];
    for (uint32_t i = 0; i < n && r->ok; i++) {
        sim_packet_t p;
        if (!ksf_get(r, &p, sizeof(p)) || p.len > sizeof(data) || !ksf_get(r, data, p.len)) return -1;
        p.data = data;
        queue_packet(&p);
    }
    for (uint32_t i = 1; i <= g_s.nodes && r->ok; i++) {
        if (vdisk_restore(&g_disk[i], files_fs(), r) < 0) return -1;
    }
    return r->ok ? 0 : -1;
}

static uint32_t checksum(void* ctx) {
    (void)ctx;
    if (!g_on) return 0;
    uint32_t crc = divergence_checksum(0, &g_s, sizeof(g_s));
    crc = divergence_checksum(crc, g_seen, g_plan.n * sizeof(uint32_t));
    for (uint32_t i = 0; i < g_s.npkt; i++) {
        sim_packet_t p = g_pkt[i];
        p.data = 0;
        crc = divergence_checksum(crc, &p, sizeof(p));
        crc = divergence_checksum(crc, g_pkt[i].data, p.len);
    }
    for (uint32_t i = 1; i <= g_s.nodes; i++) {
        crc = divergence_checksum(crc, g_disk[i].map, g_disk[i].nmap * sizeof(vdisk_map_t));
        crc = divergence_checksum(crc, &g_disk[i].nlog, sizeof(uint32_t));
    }
    return crc;
}

/* ---- Boot ---- */

void sim_configure(uint64_t seed, const char* run, const char* env) {
    g_on = true;
    g_s.seed = seed;
    for (uint32_t i = 0; env[i] && i < sizeof(g_s.env) - 1; i++) g_s.env[i] = env[i];
    while (*run) {
        uint32_t n = 0;
        if (g_s.nodes == SIM_NODES) panic("sim: more than %u nodes", SIM_NODES);
        sim_node_t* x = &g_s.node[g_s.nodes + 1];
        while (*run == ' ') run++;
        while (*run && *run != ',') {
            if (n < sizeof(x->cmd) - 1) x->cmd[n++] = *run;
            run++;
        }
        if (n) g_s.nodes++;
        if (*run == ',') run++;
    }
}

/* Take a plan's text; the bad line's number, or 0. */
static uint32_t load_plan(const char* text, uint32_t len, const char** why) {
    uint32_t cap = simplan_lines(text, len);
    sim_plan_t plan = { 0 };
    plan.faults = (sim_fault_t*)kmalloc((size_t)cap * sizeof(sim_fault_t));
    if (!plan.faults) panic("sim: no memory for the plan");
    uint32_t line = simplan_parse(text, len, &plan, cap, why);
    if (line) {
        kfree(plan.faults);
        return line;
    }
    if (g_plan.faults) {
        kfree(g_plan.faults);
        kfree(g_seen);
        kfree(g_order);
        kfree(g_link);
    }
    g_plan = plan;
    g_norder = 0;
    g_known = false;
    g_seen = (uint32_t*)kzalloc((size_t)cap * sizeof(uint32_t));
    g_order = (uint32_t*)kzalloc((size_t)cap * sizeof(uint32_t));
    g_link = (uint32_t*)kzalloc((size_t)cap * sizeof(uint32_t));
    if (!g_seen || !g_order || !g_link) panic("sim: no memory for the plan");
    for (uint32_t i = 0; i < KEYS; i++) g_head[i] = NONE;
    /* Chains keep the plan's order; so do timed faults at one time. */
    for (uint32_t f = g_plan.n; f-- > 0;) {
        const sim_fault_t* x = &g_plan.faults[f];
        if (x->trigger == SIM_AT) continue;
        uint32_t k = key(x->trigger, x->from, x->trigger == SIM_MSG ? x->to : x->trigger == SIM_DISK ? x->op : 0);
        g_link[f] = g_head[k];
        g_head[k] = f;
    }
    for (uint32_t f = 0; f < g_plan.n; f++) if (g_plan.faults[f].trigger == SIM_AT) g_order[g_norder++] = f;
    for (uint32_t w = 1; w < g_norder; w *= 2) {          /* a stable merge sort; g_link's tail is no scratch */
        uint32_t* tmp = (uint32_t*)kmalloc((size_t)g_norder * sizeof(uint32_t));
        if (!tmp) panic("sim: no memory for the plan");
        for (uint32_t lo = 0; lo < g_norder; lo += 2 * w) {
            uint32_t mid = lo + w < g_norder ? lo + w : g_norder, hi = lo + 2 * w < g_norder ? lo + 2 * w : g_norder;
            for (uint32_t i = lo, j = mid, k = lo; k < hi; k++) {
                bool left = i < mid && (j >= hi || g_plan.faults[g_order[i]].at <= g_plan.faults[g_order[j]].at);
                tmp[k] = left ? g_order[i++] : g_order[j++];
            }
        }
        memcpy(g_order, tmp, g_norder * sizeof(uint32_t));
        kfree(tmp);
    }
    return 0;
}

static void read_plan(void) {
    uint32_t ino;
    memfs_t* fs = files_fs();
    memfs_stat_t st;
    const char* why = 0;
    st.size = 0;
    if (memfs_lookup(fs, MEMFS_ROOT, PLAN_PATH, true, &ino) == 0) memfs_stat(fs, ino, &st);
    char* text = (char*)kmalloc(st.size + 1);
    if (!text) panic("sim: no memory for the plan");
    if (st.size && memfs_read(fs, ino, 0, text, st.size) != (int64_t)st.size) panic("sim: cannot read " PLAN_PATH);
    uint32_t line = load_plan(text, (uint32_t)st.size, &why);
    if (line) panic("sim: " PLAN_PATH " line %u: %s", line, why);
    kfree(text);
}

uint32_t sim_new_plan(const char* text, uint32_t len, const char** why) { return load_plan(text, len, why); }

void sim_until(uint64_t ns) {
    g_until = ns;
    g_known = false;
}

bool sim_reached_end(void) { return g_s.ended && !g_cut_short; }

void sim_init(void) {
    static const ksf_subsys_t sub = { KS_ID_SIM, "sim", 1, save, restore, checksum, 0 };
    if (kstate_register(&sub) != KSF_OK) panic("sim: cannot register its keyframe section");
    if (!g_on) return;
    read_plan();
    kprintf("sim: seed %lu, %u nodes, %u faults planned\n", g_s.seed, g_s.nodes, g_plan.n);
}

void sim_boot(void) {
    for (uint32_t i = 1; i <= g_s.nodes; i++) {
        uint32_t live, shadow;
        int rc = files_node_dirs(i, &live, &shadow);
        if (rc >= 0) rc = vdisk_init(&g_disk[i], files_fs(), live, shadow);
        if (rc < 0) panic("sim: node %u's disk: error %d", i, rc);
    }
    for (uint32_t i = 1; i <= g_s.nodes; i++) boot_node(0, i);
}
