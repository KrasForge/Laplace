/* A leader lease with fencing, over UDP (#288, #291).
 *
 *   lease [lease=MS] [skip=fence|fsync]       every node runs this
 *
 * Nodes elect a leader by majority, one generation higher each time. The
 * leader holds a lease it renews by heartbeats, and stores numbered records at
 * all nodes; a record is committed when a majority stored it. A node promises a
 * generation when it votes, writes that down, and from then on refuses records
 * of older ones, so a leader that was cut off or stood still, and does not know
 * that it was replaced, commits nothing (Praxis's fencing, PRAXIS-INV-02).
 *
 * skip=fence: records are stored whatever their generation, as if the lease
 * alone were enough. skip=fsync: the promise is written without fsync, and a
 * power cut can take it back. Both need the right faults to show. */

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PORT 7100
enum { ASK = 1, VOTE, BEAT, ALIVE, STORE, STORED, OLD };
typedef struct { uint32_t kind, from, gen, seq; int64_t sent; } msg_t;

static int      g_sock, g_me, g_n, g_fence = 1, g_fsync = 1;
static int64_t  g_lease = 2000;
static uint32_t g_gen;              /* promised */
static uint32_t g_stored;           /* the last record here, */
static uint32_t g_last;             /* and its generation */
static int64_t  g_quiet;            /* until then a leader's lease may run: no votes */

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static uint32_t rnd(uint32_t n) {
    uint32_t v = 0;
    if (getrandom(&v, sizeof(v), 0) != sizeof(v)) abort();
    return v % n;
}

static void promise(uint32_t gen) {
    char text[32];
    int n = snprintf(text, sizeof(text), "%u %u\n", gen, g_stored);
    int fd = open("/data/promise.tmp", O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0 || write(fd, text, (size_t)n) != n) abort();
    if (g_fsync && fsync(fd)) abort();
    close(fd);
    if (rename("/data/promise.tmp", "/data/promise")) abort();
    fd = open("/data", O_RDONLY | O_DIRECTORY);
    if (g_fsync && fsync(fd)) abort();
    close(fd);
    g_gen = gen;
    printf("promised gen=%u\n", gen);
}

static void to(int node, uint32_t kind, uint32_t gen, uint32_t seq, int64_t sent) {
    msg_t m = { kind, (uint32_t)g_me, gen, seq, sent };
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT),
                             .sin_addr.s_addr = htonl(0x0A000000u + (uint32_t)node) };
    sendto(g_sock, &m, sizeof(m), 0, (struct sockaddr*)&a, sizeof(a));
}

static void to_all(uint32_t kind, uint32_t gen, uint32_t seq, int64_t sent) {
    for (int i = 1; i <= g_n; i++) if (i != g_me) to(i, kind, gen, seq, sent);
}

static int store(uint32_t gen, uint32_t seq) {
    if (g_fence && gen < g_gen) return 0;
    if (seq > g_stored || gen != g_last) g_stored = seq;
    if (gen != g_last) printf("stores gen=%u from seq=%u\n", gen, seq);    /* going back shows, too */
    g_last = gen;
    return 1;
}

int main(int argc, char** argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    for (int i = 1; i < argc; i++) {
        if (!strncmp(argv[i], "lease=", 6)) g_lease = atoi(argv[i] + 6);
        if (!strcmp(argv[i], "skip=fence")) g_fence = 0;
        if (!strcmp(argv[i], "skip=fsync")) g_fsync = 0;
    }
    g_me = atoi(getenv("NODE"));
    g_n = atoi(getenv("NODES"));
    FILE* f = fopen("/data/promise", "r");
    if (f) {
        if (fscanf(f, "%u %u", &g_gen, &g_stored) != 2) g_gen = g_stored = 0;
        fclose(f);
    }
    printf("up, promise is gen=%u\n", g_gen);
    g_sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT) };
    if (bind(g_sock, (struct sockaddr*)&a, sizeof(a))) abort();

    uint32_t lead = 0, asked = 0, votes = 0, alive = 0, oks = 0, seq = 0;    /* sets of nodes, as bits */
    int64_t t = now_ms(), beat = g_lease / 4, held = 0, next = 0, sent = 0;
    int64_t elect = t + g_lease + rnd((uint32_t)g_lease);
    g_quiet = t + g_lease;                              /* a lease granted before a crash may still run */
    for (;;) {
        t = now_ms();
        if (lead && t >= held) {
            printf("lease of gen=%u is over\n", lead);
            lead = 0;
            elect = t + g_lease + rnd((uint32_t)g_lease);
        }
        if (lead && t >= next) {
            /* Renew, and store the next record (again, until it is committed). */
            next = t + beat;
            sent = t;
            alive = oks = 1u << g_me;
            to_all(BEAT, lead, 0, t);
            if (store(lead, seq)) to_all(STORE, lead, seq, t);
        }
        if (!lead && t >= elect && t >= g_quiet) {
            promise(g_gen + 1);
            asked = g_gen;
            votes = 1u << g_me;
            sent = t;
            to_all(ASK, asked, 0, t);
            elect = t + g_lease / 2 + rnd((uint32_t)g_lease);
        }
        int64_t wake = lead ? (next < held ? next : held) : elect > g_quiet ? elect : g_quiet;
        struct pollfd p = { .fd = g_sock, .events = POLLIN };
        if (poll(&p, 1, wake > t ? (int)(wake - t) : 0) <= 0) continue;
        msg_t m;
        if (recv(g_sock, &m, sizeof(m), 0) != sizeof(m)) continue;
        t = now_ms();
        int from = (int)m.from;
        switch (m.kind) {
        case ASK:
            if (m.gen <= g_gen || t < g_quiet || lead) break;
            promise(m.gen);
            asked = 0;
            g_quiet = t + g_lease;
            elect = t + g_lease + rnd((uint32_t)g_lease);
            to(from, VOTE, m.gen, g_stored, m.sent);
            break;
        case VOTE:
            if (m.gen != asked || lead) break;
            if (m.seq > seq) seq = m.seq;
            votes |= 1u << from;
            if (2 * __builtin_popcount(votes) <= g_n) break;
            lead = asked;
            asked = 0;
            held = m.sent + g_lease;
            if (g_stored > seq) seq = g_stored;
            seq++;
            next = t;
            printf("leads gen=%u\n", lead);
            break;
        case BEAT:
            if (m.gen < g_gen) { to(from, OLD, g_gen, 0, m.sent); break; }
            if (m.gen > g_gen) promise(m.gen);
            g_quiet = t + g_lease;
            elect = t + g_lease + rnd((uint32_t)g_lease);
            to(from, ALIVE, m.gen, 0, m.sent);
            break;
        case ALIVE:
            if (m.gen != lead || m.sent != sent) break;
            alive |= 1u << from;
            if (2 * __builtin_popcount(alive) > g_n) held = sent + g_lease;
            break;
        case STORE:
            if (store(m.gen, m.seq)) to(from, STORED, m.gen, m.seq, m.sent);
            else to(from, OLD, g_gen, 0, m.sent);
            break;
        case STORED:
            if (m.gen != lead || m.seq != seq) break;
            oks |= 1u << from;
            if (2 * __builtin_popcount(oks) <= g_n) break;
            printf("committed gen=%u seq=%u\n", lead, seq);
            seq++;
            oks = 0;
            break;
        case OLD:
            if (lead && m.gen > lead) {
                printf("gen=%u was replaced by gen=%u\n", lead, m.gen);
                lead = 0;
                elect = t + g_lease + rnd((uint32_t)g_lease);
            }
            break;
        }
    }
}
