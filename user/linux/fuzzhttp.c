/* An HTTP request handler fuzzed in RAM (#267).
 *
 * It warms up first: 1000 items on the heap, a route table, and a counters
 * block, the kind of state a real server builds before it serves anything.
 * Then it pins the machine and handles one request per iteration:
 *
 *     n = fuzz_snapshot(buf);  handle(buf, n);  fuzz_done(FUZZ_OK);
 *
 * Each request bumps counters, allocates and fills a response, touches the
 * item it names, and frees what it allocated, so every iteration dirties
 * heap, stack, and globals that the kernel's reset must put back.
 *
 * The planted bug: the item lookup checks `id > ITEMS` where it means
 * `id >= ITEMS`, so a request for item 1000 reads the pointer past the end of
 * the table (`g.spare`, null) and faults. The kernel's built-in test cases
 * ask for item i in iteration i, so it fires on iteration 1000, after 1000
 * in-RAM resets.
 *
 * Three more routes check the journal overrides a host test case can carry
 * (#268): GET /clock fails if two clock reads are a second apart, GET /rand
 * if getrandom gives a magic value, GET /open if opening a seed file fails
 * with EACCES. None of them happens on its own.
 *
 * `musl_fuzzhttp keep=N` ends every N-th iteration with FUZZ_KEEP instead,
 * so the kernel writes that iteration's journal and goes on.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/random.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include "../../include/laplace/fuzz.h"

#define ITEMS 1000

struct item {
    char     name[24];
    unsigned hits;
    unsigned bytes;
};

static struct {
    struct item* slot[ITEMS];
    struct item* spare;           /* never set: right past the table */
} g;

static struct {
    unsigned long requests, bad, headers, bytes;
    char last_path[64];
} stats;

static char buf[FUZZ_INPUT_MAX];

static long fuzz_snapshot(void* b, unsigned long cap) { return syscall(LP_NR_FUZZ_SNAPSHOT, b, cap); }
static void fuzz_done(long status) { syscall(LP_NR_FUZZ_DONE, status); }

static int lookup(long id, struct item** it) {
    if (id < 0 || id > ITEMS) return 0;     /* BUG: should be id >= ITEMS */
    *it = g.slot[id];
    return 1;
}

static int handle(const char* req, long n) {
    stats.requests++;
    if (n >= 10 && strncmp(req, "GET /clock", 10) == 0) {
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        clock_gettime(CLOCK_MONOTONIC, &b);
        if (b.tv_sec - a.tv_sec >= 1) fuzz_done(FUZZ_CRASH);   /* a second between two reads */
        return 200;
    }
    if (n >= 9 && strncmp(req, "GET /rand", 9) == 0) {
        unsigned long long v = 0;
        getrandom(&v, sizeof(v), 0);
        if (v == 0xDEADBEEFCAFEF00DULL) fuzz_done(FUZZ_CRASH);
        return 200;
    }
    if (n >= 9 && strncmp(req, "GET /open", 9) == 0) {
        int fd = open("/etc/motd", O_RDONLY);
        if (fd < 0 && errno == EACCES) fuzz_done(FUZZ_CRASH);
        if (fd >= 0) close(fd);
        return 200;
    }
    if (n < 14 || strncmp(req, "GET /item/", 10) != 0) {
        stats.bad++;
        return 400;
    }
    char* end;
    long id = strtol(req + 10, &end, 10);
    size_t plen = (size_t)(end - (req + 4));
    if (plen >= sizeof(stats.last_path)) plen = sizeof(stats.last_path) - 1;
    memcpy(stats.last_path, req + 4, plen);
    stats.last_path[plen] = 0;
    for (const char* p = req; p < req + n - 1; p++) {
        if (p[0] == '\r' && p[1] == '\n') stats.headers++;
    }
    struct item* it;
    if (!lookup(id, &it)) return 404;
    it->hits++;                             /* item 1000: a null pointer */
    size_t cap = 256 + (size_t)(id % 7) * 512;
    char* resp = malloc(cap);
    int len = snprintf(resp, cap, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n%s: %u hits\n",
                       it->name, it->hits);
    it->bytes += (unsigned)len;
    stats.bytes += (unsigned long)len;
    free(resp);
    return 200;
}

int main(int argc, char** argv) {
    long keep = argc > 1 && strncmp(argv[1], "keep=", 5) == 0 ? strtol(argv[1] + 5, 0, 10) : 0;
    for (int i = 0; i < ITEMS; i++) {
        g.slot[i] = calloc(1, sizeof(struct item));
        snprintf(g.slot[i]->name, sizeof(g.slot[i]->name), "item-%d", i);
    }
    printf("fuzzhttp: warm: %d items at %p, the table ends at %p\n", ITEMS, (void*)g.slot[0],
           (void*)&g.spare);
    fflush(stdout);
    for (;;) {
        long n = fuzz_snapshot(buf, sizeof(buf));
        if (n < 0) {
            printf("fuzzhttp: no in-RAM fuzzing here (%ld)\n", n);
            return 1;
        }
        handle(buf, n);
        fuzz_done(keep && stats.requests == 1 && strtol(buf + 10, 0, 10) % keep == 0 ? FUZZ_KEEP : FUZZ_OK);
    }
}
