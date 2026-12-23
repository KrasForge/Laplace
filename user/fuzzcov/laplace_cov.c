/* Laplace: the coverage shim (#269). See laplace_cov.h. Built without
 * coverage instrumentation, freestanding: it runs in Laplace-native and in
 * musl programs alike. */

#include "laplace_cov.h"

typedef unsigned int u32;
typedef unsigned long uptr;

static unsigned char g_map[LAPLACE_COV_SIZE] __attribute__((aligned(4096)));
static u32 g_prev;

unsigned char* laplace_cov_map(void) { return g_map; }

static inline void hit(u32 cur) {
    unsigned char* c = &g_map[(cur ^ g_prev) & (LAPLACE_COV_SIZE - 1)];
    if (*c != 0xFF) (*c)++;                /* saturating hit count */
    g_prev = cur >> 1;
}

/* -fsanitize-coverage=trace-pc: a call at every basic block, which we know
 * by its return address. */
void __sanitizer_cov_trace_pc(void) {
    uptr pc = (uptr)__builtin_return_address(0);
    u32 h = (u32)(pc ^ (pc >> 17)) * 0x9E3779B1u;
    hit(h >> 16);
}

/* -fsanitize-coverage=trace-pc-guard (Clang): one guard word per edge. */
void __sanitizer_cov_trace_pc_guard_init(u32* start, u32* stop) {
    static u32 n;
    if (start == stop || *start) return;
    for (u32* g = start; g < stop; g++) *g = ((++n) * 0x9E3779B1u >> 16) | 1u;
}

void __sanitizer_cov_trace_pc_guard(u32* guard) {
    if (*guard) hit(*guard);
}
