/* Memory corruption far from its symptom (#284).
 *
 *   corrupt N     N rounds of a checksum over a table (default 1000000,
 *                 about ten instructions each), with no system call inside
 *
 * One round, about a third of the way through, writes one element past the end
 * of the table, into the guard word behind it. The program only looks at the
 * guard at the end. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define SLOTS 64

struct table {
    uint32_t slot[SLOTS];
    uint32_t guard;
};

struct table g_table = { .guard = 0x600DF00D };

__attribute__((noinline)) void put(uint32_t i, uint32_t v) {
    ((volatile uint32_t*)g_table.slot)[i] = v;
}

int main(int argc, char** argv) {
    uint32_t rounds = argc > 1 ? (uint32_t)atol(argv[1]) : 1000000;
    uint32_t bad = rounds / 3, h = 1;
    for (uint32_t r = 0; r < rounds; r++) {
        h = h * 1664525 + 1013904223;
        put(r == bad ? SLOTS : r % SLOTS, h);
    }
    printf("corrupt: %u rounds, guard %08x (want 600df00d)\n", rounds, g_table.guard);
    return g_table.guard != 0x600DF00D;
}
