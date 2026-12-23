/* What a program sees of the processor's extended state through XSAVE, as
 * glibc's lazy binding does on every first call: the header says which
 * components are in use. A replay must show the same, although it saves and
 * restores the registers at other moments than the recording did (#237). */
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

static uint8_t  area[1024] __attribute__((aligned(64)));
static uint64_t seen[4096];

__attribute__((target("avx,xsave"))) int main(void) {
    __builtin_cpu_init();
    if (!__builtin_cpu_supports("avx")) {
        puts("xsave: not on this processor");
        return 0;
    }
    uint64_t clear = 0, set = 0;
    for (uint32_t i = 0; i < 3000000; i++) {
        if (i % 200000 == 0) _mm256_zeroupper();
        if (i % 200000 == 50000) __asm__ volatile("vpcmpeqd %%xmm9, %%xmm9, %%xmm9\n\tvinsertf128 $1, %%xmm9, %%ymm9, %%ymm9" ::: "xmm9");
        _xsave64(area, 6);
        uint64_t bv = *(uint64_t*)(area + 512);
        seen[i % 4096] = seen[i % 4096] * 31 + bv;
        if (bv & 4) set++; else clear++;
        if (i % 20000 == 0) getppid();
    }
    printf("xsave: upper halves in use %s, not in use %s\n", set ? "seen" : "never", clear ? "seen" : "never");
    return 0;
}
