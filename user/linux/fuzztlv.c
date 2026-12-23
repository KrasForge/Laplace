/* A record parser for byte fuzzers (#270): type, length, value, repeated.
 *
 *   'V' 1  version
 *   'N' n  name (copied into a 16-byte field)
 *   'F' 4  flags
 *   anything else: skipped
 *
 * The planted bug: 'N' copies n bytes into a 16-byte field with no check, so
 * a name of 24 bytes or more replaces the `sink` pointer right after it with
 * input bytes, and the parser's last store through it faults. The seed in
 * tests/qemu/fuzz_backends_gate.py has a 16-byte name: one bit flip away.
 * Built with -fsanitize-coverage=trace-pc and the shim in user/fuzzcov/.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include "../../include/laplace/fuzz.h"
#include "../fuzzcov/laplace_cov.h"

static unsigned char buf[4096];
static char last[16];
static struct {
    char  name[16];
    char* sink;           /* where the parser notes the last name's first byte */
    unsigned version, flags, records, skipped;
} P = { "", last, 0, 0, 0, 0 };

__attribute__((noinline)) static void parse(const unsigned char* p, long n) {
    long i = 0;
    while (i + 2 <= n) {
        unsigned t = p[i], l = p[i + 1];
        const unsigned char* v = p + i + 2;
        if (i + 2 + (long)l > n) break;
        switch (t) {
        case 'V':
            if (l == 1) P.version = v[0];
            break;
        case 'N':
            memcpy(P.name, v, l);              /* BUG: l may be more than 16 */
            break;
        case 'F':
            if (l == 4) P.flags = (unsigned)v[0] | (unsigned)v[1] << 8 | (unsigned)v[2] << 16 | (unsigned)v[3] << 24;
            break;
        default:
            P.skipped++;
            break;
        }
        P.records++;
        i += 2 + l;
    }
    *P.sink = P.name[0];
}

int main(void) {
    printf("fuzztlv: warm\n");
    fflush(stdout);
    for (;;) {
        long n = syscall(LP_NR_FUZZ_SNAPSHOT, buf, sizeof(buf), laplace_cov_map());
        if (n < 0) {
            printf("fuzztlv: no in-RAM fuzzing here (%ld)\n", n);
            return 1;
        }
        parse(buf, n);
        syscall(LP_NR_FUZZ_DONE, FUZZ_OK);
    }
}
