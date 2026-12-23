/* A maze of branches for a coverage-guided fuzzer (#269).
 *
 * Each level opens only when the next payload byte is the right one
 * ("LAPLACE!"), so a fuzzer that keeps test cases reaching new edges walks it
 * one byte at a time, and the coverage map it collects grows as it does. Built
 * with -fsanitize-coverage=trace-pc and the shim in user/fuzzcov/.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include "../../include/laplace/fuzz.h"
#include "../fuzzcov/laplace_cov.h"

static char buf[4096];
static unsigned long depth_hist[9];

__attribute__((noinline)) static int level(const char* p, long n) {
    static const char key[] = "LAPLACE!";
    int d = 0;
    if (n > 0 && p[0] == key[0]) { d = 1;
     if (n > 1 && p[1] == key[1]) { d = 2;
      if (n > 2 && p[2] == key[2]) { d = 3;
       if (n > 3 && p[3] == key[3]) { d = 4;
        if (n > 4 && p[4] == key[4]) { d = 5;
         if (n > 5 && p[5] == key[5]) { d = 6;
          if (n > 6 && p[6] == key[6]) { d = 7;
           if (n > 7 && p[7] == key[7]) { d = 8; } } } } } } } }
    return d;
}

int main(void) {
    printf("fuzzmaze: warm\n");
    fflush(stdout);
    for (;;) {
        long n = syscall(LP_NR_FUZZ_SNAPSHOT, buf, sizeof(buf), laplace_cov_map());
        if (n < 0) {
            printf("fuzzmaze: no in-RAM fuzzing here (%ld)\n", n);
            return 1;
        }
        int d = level(buf, n);
        depth_hist[d]++;
        syscall(LP_NR_FUZZ_DONE, d == 8 ? FUZZ_CRASH : FUZZ_OK);
    }
}
