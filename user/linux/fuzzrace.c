/* A race for a structured fuzzer (#270): bytes and schedule together.
 *
 * Four accounts hold 400 between them. The payload is a list of transfers
 * (from, to, amount: three bytes each). A transfer debits one account, logs
 * (a system call: a kernel entry), then credits the other. An auditor thread
 * checks the total whenever it runs.
 *
 * While fuzzing, the test case owns the schedule (#268), so the auditor runs
 * only when a preemption countdown hands it the CPU. It sees money missing
 * only when that happens at the log call of a transfer that moves money:
 * neither the bytes alone nor the schedule alone can make it fail. When it
 * does, it ends the iteration with FUZZ_CRASH. Built with
 * -fsanitize-coverage=trace-pc and the shim in user/fuzzcov/.
 */

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
#include "../../include/laplace/fuzz.h"
#include "../fuzzcov/laplace_cov.h"

static volatile long account[4] = { 100, 100, 100, 100 };
static unsigned char buf[4096];
static volatile unsigned long audits, transfers;

static void* auditor(void* arg) {
    (void)arg;
    for (;;) {
        long total = account[0] + account[1] + account[2] + account[3];
        audits++;
        if (total != 400) syscall(LP_NR_FUZZ_DONE, FUZZ_CRASH);   /* money went missing */
        sched_yield();
    }
    return 0;
}

__attribute__((noinline)) static void transfer(unsigned from, unsigned to, long amount) {
    if (from == to || amount == 0) return;
    account[from] -= amount;
    syscall(SYS_getpid);                 /* the log call: a kernel entry in the middle */
    account[to] += amount;
    transfers++;
}

int main(void) {
    pthread_t t;
    pthread_create(&t, 0, auditor, 0);
    sched_yield();
    printf("fuzzrace: warm, auditor running\n");
    fflush(stdout);
    for (;;) {
        long n = syscall(LP_NR_FUZZ_SNAPSHOT, buf, sizeof(buf), laplace_cov_map());
        if (n < 0) {
            printf("fuzzrace: no in-RAM fuzzing here (%ld)\n", n);
            return 1;
        }
        for (long i = 0; i + 3 <= n && i < 96; i += 3) transfer(buf[i] & 3, buf[i + 1] & 3, buf[i + 2]);
        syscall(LP_NR_FUZZ_DONE, FUZZ_OK);
    }
}
