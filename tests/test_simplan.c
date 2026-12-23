/* Host-side unit test for fault plans (#288, #289): every directive parses,
 * a formatted fault parses to the same fault, and bad lines are named.
 *
 * Build: gcc -I../include -o test_simplan test_simplan.c ../kernel/simplan.c
 */

#include <stdio.h>
#include <string.h>
#include "simplan.h"

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("  FAIL: %s\n", msg); failures++; } \
    else { printf("  ok:   %s\n", msg); } \
} while (0)

static sim_fault_t F[32], G[4];
static const char* why;

static uint32_t parse(const char* t, sim_plan_t* p) {
    p->faults = F;
    return simplan_parse(t, strlen(t), p, 32, &why);
}

int main(void) {
    sim_plan_t p, q;
    const char* text =
        "# a plan\n"
        "latency 1ms 9ms   # comment\n"
        "end 1h\n"
        "end node 4\nend fail\n"
        "\n"
        "at 1500ms: cut 1>2 for 3s\n"
        "at 2s: heal 1>2\n"
        "at 2s: cut 1-2\n"
        "msg 1>2 17: drop\n"
        "msg 1>2 18: delay 200ms\n"
        "msg 2>1 5: dup\n"
        "disk 1 fsync 3: power 1 for 1s\n"
        "disk 1 rename 2: kill 1\n"
        "say 1 2 \"leader, term\": pause 1 for 5s\n"
        "at 4s: skew 3 -30s\n"
        "at 5s: power 2 for good\n"
        "at 5s: slow 1 by 4s for 1s\n"
        "say * 1 \"leads\": cut it-*\n"
        "disk 2 fsync 9: pause it for 3m\n"
        "msg 1>2 9: heal *>2\n"
        "at 6s: reseed 7";
    CHECK(parse(text, &p) == 0, "the plan in the header parses");
    CHECK(p.n == 16 && p.lat_min == 1000000 && p.lat_max == 9000000 && p.end_at == 3600000000000ULL && p.end_node == 4 && p.end_fail,
          "directives");
    CHECK(simplan_lines(text, strlen(text)) >= p.n, "simplan_lines is enough room");
    CHECK(F[0].trigger == SIM_AT && F[0].at == 1500000000ULL && F[0].action == SIM_CUT && F[0].a == 1 &&
          F[0].b == 2 && !F[0].both && F[0].ns == 3000000000LL && F[0].line == 7, "a one-way cut for a time");
    CHECK(F[2].both, "a two-way cut");
    CHECK(F[3].trigger == SIM_MSG && F[3].from == 1 && F[3].to == 2 && F[3].nth == 17 && F[3].action == SIM_DROP, "a dropped message");
    CHECK(F[6].op == SIM_OP_FSYNC && F[6].action == SIM_POWER, "power at a disk operation");
    CHECK(F[8].trigger == SIM_SAY && !strcmp(F[8].text, "leader, term") && F[8].nth == 2, "a printed line");
    CHECK(F[9].ns == -30000000000LL, "a clock set back");
    CHECK(F[10].ns == -1, "for good");
    CHECK(F[11].action == SIM_SLOW && F[11].by == 4000000000LL && F[11].ns == 1000000000LL, "a latency spike");
    CHECK(F[12].from == SIM_IT && F[12].a == SIM_IT && F[12].b == SIM_ALL && F[12].both, "whoever says it, cut off");
    bool same = true;
    char line[160];
    for (uint32_t i = 0; i < p.n; i++) {
        simplan_format(&F[i], line, sizeof(line));
        q.faults = G;
        if (simplan_parse(line, strlen(line), &q, 4, &why) || q.n != 1) { printf("    %s: %s\n", line, why); same = false; continue; }
        G[0].line = F[i].line;
        if (memcmp(&G[0], &F[i], sizeof(G[0]))) { printf("    %s\n", line); same = false; }
    }
    CHECK(same, "each fault formats to text that parses to the same fault");
    static const char* const BAD[] = {
        "at 5: cut 1>2", "at 5s cut 1>2", "cut 1>2", "at 5s: cut 1>1", "at 5s: cut 1>17", "msg 1-2 3: drop",
        "msg 1>2 0: drop", "at 5s: drop", "disk 1 read 1: kill 1", "say 1 1 \"\": kill 1", "say 1 1 \"x: kill 1",
        "at 5s: pause 1", "at 5s: kill 1 for 0s", "latency 5ms 1ms", "end 0s", "at 5s: kill 1 now",
        "at 99999999999999999999s: kill 1", "at 5s: skew 1", "atom 5s: kill 1", "at 5s: pause 1 for good",
        "at 5s: pause it for 1s", "at 5s: cut *-*", "disk * fsync 1: kill 1", "at 5s: slow 1 for 1s", "at 5s: reseed x", "at 5s: kill *",
    };
    bool all = true;
    for (uint32_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
        char t[128];
        snprintf(t, sizeof(t), "end 1s\n%s\n", BAD[i]);
        if (parse(t, &p) != 2 || !why) { printf("    accepted: %s\n", BAD[i]); all = false; }
    }
    CHECK(all, "bad lines are refused, with their number and a reason");
    q.faults = G;
    CHECK(simplan_parse("at 1s: kill 1\nat 1s: kill 1\n", 28, &q, 1, &why) == 2, "too many faults is an error");
    printf(failures ? "FAILED\n" : "test_simplan: all ok\n");
    return failures != 0;
}
