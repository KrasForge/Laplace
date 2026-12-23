/* Laplace: fault plans of simulated clusters (#288, #289).
 *
 * A plan is text, one directive or fault a line; # starts a comment. A fault is
 * a trigger and what happens then:
 *
 *   latency 500us 5ms            each message takes a seeded time in this range
 *   end 1h                       stop the machine at this virtual time
 *   end node 4                   ... or when node 4's program has exited
 *   end fail                     ... or when a program dies or exits with a status that is not 0
 *
 *   at 1500ms: cut 1>2 for 3s    node 1's packets do not reach node 2 (one way)
 *   at 2s: heal 1>2
 *   at 2s: cut 1-2               both ways
 *   msg 1>2 17: drop             the 17th message node 1 sends node 2 (a
 *                                datagram, or one send on a stream, which is
 *                                then retransmitted)
 *   msg 1>2 18: delay 200ms
 *   msg 2>1 5: dup               a datagram arrives twice
 *   disk 1 fsync 3: power 1 for 1s   when node 1's third fsync has returned,
 *                                its power fails; it boots again after 1s
 *   disk 1 rename 2: kill 1      only its processes die (default: for 100ms)
 *   say 1 2 "leader": pause 1 for 5s   when node 1 prints its 2nd line with
 *                                this text, it stands still for 5s
 *   at 4s: skew 3 -30s           node 3's wall clock jumps
 *   at 5s: slow 1 by 4s for 1s   what node 1 sends in the next second takes 4s
 *                                longer
 *   at 6s: reseed 7              from now on latencies and what a power cut
 *                                leaves are those of seed 7
 *   say * 1 "leads gen=2": cut it-*   whichever node says it first is cut off
 *                                from all: `it` is the trigger's node (a msg's
 *                                sender), and * in a link every other node
 *
 * Triggers name what a program does (a message, a disk operation, a line), not
 * where its code is, so a plan means the same after a rebuild (LAPLACE-INV-04).
 * Durations are whole numbers with ns, us, ms, s, m, or h.
 *
 * Pure; host-tested (tests/test_simplan.c).
 */

#ifndef SIMPLAN_H
#define SIMPLAN_H

#include <stdint.h>
#include <stdbool.h>

#define SIM_NODES     16              /* numbered from 1 */
#define SIMPLAN_TEXT  48
#define SIM_FOREVER   (~0ULL)

typedef enum { SIM_AT = 1, SIM_MSG, SIM_DISK, SIM_SAY } sim_trigger_t;
typedef enum { SIM_OP_WRITE = 0, SIM_OP_FSYNC, SIM_OP_RENAME, SIM_OP_CREATE, SIM_OP_UNLINK, SIM_OPS } sim_op_t;
typedef enum { SIM_CUT = 1, SIM_HEAL, SIM_POWER, SIM_KILL, SIM_PAUSE, SIM_SKEW, SIM_DROP, SIM_DELAY,
               SIM_DUP, SIM_SLOW, SIM_RESEED } sim_action_t;

#define SIM_IT  0                 /* a node: the trigger's; in a say trigger: any */
#define SIM_ALL 255               /* in a link: every other node */

typedef struct {
    uint8_t  trigger, action;
    uint8_t  from, to;                /* trigger: a link, or `from` a node */
    uint8_t  op;                      /* SIM_DISK */
    uint8_t  a, b;                    /* action: a node, or the link a>b */
    bool     both;                    /* and b>a */
    uint32_t nth;                     /* the n-th such event, from 1 */
    uint32_t line;                    /* in the plan's text */
    uint64_t at;                      /* SIM_AT: ns since the start */
    int64_t  ns;                      /* action: for how long, or how far */
    int64_t  by;                      /* SIM_SLOW: how much longer; SIM_RESEED: the seed */
    char     text[SIMPLAN_TEXT];      /* SIM_SAY */
} sim_fault_t;

typedef struct {
    uint64_t     lat_min, lat_max;
    uint64_t     end_at;              /* 0: none */
    uint32_t     end_node;            /* 0: none */
    bool         end_fail;
    sim_fault_t* faults;
    uint32_t     n;
} sim_plan_t;

/* The lines that could be faults: how large an array simplan_parse needs. */
uint32_t simplan_lines(const char* text, uint64_t len);
/* Parse into `p` (whose `faults` has room for `cap`). 0, or the number of the
 * first line that is wrong, with why in *why. */
uint32_t simplan_parse(const char* text, uint64_t len, sim_plan_t* p, uint32_t cap, const char** why);
/* A fault as plan text, without its end of line; returns the length. */
uint32_t simplan_format(const sim_fault_t* f, char* out, uint32_t cap);

#endif /* SIMPLAN_H */
