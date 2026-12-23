/* Laplace core: a simulated cluster in one machine (#288, #289).
 *
 * With `nodes`, each entry of run= is a machine of its own, node 1, 2, ...
 * (processes it starts belong to it), in a seeded run (core/det.h):
 *
 *   network  node i is 10.0.0.i. Packets between nodes take a seeded time and
 *            are subject to the fault plan. Streams behave as TCP does: what
 *            is lost is sent again, after 200 ms and then twice as long each
 *            time, in order; a node that lost its power answers a segment of
 *            an old connection with a reset once it is up again. (Only the
 *            direction the bytes travel matters: lost acknowledgements are not
 *            simulated.)
 *   disk     /data is private to the node and survives a power cut as
 *            vdisk.h says; /tmp is private and does not survive. The rest of
 *            the filesystem is shared, and should be read only.
 *   clock    one virtual clock: when every node waits, it jumps to the next
 *            deadline, so an hour of leases takes as long as the work in it.
 *            Wall clocks can be skewed.
 *   console  whole lines, each with the virtual time and its node.
 *
 * The faults are /etc/sim.plan in the seed image (simplan.h). A node's program
 * finds NODE and NODES in its environment, and its name is node<i>.
 *
 * All of it is state in the keyframes, moved on by two journaled inputs: the
 * clock read when a message is sent, and the time an event became due. So a
 * run replays like any other. Message n from a to b takes a time that depends
 * on the seed, a, b, and n only: changing a program moves what it changed.
 */

#ifndef CORE_SIM_H
#define CORE_SIM_H

#include <stdint.h>
#include <stdbool.h>
#include "process.h"
#include "simplan.h"

#define KS_ID_SIM 12
#define SIM_NET 0x0A000000u                     /* 10.0.0.0/24 */

void sim_configure(uint64_t seed, const char* run, const char* env);   /* before sim_init */
void sim_init(void);                            /* after files_init: the plan, the keyframe section */
void sim_boot(void);                            /* a cold boot: every node starts */
bool sim_on(void);

/* Exploring (core/branch.h), before a state is restored: the plan from now on.
 * The restored state's own lines must be its first. The bad line's number, or 0. */
uint32_t sim_new_plan(const char* text, uint32_t len, const char** why);
/* Stop the machine at this time, as the plan's end does; 0: do not. */
void sim_until(uint64_t ns);
bool sim_reached_end(void);                     /* the plan's own end */

/* ---- The machine's hooks ---- */

/* The next time something happens by itself; false: nothing will. */
bool sim_deadline(uint64_t* ns);
/* Everything due by `now` happens. It can end and start processes. */
void sim_fire(uint64_t now);
/* The plan's end was reached: the machine stops here. */
bool sim_ended(void);
bool sim_paused(const process_t* p);
/* Who inherits p's children: its node's program, if that lives. */
process_t* sim_init_process(const process_t* p);
void sim_process_ends(const process_t* p, uint32_t status);

/* ---- The files layer's ---- */

void     sim_console(process_t* p, const char* s, uint32_t n);
int64_t  sim_skew(const process_t* p);
/* The node that owns what is being set up now: a booting one's, or p's. */
uint32_t sim_current(void);
/* Directory `dir` changed: a name was made (ino, linked: it had another),
 * removed (ino 0), or moved. */
void     sim_disk_name(process_t* p, uint32_t dir, const char* name, uint32_t ino, bool linked);
void     sim_disk_rename(process_t* p, uint32_t dir, const char* name, uint32_t dir2, const char* name2);
void     sim_disk_write(process_t* p, uint32_t ino);
void     sim_disk_fsync(process_t* p, uint32_t ino);
void     sim_disk_sync(process_t* p);

/* ---- The network's ---- */

enum { SIM_DGRAM = 1, SIM_SYN, SIM_SYNACK, SIM_DATA, SIM_FIN, SIM_RST };

typedef struct {
    uint64_t at, seq, first;          /* when it arrives, its order, when it was first sent */
    uint8_t  kind, from, to, tries;
    int32_t  src, dst;                /* sockets, each with its generation */
    uint32_t sgen, dgen;
    uint16_t sport, dport;
    uint32_t len;
    uint8_t* data;
} sim_packet_t;

/* Send a copy of p (data included). */
void     sim_send(const sim_packet_t* p);
/* Bytes on their way to a stream socket. */
uint32_t sim_in_flight(int32_t dst, uint32_t dgen);

/* net.c's side. False: the receiver could not take it (sent again later). */
bool net_sim_deliver(const sim_packet_t* p);
void net_sim_give_up(const sim_packet_t* p);    /* ETIMEDOUT at the sender */
/* Sockets closed while this is set vanish without a word (a power cut). */
void net_sim_silent(bool on);

#endif /* CORE_SIM_H */
