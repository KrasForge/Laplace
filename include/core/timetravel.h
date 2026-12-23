/* Laplace core: recording, keyframes, restore, and replay in the booted
 * kernel (#221, #222, #223, #224, #225, #231).
 *
 * Recording. At the first kernel entry, and then whenever the checkpoint
 * interval elapses or a record buffer nears capacity, the kernel closes the
 * current epoch (its journal goes to the journal ring) and takes a keyframe at
 * that entry: checkpoint_take() marks every user page copy-on-write and
 * captures registers, and a kernel-state blob captures the process table,
 * regions, run order, and the pending entry. The keyframe's writeback runs at a
 * later entry, so processes write in between and the COW path preserves the
 * checkpoint-time images.
 *
 * Replay. tt_goto() restores a keyframe (tearing down the live processes and
 * rebuilding them from the store), loads that epoch's journal into the record
 * wrappers in REPLAY mode, and re-executes the user processes to the target.
 */

#ifndef CORE_TIMETRAVEL_H
#define CORE_TIMETRAVEL_H

#include <stdint.h>
#include <stdbool.h>
#include "fat.h"
#include "process.h"
#include "divergence.h"

/* ---- Setup ---- */

typedef struct {
    uint32_t interval_ticks;     /* keyframe cadence */
    uint32_t keyframes;          /* retained keyframes (rewind horizon) */
    uint32_t stop_after;         /* stop for the debugger after N keyframes (0: never) */
    uint32_t dirty_pages;        /* also take one when an epoch dirties this many (0: never) */
    bool     keep_geometry;     /* a recording on the disk keeps its own keyframe count (#281) */
    bool     no_format;         /* never provision: a disk with no recording stays as it is */
} tt_config_t;

/* Arm the stores on `dev` (formatting it if it holds none). Returns 0. Sets
 * *had_keyframe when the device already holds a retained keyframe. */
int  tt_init(fat_block_device_t* dev, const tt_config_t* cfg, bool* had_keyframe);
bool tt_ready(void);
/* Bind rewind / reverse / revbreak to the keyframe ring and the replay driver
 * (#226). Call after tt_init(). */
void tt_bind_verbs(void);
/* A RAM-backed block device for when no disk is attached (volatile). */
fat_block_device_t* tt_ram_device(uint32_t sectors);
/* Whole pages of it that nothing refers to any more. No-op with a real disk. */
void tt_ram_discard(uint32_t sector, uint32_t n);
uint32_t tt_required_sectors(uint32_t keyframes, uint32_t pool_mib);

/* ---- Machine hooks (live recording) ---- */
void tt_on_tick(void);
void tt_on_live_entry(void);
/* An entry is wanted now (a keyframe is due, or a writeback): a timer
 * interrupt in user mode becomes one (#245). */
bool tt_entry_wanted(void);
void tt_before_process_exit(process_t* p);
/* A space's regions or pages are about to change (#239): finish a pending
 * keyframe writeback, which reads them. */
void tt_before_mapping_change(void);

/* ---- Stopping and resuming ---- */

/* At a live stop: finish any pending writeback and persist the open epoch's
 * journal up to the stop point, so the whole run is replayable. */
int tt_seal(void);

/* The recorded window: oldest retained keyframe, newest keyframe, and the step
 * count of the newest epoch (the stop point). */
typedef struct {
    uint64_t oldest;
    uint64_t newest;
    uint64_t end_step;
    uint32_t count;
} tt_window_t;
bool tt_window(tt_window_t* w);

/* Steps in epoch `epoch` (from its journal); false if unknown. */
bool tt_epoch_len(uint64_t epoch, uint64_t* len);

/* ---- Navigation ---- */

#define TT_OK            0
#define TT_ERR_RANGE    -1   /* outside the recorded window */
#define TT_ERR_RESTORE  -2
#define TT_ERR_JOURNAL  -3
#define TT_ERR_REPLAY   -4   /* replay stopped somewhere other than the target */
#define TT_ERR_STATE    -5

/* Reconstruct (epoch, step, insn) by restoring and re-executing. insn > 0 is
 * that many user instructions after entry `step` was handled (#228). */
int tt_goto(uint64_t epoch, uint64_t step, uint64_t insn);

/* Replay to the end of the recording and switch back to live recording. */
int tt_resume_live(void);

/* Number of user instructions executed between entry `step` (handled) and the
 * next entry of epoch `epoch` (#228). The segment's positions are
 * (epoch, step, 1) .. (epoch, step, insns + 1). */
int tt_segment_length(uint64_t epoch, uint64_t step, uint64_t* insns);

/* ---- Instruction-level navigation (#227, #228) ---- */

#define TT_BEGIN         1   /* already at the oldest recorded moment */
#define TT_END           2   /* already at the end of the recording */

typedef struct {
    uint64_t epoch;
    uint64_t step;
    uint64_t insn;           /* 0: at entry `step`; k >= 1: see machine.h */
} tt_pos_t;

/* A breakpoint or watchpoint hit found by a continue. */
typedef struct {
    bool     hit;
    uint32_t slot;           /* machine hardware breakpoint slot */
    uint64_t dr6;
} tt_hit_t;

void tt_position(tt_pos_t* p);
bool tt_at_end(void);
int  tt_goto_pos(const tt_pos_t* p);
/* One position forward / backward through the recording. */
int  tt_stepi(void);
int  tt_reverse_stepi(void);
/* Run forward (backward) to the next (previous) hardware breakpoint or
 * watchpoint hit, or to the end (start) of the recording. */
int  tt_continue(tt_hit_t* hit);
int  tt_reverse_continue(tt_hit_t* hit);
/* Where did `len` bytes at `addr` in process `pid` last change, at or before
 * the current position? Lands there (the first position holding the value
 * the bytes have now) and returns TT_OK, or TT_BEGIN if they never changed
 * in the window. Kernel writes (system calls) are found too. */
int  tt_last_change(uint32_t pid, uint64_t addr, uint32_t len, tt_pos_t* where);

/* Re-execute `epoch` from its keyframe and call visit(ctx, step) at every entry
 * 0 .. limit-1 with the machine there (limit is capped at the epoch's length
 * + 1: its last position is (epoch, len)). */
typedef void (*tt_visit_fn)(void* ctx, uint64_t step);
int tt_scan_epoch(uint64_t epoch, uint64_t limit, tt_visit_fn visit, void* ctx);

/* ---- Verification (#225) ---- */

typedef struct {
    uint32_t epochs_checked;
    uint32_t epochs_diverged;
    bool     diverged;
    uint64_t first_epoch;        /* first diverging epoch */
    uint32_t first_component;    /* KDIVERGE_* */
    uint32_t expected;
    uint32_t actual;
    /* Diagnosis of the first diverging epoch (#241): the register trace
     * bounds the divergence to entries (diag_step_lo, diag_step_hi]; the
     * first instruction in that window the recorder cannot replay, if any. */
    uint64_t diag_step_lo;
    uint64_t diag_step_hi;
    bool        leak_found;
    const char* leak_what;       /* "rdrand", "rdseed", "rdpid", "cpuid" */
    uint32_t    leak_pid;
    uint64_t    leak_rip;
    uint64_t    leak_step;
    uint64_t    leak_insn;
} tt_verify_t;

/* Replay every retained epoch from its keyframe to its end and compare the
 * reconstructed state's checksums with the ones recorded there. Leaves the
 * machine at the end of the recording. */
int tt_verify(tt_verify_t* out);
/* Off: what fails after a hypervisor lost a breakpoint is not done again (for
 * tests that damage one replay). */
void tt_set_try_again(bool on);

/* Deliberately perturb the next replay (for testing the detector): flip one
 * entropy byte of the loaded journal. */
void tt_perturb_next_replay(bool on);
/* Flip one bit of the first process's XMM15 in the next restored keyframe
 * (#237): the extended state must be part of what verification compares. */
void tt_perturb_next_restore(bool on);

/* ---- Boot resume (#231) ---- */

/* Rebuild the machine from the newest retained keyframe and continue live from
 * there. Returns 0 when the machine was restored. */
int tt_resume_from_store(void);

/* Rebuild the machine from keyframe `epoch` (the machine is left stopped at
 * (epoch, 0)). */
int tt_restore_keyframe(uint64_t epoch);

/* In-RAM fuzzing (#267, include/core/fuzz.h). */
/* Restore keyframe `epoch` from RAM: the kernel-state blob, then each
 * process's context record (load_ctx), then its pages from kept frames and
 * pristine copies; the machine is then at (epoch, 0), recording epoch
 * `epoch` afresh into RAM. */
int  tt_fuzz_restore(uint64_t epoch, const uint8_t* blob, uint32_t len,
                     void (*load_ctx)(void* ctx), void* ctx);
/* Write the epoch's journal as it stands (the iteration is kept). */
int  tt_fuzz_flush(void);
/* Keep this state, at a live entry, to branch from (#292, core/branch.h). */
uint64_t tt_branch_take(void);
/* The machine is stopped at the end of a recording on the disk, not run:
 * make that end the recording's end (inspecting a recording, `inspect`). */
int  tt_adopt_end(void);

/* Statistics for the console and the front ends. */
typedef struct {
    uint64_t keyframes_taken;
    uint64_t writebacks;
    uint64_t cow_captures;       /* pages preserved by the COW hook */
    uint64_t journals_written;
    uint64_t restores;
    uint64_t replayed_steps;
    uint64_t recorded_steps;     /* in the journals written */
} tt_stats_t;
const tt_stats_t* tt_stats(void);

#endif /* CORE_TIMETRAVEL_H */
