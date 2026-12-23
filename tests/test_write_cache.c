/* Host-side test: a commit survives a drive that reorders writes (#281).
 *
 * The device below has a write cache. Until a barrier, any subset of the
 * written sectors may be on the platter when the power goes. The test cuts the
 * power after every write of a commit, tries every such subset, and mounts the
 * store: the last commit that returned must still load, or the one in progress.
 *
 * The second run drops the barrier in front of the superblock. It has to lose
 * a commit; if it does not, this test cannot see the fault it is here for.
 *
 * Build: gcc -I../include -O2 -o test_write_cache test_write_cache.c
 *            ../kernel/snapshot_store.c ../kernel/checkpoint_journal.c
 */

#include <stdint.h>
#include <stdbool.h>

typedef __SIZE_TYPE__ size_t;
extern void* memcpy(void*, const void*, size_t);
extern void* memset(void*, int, size_t);
extern void* malloc(size_t);
extern void  free(void*);
extern int   printf(const char*, ...);

void* kmalloc(size_t size) { return malloc(size); }
void  kfree(void* ptr) { free(ptr); }

#include "snapshot_store.h"
#include "checkpoint_journal.h"
#include "ab_superblock.h"

#define SECTORS     32
#define PENDING_MAX 16
#define EPOCHS      4
#define EVENTS      20

static uint8_t  g_platter[SECTORS][512], g_cache[SECTORS][512], g_after_cut[SECTORS][512];
static bool     g_pending[SECTORS];
static bool     g_cut;                 /* reads see what the power cut left */
static bool     g_no_barrier;          /* the control: nothing in front of the superblock */
static bool     g_armed;
static int      g_calls;
static uint64_t g_done;                /* the last epoch whose commit returned */
static uint32_t g_states, g_lost;
static bool   (*g_mounts)(uint64_t* epoch);

static int rd(void* d, uint32_t s, uint32_t n, void* buf) {
    (void)d;
    if (s + n > SECTORS) return -1;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t* from = g_cut ? g_after_cut[s + i] : g_pending[s + i] ? g_cache[s + i] : g_platter[s + i];
        memcpy((uint8_t*)buf + i * 512, from, 512);
    }
    return 0;
}

static void cut_everywhere(void) {
    uint32_t at[PENDING_MAX], n = 0;
    for (uint32_t s = 0; s < SECTORS; s++) {
        if (!g_pending[s]) continue;
        if (n == PENDING_MAX) { printf("  FAIL: too many cached sectors to try\n"); g_lost++; return; }
        at[n++] = s;
    }
    g_cut = true;
    for (uint32_t subset = 0; subset < 1u << n; subset++) {
        memcpy(g_after_cut, g_platter, sizeof(g_platter));
        for (uint32_t i = 0; i < n; i++) {
            if (subset >> i & 1) memcpy(g_after_cut[at[i]], g_cache[at[i]], 512);
        }
        uint64_t epoch = 0;
        g_states++;
        if (!g_mounts(&epoch) || epoch < g_done || epoch > g_done + 1) g_lost++;
    }
    g_cut = false;
}

static int wr(void* d, uint32_t s, uint32_t n, const void* buf) {
    (void)d;
    if (s + n > SECTORS) return -1;
    for (uint32_t i = 0; i < n; i++) {
        memcpy(g_cache[s + i], (const uint8_t*)buf + i * 512, 512);
        g_pending[s + i] = true;
    }
    if (g_armed) cut_everywhere();
    return 0;
}

int ab_store_barrier(fat_block_device_t* dev) {
    (void)dev;
    /* ab_commit calls twice: in front of the superblock, and behind it. */
    if (g_no_barrier && g_calls++ % 2 == 0) return 0;
    for (uint32_t s = 0; s < SECTORS; s++) {
        if (g_pending[s]) memcpy(g_platter[s], g_cache[s], 512);
        g_pending[s] = false;
    }
    return 0;
}

static fat_block_device_t g_dev = { rd, wr, 512, SECTORS, 0 };
static snapshot_store_t   g_snap;
static journal_store_t    g_jrnl;

static bool put_snapshot(uint64_t e) {
    uint8_t page[4096];
    snapshot_writer_t w;
    for (int i = 0; i < 4096; i++) page[i] = (uint8_t)(e * 31 + i);
    return snapshot_store_begin(&g_snap, e, &w) == 0 && snapshot_writer_add_page(&w, 1, 0x1000, 0, page) == 0 &&
           snapshot_store_commit(&w) == 0;
}

static bool mount_snapshot(uint64_t* epoch) {
    uint8_t page[4096];
    snapshot_reader_t r;
    snapshot_page_record_t rec;
    rec.page_data = page;
    if (snapshot_store_load(&g_snap, &r) != 0 || snapshot_reader_next(&r, &rec) != 0) return false;
    for (int i = 0; i < 4096; i++) if (page[i] != (uint8_t)(r.epoch * 31 + i)) return false;
    *epoch = r.epoch;
    return true;
}

static bool put_journal(uint64_t e) {
    journal_writer_t w;
    if (journal_store_begin(&g_jrnl, e, 0, &w) != 0) return false;
    for (uint64_t i = 0; i < EVENTS; i++) {
        if (journal_writer_append(&w, JOURNAL_EV_TIMER, i, e * 1000 + i) != 0) return false;
    }
    return journal_store_commit(&w) == 0;
}

static bool mount_journal(uint64_t* epoch) {
    journal_reader_t r;
    journal_event_t ev;
    if (journal_store_load(&g_jrnl, &r) != 0 || r.event_count != EVENTS) return false;
    for (uint64_t i = 0; i < EVENTS; i++) {
        if (journal_reader_next(&r, &ev) != 0 || ev.value != r.epoch * 1000 + i) return false;
    }
    *epoch = r.epoch;
    return true;
}

static int failures;

static void run(const char* what, bool (*put)(uint64_t), bool (*mounts)(uint64_t*), bool no_barrier) {
    memset(g_platter, 0, sizeof(g_platter));
    memset(g_pending, 0, sizeof(g_pending));
    g_no_barrier = g_armed = false;
    g_calls = 0;
    g_states = g_lost = 0;
    g_mounts = mounts;
    snapshot_store_init(&g_snap, &g_dev, 0, 1 + SNAPSHOT_SECTORS_PER_RECORD);
    journal_store_init(&g_jrnl, &g_dev, 0, 4);
    bool ok = (put == put_snapshot ? snapshot_store_format(&g_snap) : journal_store_format(&g_jrnl)) == 0 && put(1);
    g_done = 1;
    g_armed = true;
    g_no_barrier = no_barrier;
    for (uint64_t e = 2; e <= EPOCHS; e++) {
        ok = ok && put(e);
        g_done = e;
    }
    ok = ok && (no_barrier ? g_lost > 0 : g_lost == 0);
    printf("  %s %s%s: %u of %u power cuts lose the last commit\n", ok ? "ok:  " : "FAIL:", what,
           no_barrier ? " without the barrier (control)" : "", g_lost, g_states);
    if (!ok) failures++;
}

int main(void) {
    printf("test_write_cache\n");
    run("snapshot store", put_snapshot, mount_snapshot, false);
    run("journal", put_journal, mount_journal, false);
    run("snapshot store", put_snapshot, mount_snapshot, true);
    run("journal", put_journal, mount_journal, true);
    printf(failures ? "%d FAILED\n" : "all passed\n", failures);
    return failures ? 1 : 0;
}
