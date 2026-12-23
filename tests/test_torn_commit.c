/* Host-side unit test: a power cut at any byte of a commit (#281).
 *
 * Records the device writes of one keyframe commit followed by one journal
 * commit, on stores that already hold several, and replays them cut short at
 * every byte offset (the sector being written keeps its old bytes past the
 * cut). After every cut the stores must open, and:
 *   - every keyframe retained before the commit, other than the one it evicts,
 *     loads with its own content;
 *   - the newest keyframe is the previous one or the new one, never neither;
 *   - the previous keyframe's journal loads complete;
 *   - the index agrees with the regions.
 *
 * Build: gcc -I../include -o test_torn_commit test_torn_commit.c \
 *            ../kernel/keyframe_store.c ../kernel/snapshot_store.c ../kernel/keyframe_ring.c \
 *            ../kernel/journal_ring.c ../kernel/checkpoint_journal.c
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

#include "keyframe_store.h"
#include "journal_ring.h"
#include "ab_superblock.h"

#define SECTORS   512
#define CAP       3
#define SLOT      10          /* one page record */
#define JSLOT     4
#define KF_BASE   8
#define INDEX     4

static uint8_t g_disk[SECTORS * 512];
static uint8_t g_before[SECTORS * 512];

/* The writes under test, as bytes in the order they reach the disk. */
typedef struct { uint32_t at; uint32_t len; uint8_t data[4096]; } wr_t;
static wr_t g_log[64];
static int  g_nlog;
static bool g_logging;
static int  g_barriers;

static int rd(void* d, uint32_t s, uint32_t n, void* buf) {
    (void)d;
    if (s + n > SECTORS) return -1;
    memcpy(buf, g_disk + s * 512u, n * 512u);
    return 0;
}

static int wr(void* d, uint32_t s, uint32_t n, const void* buf) {
    (void)d;
    if (s + n > SECTORS) return -1;
    if (g_logging) {
        g_log[g_nlog].at = s * 512u;
        g_log[g_nlog].len = n * 512u;
        memcpy(g_log[g_nlog++].data, buf, n * 512u);
    }
    memcpy(g_disk + s * 512u, buf, n * 512u);
    return 0;
}

int ab_store_barrier(fat_block_device_t* dev) { (void)dev; g_barriers++; return 0; }

static fat_block_device_t g_dev = { rd, wr, 512, SECTORS, 0 };
static int failures;

#define CHECK(c, m) do { if (!(c)) { printf("  FAIL: %s\n", m); failures++; } else printf("  ok:   %s\n", m); } while (0)

static uint32_t jbase(void) { return KF_BASE + keyframe_store_total_sectors(INDEX, CAP, SLOT); }

static void open_stores(keyframe_store_t* ks, journal_ring_t* jr) {
    keyframe_store_init(ks, &g_dev, KF_BASE, INDEX, CAP, SLOT);
    journal_ring_init(jr, &g_dev, jbase(), CAP, JSLOT);
}

static bool put_keyframe(keyframe_store_t* ks, uint64_t e) {
    uint8_t page[4096];
    for (int i = 0; i < 4096; i++) page[i] = (uint8_t)(e * 31 + i);
    snapshot_writer_t w;
    return keyframe_store_begin(ks, e, &w) == 0 && snapshot_writer_add_page(&w, 1, 0x1000, 0, page) == 0 &&
           keyframe_store_commit(ks, &w, e) == 0;
}

static bool put_journal(keyframe_store_t* ks, journal_ring_t* jr, uint64_t e) {
    journal_store_t* js = journal_ring_store_for(jr, keyframe_store_ring(ks), e);
    journal_writer_t w;
    if (!js || journal_store_begin(js, e, 0, &w) != 0) return false;
    for (uint64_t i = 0; i < 20; i++) {
        if (journal_writer_append(&w, JOURNAL_EV_TIMER, i, e * 1000 + i) != 0) return false;
    }
    return journal_store_commit(&w) == 0;
}

static bool good_keyframe(keyframe_store_t* ks, uint64_t e) {
    uint8_t page[4096];
    snapshot_reader_t r;
    snapshot_page_record_t rec;
    uint64_t got = 0;
    rec.page_data = page;
    if (keyframe_store_load_epoch(ks, e, &r, &got) != 0 || got != e || snapshot_reader_next(&r, &rec) != 0) return false;
    for (int i = 0; i < 4096; i++) if (page[i] != (uint8_t)(e * 31 + i)) return false;
    return true;
}

static bool good_journal(keyframe_store_t* ks, journal_ring_t* jr, uint64_t e) {
    journal_reader_t r;
    journal_event_t ev;
    if (journal_ring_load(jr, keyframe_store_ring(ks), e, &r) != 0 || r.event_count != 20) return false;
    for (uint64_t i = 0; i < 20; i++) {
        if (journal_reader_next(&r, &ev) != 0 || ev.value != e * 1000 + i) return false;
    }
    return true;
}

int main(void) {
    printf("test_torn_commit\n");
    CHECK(ab_crc32c(0, "123456789", 9) == 0xE3069283u, "CRC32C check value");

    keyframe_store_t ks;
    journal_ring_t jr;
    open_stores(&ks, &jr);
    keyframe_store_format(&ks);
    journal_ring_format(&jr);
    bool ok = true;
    /* Epochs 1..4: the ring (3) has wrapped, so every kind of slot is reused. */
    for (uint64_t e = 1; e <= 4; e++) {
        ok = ok && put_keyframe(&ks, e);
        if (e < 4) ok = ok && put_journal(&ks, &jr, e);
    }
    CHECK(ok, "epochs 1..4 recorded");
    memcpy(g_before, g_disk, sizeof(g_disk));

    /* The commit under test: epoch 4's journal, then keyframe 5. */
    g_logging = true;
    g_barriers = 0;
    ok = put_journal(&ks, &jr, 4) && put_keyframe(&ks, 5);
    g_logging = false;
    CHECK(ok, "journal 4 and keyframe 5 committed");
    CHECK(g_barriers == 4, "each commit is flushed before and after its superblock");

    uint32_t total = 0, bad = 0, old_state = 0, new_state = 0, jnew = 0;
    for (int i = 0; i < g_nlog; i++) total += g_log[i].len;
    memcpy(g_disk, g_before, sizeof(g_disk));
    int cur = 0;
    uint32_t in = 0;
    for (uint32_t cut = 0; cut <= total; cut++) {
        /* g_disk holds exactly the first `cut` bytes. Recovery may write the
         * rebuilt index: check on a copy. */
        static uint8_t save[sizeof(g_disk)];
        memcpy(save, g_disk, sizeof(g_disk));
        keyframe_store_t k2;
        journal_ring_t j2;
        open_stores(&k2, &j2);
        bool good = keyframe_store_load_index(&k2) == 0;
        uint64_t newest = 0, oldest = 0;
        good = good && keyframe_ring_newest(keyframe_store_ring(&k2), &newest) &&
               keyframe_ring_oldest(keyframe_store_ring(&k2), &oldest);
        good = good && (newest == 4 || newest == 5) && oldest == newest - 2;
        for (uint64_t e = oldest; good && e <= newest; e++) good = good_keyframe(&k2, e);
        good = good && good_journal(&k2, &j2, 3);
        bool j4 = good && good_journal(&k2, &j2, 4);
        /* Keyframe 5 is written after journal 4: it implies it. */
        good = good && (newest == 4 || j4);
        if (!good && bad++ < 5) printf("  cut at byte %u of %u: newest %lu\n", cut, total, (unsigned long)newest);
        old_state += newest == 4;
        new_state += newest == 5;
        jnew += j4;
        memcpy(g_disk, save, sizeof(g_disk));
        if (cut == total) break;
        g_disk[g_log[cur].at + in] = g_log[cur].data[in];
        if (++in == g_log[cur].len) { in = 0; cur++; }
    }
    printf("  %u cuts: %u recover keyframe 4 (%u with its journal), %u keyframe 5\n", total + 1, old_state,
           jnew - new_state, new_state);
    CHECK(bad == 0, "every cut leaves the preceding keyframes and journals whole");
    CHECK(old_state && new_state && jnew > new_state, "the cuts cover both sides of both commits");

    /* A bad sector in the newest copy falls back to the other. */
    uint8_t sec[512];
    ab_state_t st;
    uint32_t region0 = KF_BASE + INDEX;
    CHECK(ab_load(&g_dev, region0, sec, &st) == 0 && st.valid, "a region superblock loads");
    uint64_t seq = st.seq;
    g_disk[(region0 + st.copy) * 512u + 20] ^= 1;
    CHECK(ab_load(&g_dev, region0, sec, &st) == 0 && st.valid && st.seq == seq - 1, "a damaged copy falls back to the other");

    printf("%s (%d failures)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
