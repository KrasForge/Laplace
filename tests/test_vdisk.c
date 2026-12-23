/* Host-side unit test for the crash-consistency disk model (#289).
 *
 *   1. Atomic rename with fsync: over many seeded power cuts, the file is the
 *      old or the new version, whole.
 *   2. The same without fsync: some cut leaves it neither.
 *   3. fsync of the file and its directory: always the new version.
 *   4. A cut is a function of its seed, and the state after it survives a
 *      second cut.
 *   5. Directories, symlinks, hard links and removals follow the log.
 *   6. Save and restore keep the pending state.
 *   7. No frames or inodes leak.
 *
 * Build: gcc -I../include -o test_vdisk test_vdisk.c ../kernel/vdisk.c \
 *            ../kernel/memfs.c ../kernel/kstate_format.c ../kernel/snapshot_store.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vdisk.h"

void* kmalloc(size_t s) { return malloc(s); }
void  kfree(void* p) { free(p); }

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("  FAIL: %s\n", msg); failures++; } \
    else { printf("  ok:   %s\n", msg); } \
} while (0)

static int g_pages;
static uint64_t page_alloc(void) {
    void* p = aligned_alloc(4096, 4096);
    memset(p, 0, 4096);
    g_pages++;
    return (uint64_t)(uintptr_t)p;
}
static void page_free(uint64_t f) { free((void*)(uintptr_t)f); g_pages--; }
static void* page_ptr(uint64_t f) { return (void*)(uintptr_t)f; }
static void before_change(void) {}
static uint64_t now_ns(void) { return 1; }
static const memfs_env_t ENV = { page_alloc, page_free, page_ptr, before_change, now_ns };

static memfs_t fs;
static vdisk_t vd;
static uint32_t live, shadow;
#define SIZE 20000

static void die(const char* what, int rc) { printf("  FAIL: %s: %d\n", what, rc); exit(1); }
#define OK(x) do { int rc_ = (int)(x); if (rc_ < 0) die(#x, rc_); } while (0)

static void start(void) {
    memset(&fs, 0, sizeof(fs));
    OK(memfs_init(&fs, &ENV, 0, 0));
    OK(memfs_create(&fs, MEMFS_ROOT, "/live", MEMFS_DIR, 0755, 0, &live));
    OK(memfs_create(&fs, MEMFS_ROOT, "/shadow", MEMFS_DIR, 0755, 0, &shadow));
}

static uint32_t put(uint32_t dir, const char* name, char c) {
    static char buf[SIZE];
    uint32_t ino;
    memset(buf, c, SIZE);
    OK(memfs_create(&fs, dir, name, MEMFS_REG, 0644, 0, &ino));
    OK(memfs_write(&fs, ino, 0, buf, SIZE));
    return ino;
}

/* 'a' or 'b' when the file is wholly that, 0 when gone, '?' otherwise. */
static char whole(const char* path) {
    static char buf[SIZE + 1];
    uint32_t ino;
    if (memfs_lookup(&fs, MEMFS_ROOT, path, true, &ino) < 0) return 0;
    int64_t n = memfs_read(&fs, ino, 0, buf, SIZE + 1);
    if (n != SIZE) return '?';
    for (int i = 1; i < SIZE; i++) if (buf[i] != buf[0]) return '?';
    return buf[0];
}

static bool there(const char* path) { uint32_t i; return memfs_lookup(&fs, MEMFS_ROOT, path, false, &i) == 0; }

static void stop(void) {
    vdisk_free(&vd);
    for (uint32_t i = 0; i < fs.ninodes; i++) {
        memfs_inode_t* n = &fs.inodes[i];
        for (uint32_t k = 0; k < n->npages; k++) if (n->pages[k]) page_free(n->pages[k] & ~4095ULL);
        free(n->pages);
        for (uint32_t k = 0; k < n->nents; k++) free(n->ents[k].name);
        free(n->ents);
    }
    free(fs.inodes);
    memset(&fs, 0, sizeof(fs));
}

/* One replace of /live/m by m.tmp, then a cut. */
static char replace(uint64_t seed, bool sync_file, bool sync_dir, bool again) {
    vdisk_cut_t w;
    start();
    put(live, "m", 'a');
    OK(vdisk_init(&vd, &fs, live, shadow));
    uint32_t t = put(live, "m.tmp", 'b');
    OK(vdisk_created(&vd, live, "m.tmp", t));
    if (sync_file) OK(vdisk_fsync(&vd, t));
    OK(memfs_rename(&fs, live, "m.tmp", "m"));
    OK(vdisk_renamed(&vd, live, "m.tmp", live, "m"));
    if (sync_dir) OK(vdisk_fsync(&vd, live));
    OK(vdisk_power_cut(&vd, seed, &w));
    char r = whole("/live/m");
    if (again) {
        OK(vdisk_power_cut(&vd, seed + 1, &w));
        if (w.names || w.pages || whole("/live/m") != r) r = '!';
    }
    stop();
    return r;
}

int main(void) {
    int n[256] = { 0 };
    for (uint64_t s = 0; s < 300; s++) n[(uint8_t)replace(s, true, false, true)]++;
    printf("    with fsync: old %d, new %d, neither %d\n", n['a'], n['b'], 300 - n['a'] - n['b']);
    CHECK(n['a'] + n['b'] == 300 && n['a'] && n['b'], "with fsync a cut leaves the old or the new file, and it stays");
    memset(n, 0, sizeof(n));
    for (uint64_t s = 0; s < 300; s++) n[(uint8_t)replace(s, false, false, false)]++;
    printf("    without: old %d, new %d, neither %d\n", n['a'], n['b'], 300 - n['a'] - n['b']);
    CHECK(300 - n['a'] - n['b'] > 20, "without fsync it can be corrupt");
    CHECK(n['a'] > 20, "and the rename can be lost");
    int bad = 0;
    for (uint64_t s = 0; s < 100; s++) bad += replace(s, true, true, false) != 'b';
    CHECK(!bad, "with the directory synced too, always the new file");
    bad = 0;
    for (uint64_t s = 0; s < 50; s++) bad += replace(s, false, false, false) != replace(s, false, false, false);
    CHECK(!bad, "the same seed, the same outcome");

    /* The log. */
    vdisk_cut_t w;
    uint32_t d, f, l;
    start();
    f = put(live, "keep", 'a');
    OK(memfs_link(&fs, live, "keep", "alias"));
    OK(vdisk_init(&vd, &fs, live, shadow));
    CHECK(vdisk_has(&vd, live) && !vdisk_has(&vd, MEMFS_ROOT) && !vdisk_has(&vd, shadow), "what is on the disk");
    OK(memfs_create(&fs, live, "d", MEMFS_DIR, 0755, 0, &d));
    OK(vdisk_created(&vd, live, "d", d));
    f = put(d, "x", 'b');
    OK(vdisk_created(&vd, d, "x", f));
    OK(vdisk_fsync(&vd, f));
    OK(memfs_create(&fs, d, "s", MEMFS_LNK, 0777, "x", &l));
    OK(vdisk_created(&vd, d, "s", l));
    OK(memfs_link(&fs, d, "x", "h"));
    OK(vdisk_linked(&vd, d, "h", f));
    OK(memfs_unlink(&fs, live, "alias", false));
    OK(vdisk_unlinked(&vd, live, "alias"));
    OK(vdisk_fsync(&vd, d));
    CHECK(vd.nlog == 0, "fsync of a directory puts the log on the disk");
    OK(memfs_unlink(&fs, live, "keep", false));
    OK(vdisk_unlinked(&vd, live, "keep"));

    /* Saved and restored over the same filesystem (its own section carries
     * the trees): the pending removal is still pending. */
    static uint8_t blob[4096], blob2[4096];
    ksf_writer_t wr = { blob, sizeof(blob), 0 };
    vdisk_save(&vd, &wr);
    ksf_reader_t rd = { blob, wr.len, 0, true };
    OK(vdisk_restore(&vd, &fs, &rd));
    ksf_writer_t wr2 = { blob2, sizeof(blob2), 0 };
    vdisk_save(&vd, &wr2);
    CHECK(rd.pos == wr.len && wr.len == wr2.len && !memcmp(blob, blob2, wr.len) && vd.nlog == 1, "save and restore");
    OK(vdisk_fsync(&vd, live));
    OK(vdisk_power_cut(&vd, 7, &w));
    CHECK(whole("/live/d/x") == 'b' && whole("/live/d/s") == 'b' && whole("/live/d/h") == 'b',
          "a directory, a file, a symlink and a hard link come back");
    CHECK(!there("/live/alias") && !there("/live/keep"), "removed names stay removed");
    uint32_t i1, i2;
    OK(memfs_lookup(&fs, MEMFS_ROOT, "/live/d/x", false, &i1));
    OK(memfs_lookup(&fs, MEMFS_ROOT, "/live/d/h", false, &i2));
    CHECK(i1 == i2, "hard links are still one file");
    stop();
    CHECK(g_pages == 0, "no frames are lost");

    /* A directory made and not synced is there or gone, with its shadow. */
    int gone = 0, kept = 0;
    for (uint64_t s = 0; s < 60; s++) {
        start();
        OK(vdisk_init(&vd, &fs, live, shadow));
        OK(memfs_create(&fs, live, "d", MEMFS_DIR, 0755, 0, &d));
        OK(vdisk_created(&vd, live, "d", d));
        f = put(d, "x", 'b');
        OK(vdisk_created(&vd, d, "x", f));
        OK(vdisk_power_cut(&vd, s, &w));
        if (there("/live/d")) kept++; else gone++;
        if (fs.inodes[shadow].nents != fs.inodes[live].nents) failures++;
        stop();
    }
    CHECK(gone && kept, "an unsynced directory is there or gone");
    CHECK(g_pages == 0, "no frames are lost");
    printf(failures ? "FAILED\n" : "test_vdisk: all ok\n");
    return failures != 0;
}
