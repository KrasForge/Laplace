/* Laplace: what a node's disk holds when its power fails (#289).
 *
 * A node's files live twice in the filesystem (memfs.h): the live tree its
 * programs see, and a shadow of what has reached the disk:
 *
 *   data       fsync(file) copies the file's bytes and size to its shadow
 *   names      creating, linking, renaming, and removing names go into a log;
 *              fsync of any directory puts the whole log on the disk
 *
 * A power cut keeps a seeded prefix of the log, so a rename happened or it did
 * not. Of every file it keeps the synced bytes, and of each page that changed
 * since, seeded: the old one, the new one, or the first sectors of the new one
 * with the rest of the old (a torn write); a changed size is the old or the new.
 * This is what POSIX promises and no more: a new file whose directory was not
 * synced may be gone, and one renamed into place without fsync may be empty or
 * have holes.
 *
 * Pure over memfs; host-tested (tests/test_vdisk.c).
 */

#ifndef VDISK_H
#define VDISK_H

#include <stdint.h>
#include <stdbool.h>
#include "memfs.h"

typedef struct { uint32_t live, shadow; } vdisk_map_t;

typedef struct {
    uint8_t  op;                  /* VD_* */
    uint32_t dir, dir2, ino;      /* live inodes */
    char*    name;
    char*    name2;
} vdisk_op_t;

typedef struct {
    memfs_t*     fs;
    uint32_t     live, shadow;    /* the two root directories */
    vdisk_map_t* map;
    uint32_t     nmap, cmap;
    vdisk_op_t*  log;
    uint32_t     nlog, clog;
} vdisk_t;

typedef struct { uint32_t names, names_lost, pages, pages_lost, pages_torn, sizes_lost; } vdisk_cut_t;

/* A disk whose live tree is directory `live` (its files count as synced) with
 * its shadow in the empty directory `shadow`. 0 or -errno. */
int  vdisk_init(vdisk_t* v, memfs_t* fs, uint32_t live, uint32_t shadow);
void vdisk_free(vdisk_t* v);
/* The directory is in the live tree. */
bool vdisk_has(const vdisk_t* v, uint32_t dir);
/* The file or directory is on this disk. */
bool vdisk_knows(const vdisk_t* v, uint32_t ino);

/* After the live tree changed. */
int  vdisk_created(vdisk_t* v, uint32_t dir, const char* name, uint32_t ino);
int  vdisk_linked(vdisk_t* v, uint32_t dir, const char* name, uint32_t ino);
int  vdisk_unlinked(vdisk_t* v, uint32_t dir, const char* name);
int  vdisk_renamed(vdisk_t* v, uint32_t dir, const char* name, uint32_t dir2, const char* name2);

/* fsync of a file or a directory. Other inodes are not on this disk: fine. */
int  vdisk_fsync(vdisk_t* v, uint32_t ino);
int  vdisk_sync(vdisk_t* v);
/* The power fails, and the disk is mounted again: the live tree becomes what
 * was kept. Nothing may have its files open. */
int  vdisk_power_cut(vdisk_t* v, uint64_t seed, vdisk_cut_t* what);

/* Keyframes: the map and the log (the trees are the filesystem's own). */
void vdisk_save(const vdisk_t* v, ksf_writer_t* w);
int  vdisk_restore(vdisk_t* v, memfs_t* fs, ksf_reader_t* r);

#endif /* VDISK_H */
