/* Laplace core: files and file descriptors for Linux programs (#247).
 *
 * The machine's filesystem is a memfs (include/memfs.h) seeded from a cpio
 * Multiboot module: the one named by `root=` on the kernel command line, else
 * the first module that is a cpio archive. Without one it is an empty
 * root with /tmp.
 *
 * Open file descriptions (offset, status flags, what they refer to) are
 * shared by dup'd descriptors; each process has a descriptor table, a working
 * directory, and a umask. Besides memfs files and directories, a description
 * can be the console (fds 0-2 of every process, the tty of core/tty.h),
 * /dev/null, /dev/zero, /dev/urandom (journaled entropy), or an end of a
 * pipe (#249; a 16 KiB buffer, writes up to 4 KiB atomic).
 *
 * /proc and /sys are core/procfs.h's. Opening one of their files takes its text
 * then, opening a directory its entries.
 *
 * Blocking (#249): a read of an empty console or pipe, a write to a full
 * pipe, and poll/ppoll/select/pselect6 with nothing ready block the process.
 * Whenever a pipe or the console changes, every such call is tried again for
 * its process, in process-table order, until none makes progress; one that
 * completes wakes its process with the result. A signal interrupts the wait
 * (EINTR); a poll's timeout returns 0. ppoll's and pselect6's signal masks
 * are not applied.
 *
 * All of it is kernel state (#243): sections "fs" (the tree; file pages go in
 * the keyframe page pool, #244) and "files" (descriptions, tables, cwds),
 * each its own divergence component. File times come from the last
 * wall-clock time the machine read through a journaled call, so they replay.
 */

#ifndef CORE_FILES_H
#define CORE_FILES_H

#include <stdint.h>
#include <stdbool.h>
#include "process.h"
#include "memfs.h"
#include "core/proc.h"
#include "vmm.h"

#define KS_ID_FS     6
#define KS_ID_FILES  7

/* Build the filesystem from the seed (may be NULL) and register its keyframe
 * sections. Once, at boot, after kstate_init. */
void files_init(const uint8_t* seed, uint64_t len, const char* seed_name);

/* Process lifecycle: a new process gets the console on fds 0-2 and / as its
 * cwd; a destroyed one closes everything. */
void files_proc_new(process_t* p);
void files_proc_gone(process_t* p);
/* fork: the child shares the parent's open descriptions (#248). */
void files_fork(process_t* parent, process_t* child);
/* A thread (#251): the child uses the parent's descriptor table. */
void files_share(process_t* parent, process_t* child);
/* execve: close the close-on-exec descriptors. */
void files_exec(process_t* p);

/* Handle a Linux file system call. False if `nr` is not one. *ret is
 * FILES_SWITCHED when the call blocked the process. */
bool files_syscall(process_t* p, uint64_t nr, int64_t* ret);
#define FILES_SWITCHED INT64_MIN

/* Shared mappings (MAP_SHARED of a file, a memfd, or anonymous memory, which is
 * a file with no name). Their pages are the file's own frames, so a store is at
 * once in the file and in every other mapping, in this process and in others.
 * Keyframes and checksums see them as the file's. The region's name ties it to
 * the file ("@", inode, address of the file's start), so keyframes, forks,
 * splits, and merges carry it, and the file lives while a region names it. */
bool     files_shared_region(const vm_region_t* r);
uint32_t files_shared_ino(const vm_region_t* r);
/* The frame behind `va`, which gets one if it has none; 0 past the end of the
 * file. write: it is about to change. */
uint64_t files_shared_frame(const vm_region_t* r, uint64_t va, bool write);
/* The file has a page of its own there, mapped or not (else a hole, or a seed
 * file's bytes). */
bool     files_shared_exists(const vm_region_t* r, uint64_t va);
/* Read within one page without touching it. False past the end of the file. */
bool     files_shared_read(const vm_region_t* r, uint64_t va, void* dst, uint64_t len);
bool     files_shared_anon(vm_region_t* r);              /* back a new region with a new file */
void     files_shared_moved(vm_region_t* to, const vm_region_t* from);
void     files_shared_unmapped(uint32_t ino);            /* a region that named it is gone */
void     files_space_gone(vm_space_t* s);                /* before the space is destroyed */
/* Both addresses are the same byte of the same file. */
bool     files_shared_same(vm_space_t* a, uint64_t va, vm_space_t* b, uint64_t vb);
/* The n-th address in `s` that is the byte `va` is in `of`, or 0. */
uint64_t files_shared_alias(vm_space_t* of, uint64_t va, vm_space_t* s, uint32_t n);

/* Blocked reads, writes, and polls try again (the console got input). */
void files_retry_waiters(void);
/* Some process waits for input from outside (the console, a socket on the
 * network card): the idle machine must wait too. */
bool files_input_waited(void);
/* ^C and ^\ on the console: the signal to every process that has it open. */
void files_console_signal(uint32_t sig);
/* A poll or select's deadline passed (before it returns 0). */
void files_poll_timed_out(process_t* p);

/* The machine read the wall clock (journaled): file times follow it. */
void files_note_time(uint64_t realtime_ns);

/* ---- Simulated nodes (core/sim.h) ---- */

memfs_t* files_fs(void);
/* /node<i> with its tmp, its data, and the disk behind that. 0 or -errno. */
int      files_node_dirs(uint32_t node, uint32_t* live, uint32_t* shadow);
void     files_node_clear_tmp(uint32_t node);

/* ---- Programs ---- */

/* A program in the filesystem by its absolute path, for run= and the dynamic
 * loader. Its bytes are read through proc_image_read. The result is good until
 * the fourth call after this one: copy it to keep it. */
const lp_image_t* files_find_image(const char* path);
/* The file p runs, if p's program is called `path` (for the debuggers). */
bool files_exe_image(const process_t* p, const char* path, lp_image_t* img);
bool files_image_read(uint32_t ino, uint64_t off, void* buf, uint64_t len);

/* The file execve or execveat names, relative to p's directory or `dirfd`:
 * any regular file with an execute bit, a seed file, one made in the machine,
 * or one with no name left (a memfd by /proc/self/fd/N, or by its descriptor
 * with AT_EMPTY_PATH). 0 and the image, or -errno. */
int64_t files_exec_image(process_t* p, int64_t dirfd, const char* path, uint64_t flags, lp_image_t* img);
/* p now runs the file `ino` (0: a program embedded in the kernel): it stays,
 * unlinked or not, while p does. */
void files_set_exe(process_t* p, uint32_t ino);

/* ---- For /proc (core/procfs.h) ---- */

bool     files_fd_open(process_t* p, int32_t fd);
uint32_t files_umask(process_t* p);
void     files_cwd_path(process_t* p, char* out, uint32_t cap);
/* `out` has 320 bytes. */
void     files_exe_path(process_t* p, char* out);
void     files_fd_path(process_t* p, int32_t fd, char* out);
void     files_region_name(process_t* p, const vm_region_t* r, char* out, uint64_t* off, uint32_t* ino);

#endif /* CORE_FILES_H */
