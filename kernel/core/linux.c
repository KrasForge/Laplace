/* Laplace core: the Linux x86-64 system call interface (#238).
 * See include/core/linux.h. */

#include "core/fuzz.h"
#include "core/sim.h"
#include "laplace/fuzz.h"
#include "core/linux.h"
#include "core/machine.h"
#include "core/proc.h"
#include "core/mm.h"
#include "core/clock.h"
#include "core/vm.h"
#include "core/files.h"
#include "core/pctl.h"
#include "core/procfs.h"
#include "core/ksig.h"
#include "core/console.h"
#include "entropy_record.h"
#include "time_record.h"

void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);

#define ARCH_SET_GS 0x1001
#define ARCH_SET_FS 0x1002
#define ARCH_GET_FS 0x1003
#define ARCH_GET_GS 0x1004

#define RLIMIT_STACK  3
#define RLIMIT_NOFILE 7
#define RLIM_INFINITY (~0ULL)

static inline int64_t err(int e) { return -(int64_t)e; }

static bool put_user(process_t* p, uint64_t uaddr, const void* src, uint64_t len) {
    return uaccess_write(p->address_space, uaddr, src, len);
}

/* ---- Identity and limits ---- */

static int64_t sys_uname(process_t* p, uint64_t buf) {
    char u[6 * 65];
    memset(u, 0, sizeof(u));
    for (int f = 0; f < 6; f++) {
        for (int i = 0; g_uname[f][i] && i < 64; i++) u[f * 65 + i] = g_uname[f][i];
    }
    if (p->node) {
        memset(u + 65, 0, 65);
        ksnprintf(u + 65, 65, "node%u", p->node);
    }
    return put_user(p, buf, u, sizeof(u)) ? 0 : err(LX_EFAULT);
}

static int64_t sys_sysinfo(process_t* p, uint64_t buf) {
    uint64_t s[14];
    memset(s, 0, sizeof(s));
    s[0] = clock_monotonic_ns() / 1000000000ULL;
    s[4] = (uint64_t)PROCFS_MEM_PAGES * PAGE_SIZE;           /* totalram, as /proc/meminfo has it */
    s[5] = s[4] / 2;
    s[10] = proc_count();                                    /* procs (16 bits) */
    uint32_t unit = 1;
    memcpy((uint8_t*)s + 104, &unit, 4);                     /* mem_unit */
    return put_user(p, buf, s, 112) ? 0 : err(LX_EFAULT);
}

/* prctl: what libraries and runtimes set about themselves. */
static int64_t sys_prctl(process_t* p, uint64_t op, uint64_t a) {
    switch (op) {
    case 1: case 4: case 38: case 0x59616d61:    /* PDEATHSIG, DUMPABLE, NO_NEW_PRIVS, Yama's PTRACER */
        return 0;
    case 3: return 1;                            /* GET_DUMPABLE */
    case 15: {                                   /* SET_NAME */
        char name[16];
        memset(name, 0, sizeof(name));
        for (int i = 0; i < 15; i++) {
            if (!uaccess_read(p->address_space, a + (uint64_t)i, &name[i], 1)) return err(LX_EFAULT);
            if (!name[i]) break;
        }
        memset(p->name, 0, sizeof(p->name));
        memcpy(p->name, name, sizeof(name));
        return 0;
    }
    case 16: {                                   /* GET_NAME */
        char name[16];
        memcpy(name, p->name, 15);
        name[15] = 0;
        return put_user(p, a, name, sizeof(name)) ? 0 : err(LX_EFAULT);
    }
    default: return err(LX_EINVAL);
    }
}

#define ADDR_NO_RANDOMIZE 0x0040000

static int64_t sys_personality(process_t* p, uint64_t persona) {
    int64_t old = proc_arch(p)->no_random ? ADDR_NO_RANDOMIZE : 0;
    if ((uint32_t)persona != 0xFFFFFFFFu) proc_arch(p)->no_random = (persona & ADDR_NO_RANDOMIZE) != 0;
    return old;
}

static int64_t sys_prlimit(process_t* p, uint64_t resource, uint64_t old) {
    if (!old) return 0;
    uint64_t lim[2] = { RLIM_INFINITY, RLIM_INFINITY };
    if (resource == RLIMIT_STACK) lim[0] = lim[1] = 8ULL << 20;
    if (resource == RLIMIT_NOFILE) lim[0] = lim[1] = 1024;
    return put_user(p, old, lim, sizeof(lim)) ? 0 : err(LX_EFAULT);
}

/* ---- Thread-local storage ---- */

static int64_t sys_arch_prctl(process_t* p, uint64_t code, uint64_t addr) {
    lp_arch_t* a = proc_arch(p);
    switch (code) {
    case ARCH_SET_FS:
        if (addr >= LP_USER_END) return err(LX_EPERM);
        a->fs_base = addr;
        machine_load_segment_bases(p);
        return 0;
    case ARCH_SET_GS:
        if (addr >= LP_USER_END) return err(LX_EPERM);
        a->gs_base = addr;
        machine_load_segment_bases(p);
        return 0;
    case ARCH_GET_FS:
        return put_user(p, addr, &a->fs_base, 8) ? 0 : err(LX_EFAULT);
    case ARCH_GET_GS:
        return put_user(p, addr, &a->gs_base, 8) ? 0 : err(LX_EFAULT);
    default:
        return err(LX_EINVAL);
    }
}

/* ---- Time and randomness (journaled) ---- */

/* The wall clock of p's machine. */
static uint64_t wall_ns(const process_t* p) { return clock_realtime_ns() + (uint64_t)sim_skew(p); }

static int64_t sys_clock_gettime(process_t* p, uint64_t clk, uint64_t ts) {
    uint64_t ns;
    switch (clk) {
    case 0: case 5: case 8:       /* REALTIME, REALTIME_COARSE, REALTIME_ALARM */
        ns = wall_ns(p);
        files_note_time(ns);
        break;
    case 1: case 4: case 6: case 7: case 9:   /* MONOTONIC*, BOOTTIME* */
    case 2: case 3:               /* PROCESS/THREAD_CPUTIME: one CPU, close enough */
        ns = clock_monotonic_ns();
        break;
    default:
        return err(LX_EINVAL);
    }
    uint64_t t[2] = { ns / 1000000000ULL, ns % 1000000000ULL };
    return put_user(p, ts, t, sizeof(t)) ? 0 : err(LX_EFAULT);
}

static int64_t sys_clock_getres(process_t* p, uint64_t clk, uint64_t ts) {
    if (clk > 9) return err(LX_EINVAL);
    uint64_t t[2] = { 0, clk == 5 || clk == 6 ? 1000000 : 1 };       /* the *_COARSE ones: a tick */
    return !ts || put_user(p, ts, t, sizeof(t)) ? 0 : err(LX_EFAULT);
}

static int64_t sys_gettimeofday(process_t* p, uint64_t tv, uint64_t tz) {
    if (tv) {
        uint64_t ns = wall_ns(p);
        files_note_time(ns);
        uint64_t t[2] = { ns / 1000000000ULL, (ns % 1000000000ULL) / 1000 };
        if (!put_user(p, tv, t, sizeof(t))) return err(LX_EFAULT);
    }
    if (tz) {
        uint32_t z[2] = { 0, 0 };
        if (!put_user(p, tz, z, sizeof(z))) return err(LX_EFAULT);
    }
    return 0;
}

static int64_t sys_time(process_t* p, uint64_t tloc) {
    uint64_t ns = wall_ns(p);
    files_note_time(ns);
    int64_t s = (int64_t)(ns / 1000000000ULL);
    if (tloc && !put_user(p, tloc, &s, 8)) return err(LX_EFAULT);
    return s;
}

static int64_t sys_getrandom(process_t* p, uint64_t buf, uint64_t len) {
    static uint8_t tmp[65536];
    /* Short reads are allowed: one journaled input of up to 64 KiB (#242). */
    if (len > sizeof(tmp)) len = sizeof(tmp);
    if (kentropy_fill(tmp, (uint32_t)len) != ENTROPY_REC_OK) return err(LX_EAGAIN);
    return put_user(p, buf, tmp, len) ? (int64_t)len : err(LX_EFAULT);
}

/* ---- Sleeping (#246) ---- */

static int64_t read_timespec(process_t* p, uint64_t uts, uint64_t* ns) {
    int64_t t[2];
    if (!uaccess_read(p->address_space, uts, t, sizeof(t))) return err(LX_EFAULT);
    if (t[0] < 0 || t[1] < 0 || t[1] >= 1000000000) return err(LX_EINVAL);
    *ns = (uint64_t)t[0] * 1000000000ULL + (uint64_t)t[1];
    return 0;
}

/* Block until the monotonic clock reaches `deadline`. */
static lx_after_t sleep_until(process_t* p, uint64_t deadline) {
    p->context.rax = 0;
    machine_block(p, WAIT_SLEEP, 0, deadline ? deadline : 1);
    return LX_SWITCHED;
}

static lx_after_t sys_nanosleep(process_t* p, uint64_t req, int64_t* r) {
    uint64_t ns;
    if ((*r = read_timespec(p, req, &ns)) < 0) return LX_CONTINUE;
    return sleep_until(p, clock_monotonic_ns() + ns);
}

static lx_after_t sys_clock_nanosleep(process_t* p, uint64_t clk, uint64_t flags, uint64_t req,
                                      int64_t* r) {
    uint64_t ns;
    if ((*r = read_timespec(p, req, &ns)) < 0) return LX_CONTINUE;
    bool realtime = clk == 0;
    if (!realtime && clk != 1 && clk != 7) { *r = err(LX_EINVAL); return LX_CONTINUE; }
    uint64_t now = clock_monotonic_ns();
    if (!(flags & 1)) return sleep_until(p, now + ns);          /* relative */
    if (realtime) {
        /* An absolute wall time: the same distance from now on the
         * monotonic clock. */
        uint64_t wall = wall_ns(p);
        files_note_time(wall);
        return sleep_until(p, ns > wall ? now + (ns - wall) : now);
    }
    return sleep_until(p, ns);
}

/* ---- Unimplemented calls ---- */

static uint8_t g_reported[512 / 8];

static int64_t enosys(process_t* p, uint64_t nr) {
    if (nr < 512 && !(g_reported[nr / 8] & (1u << (nr % 8)))) {
        g_reported[nr / 8] |= (uint8_t)(1u << (nr % 8));
        if (!machine_quiet()) {
            kprintf("linux: pid %d: system call %lu is not implemented (rip %lx)\n",
                    p->pid, nr, p->context.rip);
        }
    }
    return err(LX_ENOSYS);
}

bool linux_is_exit(uint64_t nr) {
    return nr == LX_exit || nr == LX_exit_group;
}

lx_after_t linux_syscall(process_t* p) {
    process_context_t* c = &p->context;
    uint64_t nr = c->rax;
    uint64_t a0 = c->rdi, a1 = c->rsi, a2 = c->rdx, a3 = c->r10;
    int64_t r;

    /* A fault a fuzzing test case injects, or a replay of one (#268). */
    if (fuzz_fault(p, nr, &r)) {
        c->rax = (uint64_t)r;
        return LX_CONTINUE;
    }
    /* Files and descriptors (#247): read, write, open, stat, ... */
    if (files_syscall(p, nr, &r)) {
        if (r == FILES_SWITCHED) return LX_SWITCHED;     /* blocked (#249) */
        c->rax = (uint64_t)r;
        return LX_CONTINUE;
    }
    /* Processes (#248): fork, execve, wait4, kill, ... */
    lx_after_t after;
    if (pctl_syscall(p, nr, &after)) return after;
    /* Signals and timers (#250). */
    if (ksig_syscall(p, nr, &after)) return after == LX_CONTINUE_KEEP ? LX_CONTINUE : after;
    switch (nr) {
    case LX_sched_yield:
        c->rax = 0;
        machine_yield(p);
        return LX_SWITCHED;
    case LX_nanosleep:
        if (sys_nanosleep(p, a0, &r) == LX_SWITCHED) return LX_SWITCHED;
        break;
    case LX_clock_nanosleep:
        if (sys_clock_nanosleep(p, a0, a1, a2, &r) == LX_SWITCHED) return LX_SWITCHED;
        break;
    case LX_getuid: case LX_geteuid: case LX_getgid: case LX_getegid:
                             r = 0; break;
    case LX_uname:           r = sys_uname(p, a0); break;
    case 99:                 r = sys_sysinfo(p, a0); break;
    case 135:                r = sys_personality(p, a0); break;
    case 157:                r = sys_prctl(p, a0, a1); break;
    case LX_arch_prctl:      r = sys_arch_prctl(p, a0, a1); break;
    case LX_set_tid_address: proc_arch(p)->clear_child_tid = a0; r = p->pid; break;
    case LX_set_robust_list: r = 0; break;
    case LX_rseq:            r = err(LX_ENOSYS); break;   /* libc falls back quietly */
    case LX_prlimit64:       r = sys_prlimit(p, a1, a3); break;
    case LX_getrlimit:       r = sys_prlimit(p, a0, a1); break;
    case LX_clock_gettime:   r = sys_clock_gettime(p, a0, a1); break;
    case 229:                r = sys_clock_getres(p, a0, a1); break;
    case LX_gettimeofday:    r = sys_gettimeofday(p, a0, a1); break;
    case LX_time:            r = sys_time(p, a0); break;
    case LX_getrandom:       r = sys_getrandom(p, a0, a1); break;
    case LX_brk:             r = vm_brk(p, a0); break;
    case LX_mmap:            r = vm_mmap(p, a0, a1, a2, a3, (int64_t)c->r8, c->r9); break;
    case LX_munmap:          r = vm_munmap(p, a0, a1); break;
    case LX_mprotect:        r = vm_mprotect(p, a0, a1, a2); break;
    case LX_mremap:          r = vm_mremap(p, a0, a1, a2, a3, c->r8); break;
    case LX_madvise:         r = vm_madvise(p, a0, a1, a2); break;
    case LP_NR_FUZZ_SNAPSHOT: r = fuzz_sys_snapshot(p, a0, a1, a2); break;   /* #267 */
    case LP_NR_FUZZ_DONE:    r = fuzz_sys_done(p, a0); break;
    default:                 r = enosys(p, nr); break;
    }
    c->rax = (uint64_t)r;
    return LX_CONTINUE;
}
