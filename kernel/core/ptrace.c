/* Laplace core: one process tracing another. See include/core/ptrace.h. */

#include "core/ptrace.h"
#include "core/proc.h"
#include "core/mm.h"
#include "core/cpu.h"
#include "core/fpu.h"
#include "core/ksig.h"
#include "core/pctl.h"
#include "core/machine.h"
#include "core/files.h"

void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);

static inline int64_t err(int e) { return -(int64_t)e; }

/* lp_arch_t.pt_flags. The options are PTRACE_O_*'s bits from PT_OPTS up. */
#define PT_REPORTED   0x001      /* wait4 has had this stop */
#define PT_SYSCALL    0x002      /* stop at the next system call */
#define PT_IN_CALL    0x004      /* stopped before a call: it is made next, without a stop */
#define PT_CALL_DONE  0x008      /* stop after the call */
#define PT_STEP       0x010
#define PT_STEP_DONE  0x020      /* the step ended in the kernel */
#define PT_SEIZED     0x040
#define PT_EVENT      0x100      /* an event stop is due: pt_stop */
#define PT_EXITING    0x200      /* the exit event was reported */
#define PT_INTERRUPT  0x400
#define PT_EXITKILL   0x800
#define PT_OPTS       16
#define PT_RUN        (PT_REPORTED | PT_SYSCALL | PT_CALL_DONE | PT_STEP | PT_STEP_DONE)

#define O_SYSGOOD  0x01
#define O_FORK     0x02
#define O_VFORK    0x04
#define O_CLONE    0x08
#define O_EXEC     0x10
#define O_EXIT     0x40
#define O_KNOWN    0xFF
#define O_EXITKILL 0x100000

#define EV_FORK  1
#define EV_VFORK 2
#define EV_CLONE 3
#define EV_EXEC  4
#define EV_EXIT  6
#define EV_STOP  128

static uint32_t opts(const process_t* t) { return proc_arch(t)->pt_flags >> PT_OPTS; }

uint32_t ptrace_tracer(const process_t* t) {
    uint32_t by = proc_arch(t)->tracer;
    return by == PTRACE_NOBODY ? 0 : by;
}

bool ptrace_stopped(const process_t* t) {
    return t->state == PROCESS_STATE_BLOCKED && t->wait_reason == WAIT_TRACE;
}

bool ptrace_traced_by(const process_t* t, uint32_t tgid) {
    process_t* by = proc_arch(t)->tracer ? proc_by_pid(proc_arch(t)->tracer) : 0;
    return by && by->tgid == tgid;
}

bool ptrace_stepping(const process_t* t) { return (proc_arch(t)->pt_flags & PT_STEP) != 0; }

/* ---- Stopping ---- */

/* `stop` is the signal, and the event above it. */
static void stop(process_t* t, uint32_t code) {
    lp_arch_t* a = proc_arch(t);
    a->pt_flags &= ~(uint32_t)(PT_REPORTED | PT_STEP | PT_STEP_DONE);
    a->pt_stop = code;
    machine_block(t, WAIT_TRACE, 0, 0);
    process_t* by = proc_by_pid(a->tracer);
    if (!by) return;
    pctl_child_stopped(t);
    ksig_send(by, SIG_SIGCHLD, 4 /* CLD_TRAPPED */, (uint64_t)t->pid);
}

bool ptrace_report(process_t* t, uint32_t* status) {
    lp_arch_t* a = proc_arch(t);
    if (!ptrace_stopped(t) || (a->pt_flags & PT_REPORTED)) return false;
    a->pt_flags |= PT_REPORTED;
    *status = a->pt_stop << 8 | 0x7F;
    return true;
}

bool ptrace_signal(process_t* p, uint32_t sig) {
    if (!ptrace_tracer(p) || sig == SIG_SIGKILL) return false;
    stop(p, sig);
    return true;
}

bool ptrace_call_enter(process_t* p, uint64_t nr) {
    lp_arch_t* a = proc_arch(p);
    a->orig_rax = (int32_t)nr;
    if (!ptrace_tracer(p)) return false;
    if (linux_is_exit(nr) && (opts(p) & O_EXIT) && !(a->pt_flags & PT_EXITING)) {
        a->pt_flags |= PT_EXITING;
        a->pt_msg = (uint32_t)(p->context.rdi & 0xFF) << 8;
        p->context.rip -= 2;
        stop(p, SIG_SIGTRAP | EV_EXIT << 8);
        return true;
    }
    if (a->pt_flags & PT_IN_CALL) {
        a->pt_flags &= ~(uint32_t)PT_IN_CALL;
        if (a->pt_flags & PT_SYSCALL) a->pt_flags |= PT_CALL_DONE;
        return false;
    }
    if (!(a->pt_flags & PT_SYSCALL)) return false;
    a->pt_flags |= PT_IN_CALL;
    p->context.rip -= 2;                         /* made when it runs on; the registers show it begun */
    stop(p, SIG_SIGTRAP | ((opts(p) & O_SYSGOOD) ? 0x80 : 0));
    return true;
}

void ptrace_insn_done(process_t* p) {
    if (proc_arch(p)->pt_flags & PT_STEP) proc_arch(p)->pt_flags |= PT_STEP_DONE;
}

bool ptrace_before_user(process_t* p) {
    lp_arch_t* a = proc_arch(p);
    if (!ptrace_tracer(p)) return false;
    if (a->pt_flags & PT_EVENT) {
        a->pt_flags &= ~(uint32_t)PT_EVENT;
        uint32_t keep = a->pt_flags & (PT_STEP | PT_STEP_DONE);
        stop(p, a->pt_stop);
        a->pt_flags |= keep;
        return true;
    }
    if (a->pt_flags & PT_CALL_DONE) {
        a->pt_flags &= ~(uint32_t)PT_CALL_DONE;
        stop(p, SIG_SIGTRAP | ((opts(p) & O_SYSGOOD) ? 0x80 : 0));
        return true;
    }
    if (a->pt_flags & PT_STEP_DONE) {
        stop(p, SIG_SIGTRAP);
        return true;
    }
    if (a->pt_flags & PT_INTERRUPT) {
        a->pt_flags &= ~(uint32_t)PT_INTERRUPT;
        stop(p, SIG_SIGTRAP | EV_STOP << 8);
        return true;
    }
    return false;
}

/* ---- Events ---- */

static void event(process_t* p, uint32_t ev, uint32_t msg) {
    lp_arch_t* a = proc_arch(p);
    a->pt_stop = SIG_SIGTRAP | ev << 8;
    a->pt_msg = msg;
    a->pt_flags |= PT_EVENT;
}

void ptrace_exec(process_t* p) {
    lp_arch_t* a = proc_arch(p);
    a->pt_flags &= ~(uint32_t)PT_STEP_DONE;
    if (!ptrace_tracer(p)) return;
    if (opts(p) & O_EXEC) event(p, EV_EXEC, (uint32_t)p->pid);
    else if (!(a->pt_flags & PT_SEIZED)) ksig_send(p, SIG_SIGTRAP, SI_USER, (uint64_t)p->pid);
}

void ptrace_forked(process_t* p, process_t* child, uint64_t flags) {
    lp_arch_t* a = proc_arch(p);
    lp_arch_t* c = proc_arch(child);
    c->tracer = c->pt_flags = c->pt_stop = c->pt_msg = 0;
    if (!ptrace_tracer(p)) return;
    uint32_t ev = (flags & 0x4000) ? EV_VFORK : (flags & 0xFF) == SIG_SIGCHLD ? EV_FORK : EV_CLONE;
    if (!(opts(p) & (1u << ev))) return;
    c->tracer = a->tracer;
    c->pt_flags = (a->pt_flags & ~0xFFFFu) | (a->pt_flags & (PT_SEIZED | PT_EXITKILL));
    if (c->pt_flags & PT_SEIZED) c->pt_flags |= PT_INTERRUPT;
    else ksig_send(child, SIG_SIGSTOP, SI_USER, 0);
    event(p, ev, (uint32_t)child->pid);
}

/* ---- Going on ---- */

static void resume(process_t* t, uint64_t sig) {
    lp_arch_t* a = proc_arch(t);
    uint32_t was = a->pt_stop;
    a->pt_stop = 0;
    if (!ptrace_stopped(t)) return;
    uint64_t rax = t->context.rax;                  /* a wake sets it */
    machine_wake(t, (int64_t)rax);
    if (sig && sig <= 64 && (was >> 8) == 0) {
        ksig_resend(t, (uint32_t)sig, sig == (was & 0x7F));
    }
}

static void detach(process_t* t, uint64_t sig) {
    lp_arch_t* a = proc_arch(t);
    a->pt_flags = 0;
    resume(t, sig);
    a->pt_flags = 0;
    a->tracer = 0;
    a->pt_msg = 0;
}

void ptrace_tracer_gone(process_t* p) {
    for (uint32_t i = 0; i < proc_count(); i++) {
        process_t* t = proc_at(i);
        if (t == p || proc_arch(t)->tracer != (uint32_t)p->pid) continue;
        bool kill = (proc_arch(t)->pt_flags & PT_EXITKILL) != 0 && t->state != PROCESS_STATE_ZOMBIE;
        if (t->state == PROCESS_STATE_ZOMBIE) {
            proc_arch(t)->tracer = 0;               /* its parent's to reap */
            continue;
        }
        detach(t, 0);
        if (kill) {
            ksig_send(t, SIG_SIGKILL, SI_KERNEL, 0);
            i = ~0u;                                /* the table changed: again from the start */
        }
    }
}

/* ---- Registers ---- */

#define NREGS   27
#define R_RAX   10
#define R_ORIG  15
#define R_RIP   16
#define R_FLAGS 18

/* user_regs_struct. Stopped before a call: the call has begun. */
static void get_regs(process_t* t, uint64_t* r) {
    const process_context_t* c = &t->context;
    const lp_arch_t* a = proc_arch(t);
    bool in = (a->pt_flags & PT_IN_CALL) != 0;
    const uint64_t v[NREGS] = {
        c->r15, c->r14, c->r13, c->r12, c->rbp, c->rbx, c->r11, c->r10, c->r9, c->r8,
        in ? (uint64_t)err(LX_ENOSYS) : c->rax, c->rcx, c->rdx, c->rsi, c->rdi,
        in ? c->rax : (uint64_t)(int64_t)a->orig_rax,
        in ? c->rip + 2 : c->rip, SEL_UCODE, c->rflags, c->rsp, SEL_UDATA, a->fs_base, a->gs_base, 0, 0, 0, 0,
    };
    memcpy(r, v, sizeof(v));
}

static int64_t set_regs(process_t* t, const uint64_t* r) {
    process_context_t* c = &t->context;
    lp_arch_t* a = proc_arch(t);
    bool in = (a->pt_flags & PT_IN_CALL) != 0;
    /* An interrupted call is not made again when the tracer moves on. */
    if (!in && (r[R_RIP] != c->rip || r[R_ORIG] != (uint64_t)(int64_t)a->orig_rax)) a->interrupted = 0;
    if (r[21] >= LP_USER_END || r[22] >= LP_USER_END || r[R_RIP] >= LP_USER_END) return err(LX_EIO);
    c->r15 = r[0]; c->r14 = r[1]; c->r13 = r[2]; c->r12 = r[3]; c->rbp = r[4]; c->rbx = r[5]; c->r11 = r[6];
    c->r10 = r[7]; c->r9 = r[8]; c->r8 = r[9]; c->rcx = r[11]; c->rdx = r[12]; c->rsi = r[13]; c->rdi = r[14];
    c->rax = in ? r[R_ORIG] : r[R_RAX];
    if (!in) a->orig_rax = (int32_t)r[R_ORIG];
    c->rip = in ? r[R_RIP] - 2 : r[R_RIP];
    c->rflags = (r[R_FLAGS] & 0x40DD5ULL) | 0x202;
    c->rsp = r[19];
    a->fs_base = r[21];
    a->gs_base = r[22];
    machine_segments_changed(t);
    return 0;
}

static int64_t peek_user(process_t* t, uint64_t off, uint64_t* v) {
    uint64_t r[NREGS];
    if ((off & 7) || off >= 928) return err(LX_EIO);
    get_regs(t, r);
    *v = off < sizeof(r) ? r[off / 8] : 0;
    return 0;
}

static int64_t poke_user(process_t* t, uint64_t off, uint64_t v) {
    uint64_t r[NREGS];
    if ((off & 7) || off >= 928) return err(LX_EIO);
    if (off >= sizeof(r)) return v ? err(LX_EIO) : 0;    /* debug registers: only off */
    get_regs(t, r);
    r[off / 8] = v;
    return set_regs(t, r);
}

/* GETREGSET and SETREGSET: an iovec, shortened to what there is. */
static int64_t regset(process_t* p, process_t* t, uint64_t type, uint64_t uiov, bool set) {
    uint64_t iov[2];
    if (!uaccess_read(p->address_space, uiov, iov, sizeof(iov))) return err(LX_EFAULT);
    uint64_t r[NREGS];
    uint8_t fp[512];
    uint64_t size = type == 1 ? sizeof(r) : type == 2 ? sizeof(fp) : 0;
    if (!size) return err(LX_EINVAL);
    if (iov[1] > size) iov[1] = size;
    machine_fpu_flush();
    get_regs(t, r);
    memcpy(fp, proc_arch(t)->fpu, sizeof(fp));
    void* buf = type == 1 ? (void*)r : (void*)fp;
    if (!set) {
        if (!uaccess_write(p->address_space, iov[0], buf, iov[1])) return err(LX_EFAULT);
    } else {
        if (!uaccess_read(p->address_space, iov[0], buf, iov[1])) return err(LX_EFAULT);
        if (type == 1) {
            int64_t rc = set_regs(t, r);
            if (rc < 0) return rc;
        } else {
            machine_fpu_forget(t);
            memcpy(proc_arch(t)->fpu, fp, sizeof(fp));
            fpu_mark_used(proc_arch(t)->fpu);
            fpu_sanitize(proc_arch(t)->fpu);
        }
    }
    return uaccess_write(p->address_space, uiov, iov, sizeof(iov)) ? 0 : err(LX_EFAULT);
}

/* ---- The call ---- */

static int64_t attach(process_t* p, process_t* t, bool seize, uint64_t options) {
    lp_arch_t* a = proc_arch(t);
    if (t->tgid == p->tgid || a->tracer || t->state == PROCESS_STATE_ZOMBIE) return err(LX_EPERM);
    if (seize && (options & ~(uint64_t)(O_KNOWN | O_EXITKILL))) return err(LX_EIO);
    a->tracer = (uint32_t)p->pid;
    a->pt_flags = seize ? PT_SEIZED | (uint32_t)(options & O_KNOWN) << PT_OPTS |
                              ((options & O_EXITKILL) ? PT_EXITKILL : 0) : 0;
    a->pt_stop = a->pt_msg = 0;
    if (!seize) ksig_send(t, SIG_SIGSTOP, SI_USER, 0);
    return 0;
}

int64_t ptrace_syscall(process_t* p, uint64_t req, int64_t pid, uint64_t addr, uint64_t data) {
    if (req == 0) {                                                  /* TRACEME */
        lp_arch_t* a = proc_arch(p);
        process_t* parent = p->ppid ? proc_by_pid((uint32_t)p->ppid) : 0;
        if (a->tracer) return err(LX_EPERM);
        /* The first process has no parent here. On Linux it would have a
         * shell, which does not wait for stops: the call works and nothing
         * comes of it but a second call's failure. */
        a->tracer = parent ? (uint32_t)parent->pid : PTRACE_NOBODY;
        a->pt_flags = a->pt_stop = a->pt_msg = 0;
        return 0;
    }
    process_t* t = pid > 0 ? proc_by_pid((uint32_t)pid) : 0;
    if (!t) return err(LX_ESRCH);
    if (req == 16) return attach(p, t, false, 0);                    /* ATTACH */
    if (req == 0x4206) return addr ? err(LX_EIO) : attach(p, t, true, data);   /* SEIZE */
    lp_arch_t* a = proc_arch(t);
    if (a->tracer != (uint32_t)p->pid || t->state == PROCESS_STATE_ZOMBIE) return err(LX_ESRCH);
    if (req == 8) {                                                  /* KILL */
        ksig_send(t, SIG_SIGKILL, SI_USER, (uint64_t)p->pid);
        return 0;
    }
    if (req == 0x4207) {                                             /* INTERRUPT */
        if (!(a->pt_flags & PT_SEIZED)) return err(LX_EIO);
        if (ptrace_stopped(t)) return 0;
        a->pt_flags |= PT_INTERRUPT;
        ksig_interrupt(t);
        return 0;
    }
    if (!ptrace_stopped(t)) return err(LX_ESRCH);
    uint64_t v = 0;
    int64_t rc;
    switch (req) {
    case 1: case 2:                                                  /* PEEKTEXT, PEEKDATA */
        if (!uaccess_read(t->address_space, addr, &v, 8)) return err(LX_EIO);
        return uaccess_write(p->address_space, data, &v, 8) ? 0 : err(LX_EFAULT);
    case 3:                                                          /* PEEKUSER */
        if ((rc = peek_user(t, addr, &v)) < 0) return rc;
        return uaccess_write(p->address_space, data, &v, 8) ? 0 : err(LX_EFAULT);
    case 4: case 5:                                                  /* POKETEXT, POKEDATA */
        return uaccess_poke(t->address_space, addr, &data, 8) ? 0 : err(LX_EIO);
    case 6:
        return poke_user(t, addr, data);
    case 7: case 24: case 9:                                         /* CONT, SYSCALL, SINGLESTEP */
        if (data > 64) return err(LX_EIO);
        a->pt_flags &= ~(uint32_t)PT_RUN;
        if (req == 24) a->pt_flags |= PT_SYSCALL;
        if (req == 9) a->pt_flags |= PT_STEP;
        resume(t, data);
        return 0;
    case 17:                                                         /* DETACH */
        if (data > 64) return err(LX_EIO);
        detach(t, data);
        return 0;
    case 12: case 13: {                                              /* GETREGS, SETREGS */
        uint64_t r[NREGS];
        if (req == 13) return uaccess_read(p->address_space, data, r, sizeof(r)) ? set_regs(t, r) : err(LX_EFAULT);
        get_regs(t, r);
        return uaccess_write(p->address_space, data, r, sizeof(r)) ? 0 : err(LX_EFAULT);
    }
    case 14:                                                         /* GETFPREGS */
        machine_fpu_flush();
        return uaccess_write(p->address_space, data, proc_arch(t)->fpu, 512) ? 0 : err(LX_EFAULT);
    case 15: {                                                       /* SETFPREGS */
        uint8_t fp[512];
        if (!uaccess_read(p->address_space, data, fp, sizeof(fp))) return err(LX_EFAULT);
        machine_fpu_forget(t);
        memcpy(proc_arch(t)->fpu, fp, sizeof(fp));
        fpu_mark_used(proc_arch(t)->fpu);
        fpu_sanitize(proc_arch(t)->fpu);
        return 0;
    }
    case 0x4200:                                                     /* SETOPTIONS */
        if (data & ~(uint64_t)(O_KNOWN | O_EXITKILL)) return err(LX_EINVAL);
        a->pt_flags = (a->pt_flags & 0xFFFFu & ~(uint32_t)PT_EXITKILL) | (uint32_t)(data & O_KNOWN) << PT_OPTS |
                      ((data & O_EXITKILL) ? PT_EXITKILL : 0);
        return 0;
    case 0x4201:                                                     /* GETEVENTMSG */
        v = a->pt_msg;
        return uaccess_write(p->address_space, data, &v, 8) ? 0 : err(LX_EFAULT);
    case 0x4202: {                                                   /* GETSIGINFO */
        uint8_t si[128];
        uint32_t sig = a->pt_stop & 0xFF;
        if ((a->pt_stop >> 8) || sig == (SIG_SIGTRAP | 0x80)) {
            memset(si, 0, sizeof(si));
            int32_t code = (int32_t)a->pt_stop, five = SIG_SIGTRAP;
            memcpy(si, &five, 4);
            memcpy(si + 8, &code, 4);
        } else {
            ksig_info(t, sig, si);
        }
        return uaccess_write(p->address_space, data, si, sizeof(si)) ? 0 : err(LX_EFAULT);
    }
    case 0x4204: return regset(p, t, addr, data, false);
    case 0x4205: return regset(p, t, addr, data, true);
    default: return err(LX_EIO);
    }
}

int64_t ptrace_vm_rw(process_t* p, int64_t pid, uint64_t lvec, uint64_t ln, uint64_t rvec, uint64_t rn, bool write) {
    process_t* t = pid > 0 ? proc_by_pid((uint32_t)pid) : 0;
    if (!t || t->state == PROCESS_STATE_ZOMBIE) return err(LX_ESRCH);
    if (ln > 1024 || rn > 1024) return err(LX_EINVAL);
    uint64_t l[2] = { 0, 0 }, r[2] = { 0, 0 }, li = 0, ri = 0;
    int64_t done = 0;
    for (;;) {
        while (!l[1]) {
            if (li == ln) return done;
            if (!uaccess_read(p->address_space, lvec + 16 * li++, l, 16)) return done ? done : err(LX_EFAULT);
        }
        while (!r[1]) {
            if (ri == rn) return done;
            if (!uaccess_read(p->address_space, rvec + 16 * ri++, r, 16)) return done ? done : err(LX_EFAULT);
        }
        uint8_t b[512];
        uint64_t n = l[1] < r[1] ? l[1] : r[1], left = PAGE_SIZE - (r[0] & 0xFFF);
        if (n > sizeof(b)) n = sizeof(b);
        if (n > left) n = left;
        bool ok = write ? uaccess_read(p->address_space, l[0], b, n) && uaccess_write(t->address_space, r[0], b, n)
                        : uaccess_read(t->address_space, r[0], b, n) && uaccess_write(p->address_space, l[0], b, n);
        if (!ok) return done ? done : err(LX_EFAULT);
        l[0] += n; l[1] -= n;
        r[0] += n; r[1] -= n;
        done += (int64_t)n;
    }
}
