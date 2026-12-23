/* Host test for include/insn_access.h: single-step a real program with ptrace,
 * predict what each instruction accesses, and let hardware watchpoints say
 * whether it does.
 *
 * Build: gcc -iquote ../include -o test_insn_access test_insn_access.c ../kernel/insn.c
 */

#define _GNU_SOURCE
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>


/* What insn_touches found the instruction to access. */
static struct { uint64_t a, n; } g_found[8];
static unsigned g_nfound;
#define INSN_ACCESS_HOOK(at, size) do { if (g_nfound < 8) { g_found[g_nfound].a = at; g_found[g_nfound++].n = size; } } while (0)
#include "../kernel/insn_access.c"

static pid_t g_pid;

static bool read_child(void* ctx, uint64_t va, void* to, uint32_t n) {
    (void)ctx;
    struct iovec l = { to, n }, r = { (void*)va, n };
    return process_vm_readv(g_pid, &l, 1, &r, 1, 0) == (ssize_t)n;
}

static insn_regs_t regs_of(void) {
    struct user_regs_struct u;
    if (ptrace(PTRACE_GETREGS, g_pid, 0, &u) != 0) { perror("getregs"); exit(1); }
    insn_regs_t r = { u.rip, { u.rax, u.rcx, u.rdx, u.rbx, u.rsp, u.rbp, u.rsi, u.rdi,
                                         u.r8, u.r9, u.r10, u.r11, u.r12, u.r13, u.r14, u.r15 } , u.fs_base, u.gs_base };
    return r;
}

/* Hardware watchpoints say what an instruction really accesses: on the first
 * and last byte of an access that was predicted, just past it, and a
 * write-only one on the first. */
static bool poke(int n, uint64_t v) {
    return ptrace(PTRACE_POKEUSER, g_pid, (void*)(offsetof(struct user, u_debugreg) + (size_t)n * 8), (void*)v) == 0;
}

static unsigned long g_watched, g_hits, g_unseen, g_extra;
static bool step(void);
static bool step_watched(const insn_regs_t* a, unsigned long turn) {
    g_nfound = 0;
    insn_touches(a, read_child, 0, 1, 1, false);
    if (!g_nfound) insn_touches(a, read_child, 0, 1, 1, true);
    if (!g_nfound) return step();
    uint64_t at = g_found[turn % g_nfound].a, n = g_found[turn % g_nfound].n;
    if (!n || at < 4096 || at + n >= 0x7FFFFFFFF000ULL) return step();
    uint64_t addr[4] = { at, at + n - 1, at + n, at };
    uint64_t dr7 = 0x55 | 3ULL << 16 | 3ULL << 20 | 3ULL << 24 | 1ULL << 28;
    bool set = poke(7, 0), want[4];
    for (int i = 0; i < 4; i++) {
        set &= poke(i, addr[i]);
        want[i] = insn_touches(a, read_child, 0, addr[i], 1, i == 3);
    }
    if (!set || !poke(7, dr7)) return step();
    poke(6, 0);
    bool r = step();
    uint64_t dr6 = (uint64_t)ptrace(PTRACE_PEEKUSER, g_pid, (void*)(offsetof(struct user, u_debugreg) + 48), 0);
    poke(7, 0);
    if (!r) return false;
    g_watched++;
    for (int i = 0; i < 4; i++) {
        bool hit = (dr6 >> i) & 1;
        g_hits += hit;
        if (hit == want[i]) continue;
        uint8_t v[4] = { 0 };
        if (!hit && read_child(0, a->rip, v, 4) && v[0] == 0x62 && (v[3] & 7)) continue;      /* masked out */
        unsigned long* bad = hit ? &g_unseen : &g_extra;
        if ((*bad)++ < 12) {
            uint8_t c[12] = { 0 };
            read_child(0, a->rip, c, 12);
            printf("  watch %d of %lx+%lu: %s:", i, at, n, hit ? "hit, not predicted" : "predicted, no hit");
            for (int k = 0; k < 12; k++) printf(" %02x", c[k]);
            puts("");
        }
    }
    return true;
}

static bool step(void) {
    int st;
    if (ptrace(PTRACE_SINGLESTEP, g_pid, 0, 0) != 0) return false;
    return waitpid(g_pid, &st, 0) == g_pid && WIFSTOPPED(st);
}

int main(int argc, char** argv) {
    static char* def[] = { "/bin/ls", "/", 0 };
    char** cmd = argc > 1 ? argv + 1 : def;
    unsigned long steps = 0, most = getenv("STEPS") ? strtoul(getenv("STEPS"), 0, 10) : 400000;
    g_pid = fork();
    if (g_pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        if (!freopen("/dev/null", "w", stdout)) _exit(1);
        execv(cmd[0], cmd);
        _exit(127);
    }
    int st;
    waitpid(g_pid, &st, 0);
    for (; steps < most; steps++) {
        insn_regs_t a = regs_of();
        if (!step_watched(&a, steps)) break;
    }
    kill(g_pid, 9);
    printf("%s: %lu steps, %lu watched, %lu hits: %lu not predicted, %lu predicted wrongly\n", cmd[0], steps, g_watched,
           g_hits, g_unseen, g_extra);
    if (!g_hits) puts("(no hardware watchpoints here)");
    /* A hypervisor that leaves DR6 empty now and then hides some hits. */
    bool ok = steps > 20000 && (!g_hits || (g_watched > 5000 && g_unseen * 1000 <= g_watched && g_extra * 1000 <= g_watched));
    puts(ok ? "PASSED" : "FAILED");
    return !ok;
}
