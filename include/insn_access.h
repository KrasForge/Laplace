/* Laplace: which memory an x86-64 instruction accesses (#284).
 *
 * For a debug trap that does not say what it is for (core/machine.c): did the
 * instruction before it touch a watched address? Pure; the host test
 * (tests/test_insn_access.c) compares it with hardware watchpoints on real
 * programs.
 */

#ifndef INSN_ACCESS_H
#define INSN_ACCESS_H

#include <stdint.h>
#include <stdbool.h>

/* Registers before the instruction, in the CPU's numbering (rax, rcx, rdx,
 * rbx, rsp, rbp, rsi, rdi, r8 to r15), and the bases of fs and gs. */
typedef struct {
    uint64_t rip, r[16], fs, gs;
} insn_regs_t;

typedef bool (*insn_read_fn)(void* ctx, uint64_t va, void* to, uint32_t n);

/* Did the instruction at regs->rip, with these registers before it, access any
 * of the `len` bytes at `addr` (write: did it store there)? One whose operand it
 * cannot work out (gathers, XSAVE's areas) counts as one that did not; one with
 * an AVX-512 mask as if the mask were full. */
bool insn_touches(const insn_regs_t* regs, insn_read_fn read, void* ctx, uint64_t addr, uint32_t len, bool write);

#endif /* INSN_ACCESS_H */
