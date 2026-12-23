/* Laplace: which memory an x86-64 instruction accesses (#284). See include/insn_access.h. */

#include "insn_access.h"
#include "insn.h"

typedef struct {
    uint32_t len;
    uint8_t  rex;
    uint8_t  disp8;      /* what an 8-bit displacement counts (EVEX: more than bytes) */
    uint8_t  segment;    /* its prefix, 0x64 or 0x65 */
    bool     addr32;
    const uint8_t* modrm;
} form_t;

/* The address of the ModRM operand; false when it is a register. */
static bool operand(const form_t* f, const insn_regs_t* r, uint64_t* a) {
    const uint8_t* m = f->modrm;
    uint8_t mod = *m >> 6, rm = *m & 7, rexb = (f->rex & 1) << 3;
    if (mod == 3) return false;
    m++;
    uint32_t disp = mod == 1 ? 1 : mod == 2 ? 4 : 0;
    if (rm == 4) {
        uint8_t s = *m++, index = ((s >> 3) & 7) | (f->rex & 2) << 2;
        *a = index == 4 ? 0 : r->r[index] << (s >> 6);
        if (mod == 0 && (s & 7) == 5) disp = 4;
        else *a += r->r[(s & 7) | rexb];
    } else if (mod == 0 && rm == 5) {
        *a = r->rip + f->len;
        disp = 4;
    } else {
        *a = r->r[rm | rexb];
    }
    if (disp == 1) *a += (uint64_t)((int64_t)(int8_t)m[0] * f->disp8);
    if (disp == 4) {
        *a += (uint64_t)(int64_t)(int32_t)((uint32_t)m[0] | (uint32_t)m[1] << 8 | (uint32_t)m[2] << 16 | (uint32_t)m[3] << 24);
    }
    if (f->addr32) *a = (uint32_t)*a;
    if (f->segment) *a += f->segment == 0x64 ? r->fs : r->gs;
    return true;
}

typedef struct {
    uint32_t size;       /* of the ModRM operand; 0: none */
    bool     load, store;
} access_t;

static uint32_t fpu_size(uint8_t op, uint8_t reg) {
    switch (op) {
    case 0xD8: case 0xDA: return 4;
    case 0xDC: return 8;
    case 0xDE: return 2;
    case 0xD9: return reg < 4 ? 4 : reg == 4 || reg == 6 ? 28 : 2;
    case 0xDB: return reg < 4 ? 4 : 10;
    case 0xDD: return reg < 4 ? 8 : reg == 7 ? 2 : 108;
    default:   return reg < 4 ? 2 : reg == 4 || reg == 6 ? 10 : 8;
    }
}

/* One-byte opcodes. */
static access_t plain_access(uint8_t op, uint8_t reg, uint32_t w) {
    access_t a = { op & 1 ? w : 1, true, false };
    if (op < 0x40) {
        if ((op & 7) > 3) a.size = 0;
        a.store = !(op & 2) && op < 0x38;
    } else if (op == 0x63) a.size = 4;
    else if (op == 0x69 || op == 0x6B) a.size = w;
    else if (op >= 0x80 && op <= 0x83) a.store = reg != 7;
    else if (op == 0x84 || op == 0x85) a.store = false;
    else if (op == 0x86 || op == 0x87) a.store = true;
    else if (op == 0x88 || op == 0x89 || op == 0xC6 || op == 0xC7) { a.load = false; a.store = true; }
    else if (op == 0x8A || op == 0x8B) a.store = false;
    else if (op == 0x8C) { a.size = 2; a.load = false; a.store = true; }
    else if (op == 0x8E) a.size = 2;
    else if (op == 0x8F) { a.size = w == 2 ? 2 : 8; a.load = false; a.store = true; }
    else if (op == 0xC0 || op == 0xC1 || (op >= 0xD0 && op <= 0xD3)) a.store = true;
    else if (op >= 0xD8 && op <= 0xDF) {
        a.size = fpu_size(op, reg);
        a.store = op == 0xD9 ? reg == 2 || reg == 3 || reg >= 6 : op == 0xDB || op == 0xDF ? reg == 1 || reg == 2 || reg == 3 || reg >= 6
                : op == 0xDD ? (reg >= 1 && reg <= 3) || reg >= 6 : false;
        if (op == 0xDB && reg == 5) a.store = false;
        a.load = !a.store;
    } else if (op == 0xF6 || op == 0xF7) a.store = reg == 2 || reg == 3;
    else if (op == 0xFE) a.store = true;
    else if (op == 0xFF) {
        a.store = reg < 2;
        if (reg >= 2) a.size = w == 2 && reg == 6 ? 2 : 8;
    } else a.size = 0;                                          /* lea and the like */
    return a;
}

/* 0F opcodes, and those of VEX and EVEX with their vector length. pp: 0, 1 (66),
 * 2 (F3), 3 (F2). */
static access_t map1_access(uint8_t op, uint8_t reg, uint32_t w, uint32_t pp, uint32_t vl, bool vex) {
    access_t a = { vl, true, false };
    uint32_t scalar = pp == 2 ? 4 : pp == 3 ? 8 : vl;
#define STORES() do { a.load = false; a.store = true; } while (0)
    if (op == 0x10 || op == 0x11) { a.size = scalar; if (op & 1) STORES(); }
    else if (op == 0x12 || op == 0x13 || op == 0x16 || op == 0x17) {
        a.size = pp == 2 || (pp == 3 && vl > 16) ? vl : 8;
        if (op & 1) STORES();
    }
    else if (op == 0x0D || op == 0x18 || (op >= 0x19 && op <= 0x1F) || op == 0x01 || op == 0x00) a.size = 0;     /* hints */
    else if (op == 0x29 || op == 0x2B || op == 0xE7) { STORES(); if (op == 0xE7 && !vex && pp == 0) a.size = 8; }
    else if (op == 0x2A) a.size = pp >= 2 ? w : 8;
    else if (op == 0x2C || op == 0x2D) a.size = pp >= 2 ? scalar : 8;
    else if (op == 0x2E || op == 0x2F) a.size = pp == 1 ? 8 : 4;
    else if (!vex && op >= 0x40 && op <= 0x4F) a.size = w;
    else if (op >= 0x51 && op <= 0x5F) a.size = op == 0x5A && pp == 0 ? vl / 2 : op == 0x5B ? vl : scalar;
    else if (op == 0x6E) a.size = w == 8 ? 8 : 4;
    else if (op == 0x7E) { a.size = pp == 2 || w == 8 ? 8 : 4; if (pp != 2) STORES(); }
    else if (op == 0x7F) { STORES(); if (!vex && pp == 0) a.size = 8; }
    else if (op == 0x6F) { if (!vex && pp == 0) a.size = 8; }
    else if (op == 0xD6) { a.size = 8; STORES(); }
    else if (op == 0xE6) a.size = pp == 2 ? vl / 2 : vl;
    else if (op == 0xC2) a.size = scalar;
    else if (op == 0xC4) a.size = 2;
    else if (!vex && op >= 0x90 && op <= 0x9F) { a.size = 1; STORES(); }
    else if (!vex && (op == 0xA3 || op == 0xAB || op == 0xB3 || op == 0xBB || op == 0xBA)) {
        a.size = w;                                             /* the bit's word: see touches */
        a.store = op == 0xBA ? reg > 4 : op != 0xA3;
    }
    else if (!vex && (op == 0xA4 || op == 0xA5 || op == 0xAC || op == 0xAD)) { a.size = w; a.store = true; }
    else if (!vex && op == 0xAE) {
        a.size = reg == 2 || reg == 3 ? 4 : reg < 2 ? 512 : 0;
        if (reg == 0 || reg == 3) STORES();
    }
    else if (vex && op == 0xAE) { a.size = 4; if (reg == 3) STORES(); }
    else if (!vex && (op == 0xAF || op == 0xB8 || op == 0xBC || op == 0xBD)) a.size = w;
    else if (!vex && (op == 0xB0 || op == 0xB1 || op == 0xC0 || op == 0xC1)) { a.size = op & 1 ? w : 1; a.store = true; }
    else if (!vex && (op == 0xB6 || op == 0xBE)) a.size = 1;
    else if (!vex && (op == 0xB7 || op == 0xBF)) a.size = 2;
    else if (!vex && op == 0xC3) { a.size = w; STORES(); }
    else if (!vex && op == 0xC7) { a.size = reg == 1 ? 2 * (w == 8 ? 8 : 4) : 0; a.store = true; }
    else if (!vex && pp == 0 && op >= 0x60) a.size = 8;         /* MMX */
    return a;
#undef STORES
}

static bool overlap(uint64_t a, uint32_t n, uint64_t b, uint32_t m) {
#ifdef INSN_ACCESS_HOOK
    INSN_ACCESS_HOOK(a, n);                                     /* the host test asks what was found */
#endif
    return n && a < b + m && b < a + n;
}

bool insn_touches(const insn_regs_t* regs, insn_read_fn read, void* ctx, uint64_t addr, uint32_t len, bool write) {
    uint8_t b[INSN_MAX] = { 0 };
    insn_t d;
    uint32_t have = INSN_MAX;
    if (!read(ctx, regs->rip, b, have)) {
        have = (uint32_t)(4096 - (regs->rip & 4095));           /* the end of the mapped code */
        if (have >= INSN_MAX || !read(ctx, regs->rip, b, have)) return false;
    }
    if (!insn_decode(b, have, &d)) return false;
    form_t f = { d.len, 0, 1, 0, false, 0 };
    uint32_t i = 0, pp = 0, vl = 16, map = 0;
    bool osz = false, vex = false, broadcast = false;
    for (;; i++) {
        uint8_t c = b[i];
        if (c == 0x66) osz = true;
        else if (c == 0x67) f.addr32 = true;
        else if (c == 0xF2) pp = 3;
        else if (c == 0xF3) pp = 2;
        else if (c == 0x64 || c == 0x65) f.segment = c;
        else if (c != 0xF0 && c != 0x2E && c != 0x36 && c != 0x3E && c != 0x26) break;
    }
    if (!pp && osz) pp = 1;
    if ((b[i] & 0xF0) == 0x40) f.rex = b[i++];
    uint8_t op = b[i++];
    bool wide = (f.rex & 8) != 0;
    if (op == 0xC5) {
        f.rex = b[i] & 0x80 ? 0 : 4;
        vl = b[i] & 4 ? 32 : 16;
        pp = b[i++] & 3;
        map = 1;
        vex = true;
    } else if (op == 0xC4 || op == 0x62) {
        f.rex = (uint8_t)(~b[i] >> 5) & 7;                      /* R, X, B are inverted */
        map = b[i++] & (op == 0xC4 ? 31 : 7);
        wide = (b[i] & 0x80) != 0;
        pp = b[i] & 3;
        if (op == 0xC4) vl = b[i++] & 4 ? 32 : 16;
        else {
            i++;
            vl = 16u << ((b[i] >> 5) & 3);
            broadcast = (b[i++] & 0x10) != 0;
        }
        vex = true;
    } else if (op == 0x0F) {
        map = b[i] == 0x38 ? 2 : b[i] == 0x3A ? 3 : 1;
        if (map > 1) i++;
    }
    bool evex = op == 0x62 && vex;
    if (map) op = b[i++];
    uint8_t reg = (b[i] >> 3) & 7;
    uint32_t w = wide ? 8 : osz ? 2 : 4;
    uint64_t sp = regs->r[4], a;
    access_t x = { 0, true, false };

    if (map == 0) {
        /* The stack and string instructions, whose operands are implied. */
        uint32_t s = osz ? 2 : 8, e = op & 1 ? w : 1;
        bool push = (op >= 0x50 && op <= 0x57) || op == 0x68 || op == 0x6A || op == 0x9C || op == 0xE8 ||
                    (op == 0xFF && (reg == 2 || reg == 6));
        bool pop = (op >= 0x58 && op <= 0x5F) || op == 0x9D || op == 0xC2 || op == 0xC3 || op == 0x8F;
        if (push && overlap(sp - s, s, addr, len)) return true;
        if (pop && !write && overlap(sp, s, addr, len)) return true;
        if (op == 0xC9) return !write && overlap(regs->r[5], 8, addr, len);
        if (op >= 0xA0 && op <= 0xA3) {
            a = 0;
            for (int k = 7; k >= 0; k--) a = a << 8 | b[i + k];
            return (op >= 0xA2 || !write) && overlap(a, e, addr, len);
        }
        if (op >= 0xA4 && op <= 0xAF && op != 0xA8 && op != 0xA9) {
            bool stores = op <= 0xA5 || op == 0xAA || op == 0xAB;
            bool rdi = op != 0xAC && op != 0xAD, rsi = op <= 0xA7 || !rdi;
            if (pp >= 2 && !(f.addr32 ? (uint32_t)regs->r[1] : regs->r[1])) return false;
            return (rdi && (stores || !write) && overlap(regs->r[7], e, addr, len)) ||
                   (rsi && !write && overlap(regs->r[6], e, addr, len));
        }
        if ((op >= 0x40 && op < 0x63) || (op > 0x63 && op < 0x69) || op == 0x6A || (op >= 0x6C && op < 0x80) || op == 0x8D ||
            (op >= 0x90 && op < 0xC0) || (op >= 0xC2 && op <= 0xC5) || (op >= 0xC8 && op < 0xD0) || (op >= 0xD4 && op < 0xD8) ||
            (op >= 0xE0 && op < 0xF6) || (op >= 0xF8 && op < 0xFE)) return false;
        x = plain_access(op, reg, w);
    } else if (map == 1) {
        if (!vex && ((op >= 0x80 && op <= 0x8F) || (op >= 0xC8 && op <= 0xCF) || op == 0x05 || op == 0x0B || op == 0xA2 ||
                     op == 0x31 || op == 0x77)) return false;
        x = map1_access(op, reg, w, pp, vl, vex);
        if (vex && op == 0x77) return false;
    } else {
        x.size = vl;
        if (map == 2) {
            if (op == 0xF0 || op == 0xF1) {
                x.size = pp == 3 ? (op == 0xF0 ? 1 : w) : w;
                x.store = pp != 3 && op == 0xF1;
            } else if (op >= 0xF2 && op <= 0xF7) x.size = w;
            else if (op == 0x18 || op == 0x58) x.size = 4;
            else if (op == 0x19 || op == 0x59) x.size = 8;
            else if (op == 0x1A || op == 0x5A) x.size = 16;
            else if (op == 0x78) x.size = 1;
            else if (op == 0x79) x.size = 2;
            else if ((op >= 0x20 && op <= 0x25 && op != 0x22 && op != 0x21 && op != 0x24) || (op >= 0x30 && op <= 0x35 && op != 0x31 && op != 0x32 && op != 0x34)) x.size = vl / 2;
            else if (op == 0x21 || op == 0x24 || op == 0x31 || op == 0x34) x.size = vl / 4;
            else if (op == 0x22 || op == 0x32) x.size = vl / 8;
            else if (op >= 0x90 && op <= 0x93) return false;    /* gathers */
            else if (op >= 0x99 && op <= 0xBF && (op & 1) && ((op & 15) >= 9 || (op & 15) == 7)) x.size = wide ? 8 : 4;
            else if (op == 0x2E || op == 0x2F || op == 0x8E) x.store = true;
        } else {
            if (op >= 0x14 && op <= 0x17) {
                x.size = op == 0x14 ? 1 : op == 0x15 ? 2 : op == 0x16 && wide ? 8 : 4;
                x.store = true;
            } else if (op == 0x19 || op == 0x39) { x.size = 16; x.store = true; }
            else if (op == 0x18 || op == 0x38) x.size = 16;
            else if (op == 0x20) x.size = 1;
            else if (op == 0x21) x.size = 4;
            else if (op == 0x22) x.size = wide ? 8 : 4;
            else if (op == 0x0A) x.size = 4;
            else if (op == 0x0B) x.size = 8;
            else if (op == 0xF0) x.size = w;
        }
        if (x.store) x.load = false;
    }
    if (evex && broadcast) x.size = wide ? 8 : 4;
    if (!x.size || (write ? !x.store : !(x.load || x.store))) return false;
    if (evex) f.disp8 = (uint8_t)x.size;
    f.modrm = &b[i];
    if (!operand(&f, regs, &a)) return false;
    if (map == 1 && !vex && (op == 0xA3 || op == 0xAB || op == 0xB3 || op == 0xBB)) {
        /* The bit can be in another word than the operand. */
        uint8_t r = reg | (f.rex & 4) << 1;
        int64_t bit = w == 8 ? (int64_t)regs->r[r] : w == 4 ? (int32_t)regs->r[r] : (int16_t)regs->r[r];
        a += (uint64_t)((bit >> (w == 8 ? 6 : w == 4 ? 5 : 4)) * (int64_t)w);
    }
    return overlap(a, x.size, addr, len);
}
