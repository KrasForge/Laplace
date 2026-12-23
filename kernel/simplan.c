/* Laplace: fault plans. See include/simplan.h. */

#include "simplan.h"

typedef struct { const char* p; const char* end; } cur_t;

static void blanks(cur_t* c) { while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\r')) c->p++; }
static bool at_end(cur_t* c) { blanks(c); return c->p >= c->end || *c->p == '#'; }

static bool take(cur_t* c, char ch) {
    blanks(c);
    if (c->p >= c->end || *c->p != ch) return false;
    c->p++;
    return true;
}

static bool is_word(char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'); }

/* A keyword, whole. */
static bool word(cur_t* c, const char* w) {
    blanks(c);
    const char* s = c->p;
    while (*w && s < c->end && *s == *w) { s++; w++; }
    if (*w || (s < c->end && is_word(*s))) return false;
    c->p = s;
    return true;
}

static bool number(cur_t* c, uint64_t max, uint64_t* out) {
    blanks(c);
    if (c->p >= c->end || *c->p < '0' || *c->p > '9') return false;
    uint64_t v = 0;
    while (c->p < c->end && *c->p >= '0' && *c->p <= '9') {
        uint64_t d = (uint64_t)(*c->p++ - '0');
        if (v > (max - d) / 10) return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

static const struct { const char* name; uint64_t ns; } UNITS[] = {
    { "h", 3600000000000ULL }, { "m", 60000000000ULL }, { "s", 1000000000ULL }, { "ms", 1000000ULL },
    { "us", 1000ULL }, { "ns", 1ULL },
};
#define TIME_MAX (1ULL << 53)              /* 104 days */

static bool duration(cur_t* c, uint64_t* out) {
    uint64_t v;
    if (!number(c, TIME_MAX, &v)) return false;
    for (uint32_t i = 0; i < sizeof(UNITS) / sizeof(UNITS[0]); i++) {
        if (!word(c, UNITS[i].name)) continue;
        if (v > TIME_MAX / UNITS[i].ns) return false;
        *out = v * UNITS[i].ns;
        return true;
    }
    return false;
}

static bool node(cur_t* c, uint8_t* out) {
    uint64_t v;
    if (!number(c, SIM_NODES, &v) || !v) return false;
    *out = (uint8_t)v;
    return true;
}

/* A node an action is for: a number, or `it`. */
static bool target(cur_t* c, const sim_fault_t* f, uint8_t* out) {
    if (f->trigger != SIM_AT && word(c, "it")) { *out = SIM_IT; return true; }
    return node(c, out);
}

static bool ends(cur_t* c, const sim_fault_t* f, uint8_t* a, uint8_t* b, bool* both) {
    if (take(c, '*')) *a = SIM_ALL; else if (!target(c, f, a)) return false;
    *both = false;
    if (take(c, '-')) *both = true;
    else if (!take(c, '>')) return false;
    if (take(c, '*')) *b = SIM_ALL; else if (!target(c, f, b)) return false;
    return *a != *b;
}

static bool link(cur_t* c, uint8_t* a, uint8_t* b, bool* both) {
    if (!node(c, a)) return false;
    *both = false;
    if (take(c, '-')) *both = true;
    else if (!take(c, '>')) return false;
    return node(c, b) && *a != *b;
}

static const char* const OPS[SIM_OPS] = { "write", "fsync", "rename", "create", "unlink" };

static const char* trigger(cur_t* c, sim_fault_t* f) {
    uint64_t n;
    bool both;
    if (word(c, "at")) {
        f->trigger = SIM_AT;
        return duration(c, &f->at) ? 0 : "at: a time, e.g. 1500ms";
    }
    if (word(c, "msg")) {
        f->trigger = SIM_MSG;
        if (!link(c, &f->from, &f->to, &both) || both) return "msg: a link, e.g. 1>2";
    } else if (word(c, "disk")) {
        f->trigger = SIM_DISK;
        if (!node(c, &f->from)) return "disk: a node";
        f->op = SIM_OPS;
        for (uint8_t i = 0; i < SIM_OPS && f->op == SIM_OPS; i++) if (word(c, OPS[i])) f->op = i;
        if (f->op == SIM_OPS) return "disk: write, fsync, rename, create, or unlink";
    } else if (word(c, "say")) {
        f->trigger = SIM_SAY;
        if (take(c, '*')) f->from = SIM_IT;
        else if (!node(c, &f->from)) return "say: a node, or *";
    } else {
        return "a trigger: at, msg, disk, or say";
    }
    if (!number(c, 0xFFFFFFFFu, &n) || !n) return "which one, from 1";
    f->nth = (uint32_t)n;
    if (f->trigger != SIM_SAY) return 0;
    if (!take(c, '"')) return "say: the text, in quotes";
    uint32_t k = 0;
    while (c->p < c->end && *c->p != '"' && k < SIMPLAN_TEXT - 1) f->text[k++] = *c->p++;
    return k && take(c, '"') ? 0 : "say: a text of 1 to 47 characters, in quotes";
}

static const char* action(cur_t* c, sim_fault_t* f) {
    uint64_t t = 0;
    static const struct { const char* name; uint8_t act; uint64_t ns; bool need; } NODE[] = {
        { "power", SIM_POWER, 1000000000ULL, false }, { "kill", SIM_KILL, 100000000ULL, false },
        { "pause", SIM_PAUSE, 0, true },
    };
    if (word(c, "cut")) {
        f->action = SIM_CUT;
        if (!ends(c, f, &f->a, &f->b, &f->both)) return "cut: a link, e.g. 1>2, 1-2, or 1-*";
        if (word(c, "for")) {
            if (!duration(c, &t) || !t) return "for: a duration, e.g. 3s";
            f->ns = (int64_t)t;
        }
        return 0;
    }
    if (word(c, "heal")) {
        f->action = SIM_HEAL;
        return ends(c, f, &f->a, &f->b, &f->both) ? 0 : "heal: a link, e.g. 1>2, 1-2, or 1-*";
    }
    if (word(c, "reseed")) {
        f->action = SIM_RESEED;
        f->a = SIM_ALL;
        if (!number(c, (uint64_t)1 << 62, &t)) return "reseed: a number";
        f->by = (int64_t)t;
        return 0;
    }
    if (word(c, "slow")) {
        f->action = SIM_SLOW;
        if (!target(c, f, &f->a)) return "slow: a node";
        if (!word(c, "by") || !duration(c, &t) || !t) return "slow: by how much, e.g. by 4s";
        f->by = (int64_t)t;
        if (!word(c, "for") || !duration(c, &t) || !t) return "slow: for how long, e.g. for 1s";
        f->ns = (int64_t)t;
        return 0;
    }
    for (uint32_t i = 0; i < 3; i++) {
        if (!word(c, NODE[i].name)) continue;
        f->action = NODE[i].act;
        if (!target(c, f, &f->a)) return "a node";
        f->ns = (int64_t)NODE[i].ns;
        if (word(c, "for")) {
            if (word(c, "good")) { f->ns = -1; return f->action == SIM_PAUSE ? "pause: for how long" : 0; }
            if (!duration(c, &t) || !t) return "for: a duration, e.g. 3s, or good";
            f->ns = (int64_t)t;
        } else if (NODE[i].need) {
            return "pause: for how long";
        }
        return 0;
    }
    if (word(c, "skew")) {
        f->action = SIM_SKEW;
        if (!target(c, f, &f->a)) return "skew: a node";
        bool neg = take(c, '-');
        if (!neg) take(c, '+');
        if (!duration(c, &t)) return "skew: how far, e.g. -30s";
        f->ns = neg ? -(int64_t)t : (int64_t)t;
        return 0;
    }
    if (word(c, "drop")) f->action = SIM_DROP;
    else if (word(c, "dup")) f->action = SIM_DUP;
    else if (word(c, "delay")) {
        f->action = SIM_DELAY;
        if (!duration(c, &t)) return "delay: a duration";
        f->ns = (int64_t)t;
    } else {
        return "an action: cut, heal, power, kill, pause, skew, slow, reseed, drop, delay, or dup";
    }
    return f->trigger == SIM_MSG ? 0 : "drop, delay, and dup are for a msg trigger";
}

uint32_t simplan_lines(const char* text, uint64_t len) {
    uint32_t n = 1;
    for (uint64_t i = 0; i < len; i++) n += text[i] == '\n';
    return n;
}

uint32_t simplan_parse(const char* text, uint64_t len, sim_plan_t* p, uint32_t cap, const char** why) {
    p->lat_min = 500000;
    p->lat_max = 5000000;
    p->end_at = 0;
    p->end_node = 0;
    p->end_fail = false;
    p->n = 0;
    uint32_t line = 0;
    *why = 0;
    for (uint64_t i = 0; i < len;) {
        cur_t c = { text + i, text + i };
        while (i < len && text[i] != '\n') i++;
        c.end = text + i++;
        line++;
        if (at_end(&c)) continue;
        if (word(&c, "latency")) {
            if (!duration(&c, &p->lat_min) || !duration(&c, &p->lat_max) || p->lat_max < p->lat_min) {
                *why = "latency: the least and the most, e.g. 500us 5ms";
            }
        } else if (word(&c, "end")) {
            uint8_t n;
            if (word(&c, "node")) {
                if (node(&c, &n)) p->end_node = n; else *why = "end node: a node";
            } else if (word(&c, "fail")) {
                p->end_fail = true;
            } else if (!duration(&c, &p->end_at) || !p->end_at) {
                *why = "end: a time, node N, or fail";
            }
        } else if (p->n == cap) {
            *why = "too many faults";
        } else {
            sim_fault_t* f = &p->faults[p->n];
            uint8_t* z = (uint8_t*)f;
            for (uint32_t k = 0; k < sizeof(*f); k++) z[k] = 0;
            f->line = line;
            *why = trigger(&c, f);
            if (!*why && !take(&c, ':')) *why = "a colon after the trigger";
            if (!*why) *why = action(&c, f);
            if (!*why) p->n++;
        }
        if (!*why && !at_end(&c)) *why = "more than expected on the line";
        if (*why) return line;
    }
    return 0;
}

/* ---- Text ---- */

typedef struct { char* b; uint32_t n, cap; } out_t;
static void ch(out_t* o, char c) { if (o->n + 1 < o->cap) o->b[o->n++] = c; }
static void str(out_t* o, const char* s) { while (*s) ch(o, *s++); }
static void num(out_t* o, uint64_t v) {
    char t[24];
    int k = 0;
    do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (k) ch(o, t[--k]);
}
static void dur(out_t* o, uint64_t ns) {
    uint32_t i = 0;
    while (ns && i < 5 && ns % UNITS[i].ns) i++;
    if (!ns) i = 2;
    num(o, ns / UNITS[i].ns);
    str(o, UNITS[i].name);
}
static void who(out_t* o, uint8_t n) { if (n == SIM_IT) str(o, "it"); else if (n == SIM_ALL) ch(o, '*'); else num(o, n); }
static void lnk(out_t* o, uint8_t a, uint8_t b, bool both) { who(o, a); ch(o, both ? '-' : '>'); who(o, b); }

uint32_t simplan_format(const sim_fault_t* f, char* buf, uint32_t cap) {
    out_t o = { buf, 0, cap };
    switch (f->trigger) {
    case SIM_AT: str(&o, "at "); dur(&o, f->at); break;
    case SIM_MSG: str(&o, "msg "); lnk(&o, f->from, f->to, false); ch(&o, ' '); num(&o, f->nth); break;
    case SIM_DISK:
        str(&o, "disk "); num(&o, f->from); ch(&o, ' '); str(&o, OPS[f->op % SIM_OPS]); ch(&o, ' '); num(&o, f->nth);
        break;
    default:
        str(&o, "say "); if (f->from) num(&o, f->from); else ch(&o, '*'); ch(&o, ' '); num(&o, f->nth); str(&o, " \""); str(&o, f->text); ch(&o, '"');
    }
    str(&o, ": ");
    static const char* const ACT[] = { "?", "cut ", "heal ", "power ", "kill ", "pause ", "skew ", "drop", "delay ", "dup", "slow ", "reseed " };
    str(&o, ACT[f->action <= SIM_RESEED ? f->action : 0]);
    switch (f->action) {
    case SIM_CUT: case SIM_HEAL:
        lnk(&o, f->a, f->b, f->both);
        if (f->ns) { str(&o, " for "); dur(&o, (uint64_t)f->ns); }
        break;
    case SIM_POWER: case SIM_KILL: case SIM_PAUSE:
        who(&o, f->a);
        str(&o, " for ");
        if (f->ns < 0) str(&o, "good"); else dur(&o, (uint64_t)f->ns);
        break;
    case SIM_RESEED:
        num(&o, (uint64_t)f->by);
        break;
    case SIM_SLOW:
        who(&o, f->a);
        str(&o, " by ");
        dur(&o, (uint64_t)f->by);
        str(&o, " for ");
        dur(&o, (uint64_t)f->ns);
        break;
    case SIM_SKEW:
        who(&o, f->a);
        str(&o, f->ns < 0 ? " -" : " +");
        dur(&o, (uint64_t)(f->ns < 0 ? -f->ns : f->ns));
        break;
    case SIM_DELAY: dur(&o, (uint64_t)f->ns); break;
    default: break;
    }
    if (cap) buf[o.n] = 0;
    return o.n;
}
