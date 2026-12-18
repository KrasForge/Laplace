/* Laplace: fuzz-case.v1 and the shared-memory control header (#268).
 * See include/fuzz_proto.h. Pure. */

#include "fuzz_proto.h"

#ifdef LAPLACE_KERNEL
void* memset(void* dst, int c, unsigned long n);
void* memcpy(void* dst, const void* src, unsigned long n);
#else
#include <string.h>
#endif

uint32_t fz_crc32(uint32_t crc, const void* data, uint32_t len) {
    const uint8_t* p = (const uint8_t*)data;
    crc = ~crc;
    for (uint32_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static uint32_t pad8(uint32_t n) { return (n + 7u) & ~7u; }

/* Section offsets for these counts; false when they overflow 32 bits. */
typedef struct {
    uint32_t payload, preempt, clock, entropy, fault, end;
} layout_t;

static bool layout(uint32_t payload_len, uint32_t np, uint32_t nc, uint32_t ne, uint32_t nf, layout_t* l) {
    uint64_t off = sizeof(fz_case_hdr_t);
    l->payload = (uint32_t)off;
    off += pad8(payload_len);
    l->preempt = (uint32_t)off;
    off += pad8(np * 4u);
    l->clock = (uint32_t)off;
    off += (uint64_t)nc * 8u;
    l->entropy = (uint32_t)off;
    off += (uint64_t)ne * 8u;
    l->fault = (uint32_t)off;
    off += (uint64_t)nf * sizeof(fz_fault_t);
    if (off > 0xFFFFFFFFull || payload_len > 0xFFFFFFF0u) return false;
    l->end = (uint32_t)off;
    return true;
}

uint32_t fz_case_size(uint32_t payload_len, uint32_t np, uint32_t nc, uint32_t ne, uint32_t nf) {
    layout_t l;
    return layout(payload_len, np, nc, ne, nf, &l) ? l.end : 0;
}

uint32_t fz_case_encode(const fz_case_t* c, uint8_t* out, uint32_t cap) {
    if (c->n_preempt > FZ_CASE_MAX_OVERRIDES || c->n_clock > FZ_CASE_MAX_OVERRIDES ||
        c->n_entropy > FZ_CASE_MAX_OVERRIDES || c->n_fault > FZ_CASE_MAX_OVERRIDES) {
        return 0;
    }
    layout_t l;
    if (!layout(c->payload_len, c->n_preempt, c->n_clock, c->n_entropy, c->n_fault, &l) || l.end > cap) return 0;
    memset(out, 0, l.end);
    fz_case_hdr_t* h = (fz_case_hdr_t*)out;
    h->magic = FZ_CASE_MAGIC;
    h->version = FZ_CASE_VERSION;
    h->total_len = l.end;
    h->payload_len = c->payload_len;
    h->n_preempt = (uint16_t)c->n_preempt;
    h->n_clock = (uint16_t)c->n_clock;
    h->n_entropy = (uint16_t)c->n_entropy;
    h->n_fault = (uint16_t)c->n_fault;
    if (c->payload_len) memcpy(out + l.payload, c->payload, c->payload_len);
    if (c->n_preempt) memcpy(out + l.preempt, c->preempt, c->n_preempt * 4u);
    if (c->n_clock) memcpy(out + l.clock, c->clock, c->n_clock * 8u);
    if (c->n_entropy) memcpy(out + l.entropy, c->entropy, c->n_entropy * 8u);
    if (c->n_fault) memcpy(out + l.fault, c->fault, c->n_fault * sizeof(fz_fault_t));
    h->crc = fz_crc32(0, out, l.end);
    return l.end;
}

int fz_case_decode(const uint8_t* buf, uint32_t len, fz_case_t* out) {
    if (!buf || len < sizeof(fz_case_hdr_t)) return FZ_ERR_LENGTH;
    fz_case_hdr_t h;
    memcpy(&h, buf, sizeof(h));
    if (h.magic != FZ_CASE_MAGIC) return FZ_ERR_CASE;
    if (h.version != FZ_CASE_VERSION) return FZ_ERR_VERSION;
    if (h.total_len != len) return FZ_ERR_LENGTH;
    if (h.n_preempt > FZ_CASE_MAX_OVERRIDES || h.n_clock > FZ_CASE_MAX_OVERRIDES ||
        h.n_entropy > FZ_CASE_MAX_OVERRIDES || h.n_fault > FZ_CASE_MAX_OVERRIDES) {
        return FZ_ERR_LENGTH;
    }
    layout_t l;
    if (!layout(h.payload_len, h.n_preempt, h.n_clock, h.n_entropy, h.n_fault, &l) || l.end != len) {
        return FZ_ERR_LENGTH;
    }
    /* The CRC over the case with its crc field zero. */
    fz_case_hdr_t z = h;
    z.crc = 0;
    uint32_t crc = fz_crc32(0, &z, sizeof(z));
    crc = fz_crc32(crc, buf + sizeof(z), len - (uint32_t)sizeof(z));
    if (crc != h.crc) return FZ_ERR_CRC;
    out->payload = buf + l.payload;
    out->payload_len = h.payload_len;
    out->preempt = (const uint32_t*)(buf + l.preempt);
    out->n_preempt = h.n_preempt;
    out->clock = (const int64_t*)(buf + l.clock);
    out->n_clock = h.n_clock;
    out->entropy = (const uint64_t*)(buf + l.entropy);
    out->n_entropy = h.n_entropy;
    out->fault = (const fz_fault_t*)(buf + l.fault);
    out->n_fault = h.n_fault;
    return FZ_OK;
}

int fz_ctrl_check(const fz_ctrl_t* c, uint64_t last_done) {
    if (c->magic != FZ_MAGIC) return FZ_ERR_MAGIC;
    if (c->version != FZ_VERSION) return FZ_ERR_VERSION;
    if (c->run_seq != last_done + 1) return FZ_ERR_STALE;
    if (c->input_len < sizeof(fz_case_hdr_t) || c->input_len > FZ_INPUT_MAX) return FZ_ERR_LENGTH;
    return FZ_OK;
}

uint32_t fz_cov_edges(const uint8_t* map, uint32_t len) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < len; i++) n += map[i] != 0;
    return n;
}
