/* Host tests for the fuzzing transport's formats (#268): fuzz-case.v1
 * serialization, bounds checks, and the guest's check of the control header. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_proto.h"

static int g_fail, g_pass;
#define CHECK(c, msg) do { if (c) g_pass++; else { g_fail++; printf("FAIL: %s (line %d)\n", msg, __LINE__); } } while (0)

static uint8_t g_buf[FZ_INPUT_MAX] __attribute__((aligned(8)));

static uint32_t sample(fz_case_t* c) {
    static const uint8_t payload[] = "GET /item/1000 HTTP/1.0\r\n\r\n";
    static const uint32_t pre[] = { 3, 17, 4 };
    static const int64_t clk[] = { 250000, -7 };
    static const uint64_t ent[] = { 0x1122334455667788ULL };
    static const fz_fault_t flt[] = { { 12, 2, 12, 0 } };
    memset(c, 0, sizeof(*c));
    c->payload = payload;
    c->payload_len = sizeof(payload) - 1;
    c->preempt = pre;  c->n_preempt = 3;
    c->clock = clk;    c->n_clock = 2;
    c->entropy = ent;  c->n_entropy = 1;
    c->fault = flt;    c->n_fault = 1;
    return fz_case_encode(c, g_buf, sizeof(g_buf));
}

static void test_roundtrip(void) {
    fz_case_t c, d;
    uint32_t n = sample(&c);
    CHECK(n == fz_case_size(c.payload_len, 3, 2, 1, 1), "the encoded size is the computed one");
    CHECK(n % 8 == 0, "a case is a multiple of 8 bytes");
    CHECK(fz_case_decode(g_buf, n, &d) == FZ_OK, "an encoded case decodes");
    CHECK(d.payload_len == c.payload_len && memcmp(d.payload, c.payload, c.payload_len) == 0, "payload");
    CHECK(d.n_preempt == 3 && d.preempt[1] == 17, "preemption countdowns");
    CHECK(d.n_clock == 2 && d.clock[0] == 250000 && d.clock[1] == -7, "clock deltas, signed");
    CHECK(d.n_entropy == 1 && d.entropy[0] == 0x1122334455667788ULL, "entropy overrides");
    CHECK(d.n_fault == 1 && d.fault[0].nr == 12 && d.fault[0].nth == 2 && d.fault[0].err == 12, "syscall faults");
    fz_case_t e;
    memset(&e, 0, sizeof(e));
    uint32_t m = fz_case_encode(&e, g_buf, sizeof(g_buf));
    CHECK(m == sizeof(fz_case_hdr_t) && fz_case_decode(g_buf, m, &d) == FZ_OK && d.payload_len == 0,
          "an empty case is just the header");
}

static void test_bounds(void) {
    fz_case_t c, d;
    uint32_t n = sample(&c);
    CHECK(fz_case_encode(&c, g_buf, n - 1) == 0, "encoding into too small a buffer fails");
    n = sample(&c);
    CHECK(fz_case_decode(g_buf, n - 8, &d) == FZ_ERR_LENGTH, "a truncated case is rejected");
    CHECK(fz_case_decode(g_buf, 16, &d) == FZ_ERR_LENGTH, "a case shorter than its header is rejected");
    fz_case_hdr_t* h = (fz_case_hdr_t*)g_buf;
    h->payload_len += 4096;
    CHECK(fz_case_decode(g_buf, n, &d) == FZ_ERR_LENGTH, "a payload length past the end is rejected");
    n = sample(&c);
    h->n_clock = 60000;
    CHECK(fz_case_decode(g_buf, n, &d) == FZ_ERR_LENGTH, "an override count out of bounds is rejected");
    n = sample(&c);
    h->payload_len = 0xFFFFFFFFu;
    CHECK(fz_case_decode(g_buf, n, &d) == FZ_ERR_LENGTH, "a payload length that wraps is rejected");
    c.n_entropy = FZ_CASE_MAX_OVERRIDES + 1;
    CHECK(fz_case_encode(&c, g_buf, sizeof(g_buf)) == 0, "too many overrides are not encoded");
}

static void test_malformed(void) {
    fz_case_t c, d;
    uint32_t n = sample(&c);
    g_buf[sizeof(fz_case_hdr_t) + 3] ^= 0x20;
    CHECK(fz_case_decode(g_buf, n, &d) == FZ_ERR_CRC, "a flipped payload byte fails the CRC");
    n = sample(&c);
    ((fz_case_hdr_t*)g_buf)->magic = 0x12345678;
    CHECK(fz_case_decode(g_buf, n, &d) == FZ_ERR_CASE, "a bad case magic is rejected");
    n = sample(&c);
    ((fz_case_hdr_t*)g_buf)->version = 2;
    CHECK(fz_case_decode(g_buf, n, &d) == FZ_ERR_VERSION, "an unknown case version is rejected");
}

static void test_ctrl(void) {
    fz_ctrl_t c;
    CHECK(sizeof(fz_ctrl_t) == 128, "the control header is 128 bytes");
    CHECK(FZ_INPUT_OFF + FZ_INPUT_MAX <= FZ_COV_OFF && FZ_COV_OFF + FZ_COV_SIZE <= FZ_CRASH_OFF &&
          FZ_CRASH_OFF + sizeof(fz_crash_t) <= FZ_SHM_SIZE, "the regions do not overlap and fit");
    memset(&c, 0, sizeof(c));
    c.magic = FZ_MAGIC; c.version = FZ_VERSION; c.run_seq = 8; c.input_len = 64;
    CHECK(fz_ctrl_check(&c, 7) == FZ_OK, "the next run is accepted");
    CHECK(fz_ctrl_check(&c, 8) == FZ_ERR_STALE, "a run that was already done is stale");
    CHECK(fz_ctrl_check(&c, 5) == FZ_ERR_STALE, "a run that skips one is rejected");
    c.version = 2;
    CHECK(fz_ctrl_check(&c, 7) == FZ_ERR_VERSION, "a protocol version mismatch is rejected");
    c.version = FZ_VERSION; c.magic = 0;
    CHECK(fz_ctrl_check(&c, 7) == FZ_ERR_MAGIC, "a header without the magic is rejected");
    c.magic = FZ_MAGIC; c.input_len = FZ_INPUT_MAX + 8;
    CHECK(fz_ctrl_check(&c, 7) == FZ_ERR_LENGTH, "an input length past the region is rejected");
    c.input_len = 8;
    CHECK(fz_ctrl_check(&c, 7) == FZ_ERR_LENGTH, "an input shorter than a case header is rejected");
}

static void test_cov(void) {
    static uint8_t map[FZ_COV_SIZE];
    memset(map, 0, sizeof(map));
    map[1] = 1; map[60000] = 200;
    CHECK(fz_cov_edges(map, sizeof(map)) == 2, "edges count the nonzero bytes");
    CHECK(fz_crc32(0, "123456789", 9) == 0xCBF43926u, "crc32 is IEEE");
}

int main(void) {
    test_roundtrip();
    test_bounds();
    test_malformed();
    test_ctrl();
    test_cov();
    printf("fuzz_proto: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
