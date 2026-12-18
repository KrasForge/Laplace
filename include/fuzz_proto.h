/* Laplace: the fuzzing transport between QEMU and a host fuzz driver (#268).
 *
 * One file-backed shared-memory region, attached to stock QEMU as
 *
 *   -object memory-backend-file,id=ivshmem,share=on,mem-path=FILE,size=2M
 *   -device ivshmem-plain,memdev=ivshmem
 *
 * and seen by the guest as BAR2 of the ivshmem PCI device (1af4:1110). Four
 * fixed regions:
 *
 *   FZ_CTRL_OFF   control header (fz_ctrl_t)
 *   FZ_INPUT_OFF  the test case, a fuzz-case.v1 (up to FZ_INPUT_MAX bytes)
 *   FZ_COV_OFF    a 64 KiB edge-hit map: cleared by the guest when it takes a
 *                 test case, written while it runs, read by the host when the
 *                 iteration is done
 *   FZ_CRASH_OFF  crash metadata (fz_crash_t)
 *
 * One iteration: the host writes the test case and input_len, then publishes
 * run_seq = done_seq + 1. The guest checks the header and the test case; if
 * anything is wrong (magic, version, a length out of bounds, a run_seq that
 * is not the next one, a test case that does not decode) it does not run the
 * iteration: exit_reason = FZ_EXIT_PROTOCOL, error = why, done_seq = run_seq
 * (fuzz_shm_protocol_error). Otherwise it runs it, then fills exit_reason,
 * flush_disk_flag (the iteration's journal is now on the disk: copy the disk
 * image before the next run), the coverage map and, for a crash, the crash
 * metadata, and publishes done_seq = run_seq.
 *
 * fuzz-case.v1 (all little-endian, 8-byte aligned sections):
 *
 *   fz_case_hdr_t
 *   payload_len bytes of payload, padded to 8
 *   n_preempt x uint32  preemption countdowns: switch to the next ready
 *                       process after that many more kernel entries
 *                       (padded to 8)
 *   n_clock   x int64   added to the iteration's 1st, 2nd, ... clock read
 *   n_entropy x uint64  replace the 1st, 2nd, ... entropy read (the value,
 *                       repeated little-endian over the bytes asked for)
 *   n_fault   x fz_fault_t  the nth call of Linux system call nr returns -err
 *
 * crc32 (IEEE) covers the whole case with the crc field zero.
 *
 * Pure: host-tested (tests/test_fuzz_proto.c); tools/laplace_fuzz_proto.py is
 * the same format in Python.
 */

#ifndef FUZZ_PROTO_H
#define FUZZ_PROTO_H

#include <stdint.h>
#include <stdbool.h>

#define FZ_MAGIC        0x5A46504Cu   /* "LPFZ" */
#define FZ_VERSION      1u
#define FZ_SHM_SIZE     (2u << 20)   /* 2 MiB: its BAR gets a large page of its own */

#define FZ_CTRL_OFF     0x00000u
#define FZ_INPUT_OFF    0x01000u
#define FZ_INPUT_MAX    0x20000u      /* 128 KiB */
#define FZ_COV_OFF      0x21000u
#define FZ_COV_SIZE     0x10000u      /* 64 KiB */
#define FZ_CRASH_OFF    0x31000u

/* exit_reason */
#define FZ_EXIT_OK          0u
#define FZ_EXIT_CRASH       1u   /* a fault or a fatal signal */
#define FZ_EXIT_ASSERT      2u   /* the target said so: fuzz_done(FUZZ_CRASH), a failed assertion */
#define FZ_EXIT_TIMEOUT     3u
#define FZ_EXIT_DIVERGENCE  4u   /* the reset failed its checks: fuzzing halted */
#define FZ_EXIT_PROTOCOL    5u   /* fuzz_shm_protocol_error: the iteration did not run */

/* error, with FZ_EXIT_PROTOCOL */
#define FZ_OK            0
#define FZ_ERR_MAGIC    -1
#define FZ_ERR_VERSION  -2
#define FZ_ERR_STALE    -3       /* run_seq is not done_seq + 1 */
#define FZ_ERR_LENGTH   -4       /* input_len, payload_len, or a count out of bounds */
#define FZ_ERR_CRC      -5
#define FZ_ERR_CASE     -6       /* the test case's own header is malformed */

/* host_cmd */
#define FZ_CMD_RUN      0u
#define FZ_CMD_STOP     1u       /* end fuzzing: the machine stops, its recording sealed */

typedef struct {
    uint32_t magic;               /* host: FZ_MAGIC */
    uint32_t version;             /* host: FZ_VERSION */
    uint32_t guest_magic;         /* guest: FZ_MAGIC once its driver is up */
    uint32_t guest_version;
    uint64_t run_seq;             /* host -> guest */
    uint64_t done_seq;            /* guest -> host */
    uint32_t input_len;           /* host: bytes of the test case at FZ_INPUT_OFF */
    uint32_t host_cmd;
    uint32_t exit_reason;         /* guest, valid when done_seq == run_seq */
    uint32_t flush_disk_flag;
    int32_t  error;
    uint32_t edges;               /* nonzero bytes in the coverage map */
    uint64_t execs;               /* iterations run */
    uint64_t reset_ns;            /* the last reset, restore and checks */
    uint64_t pinned_epoch;
    uint32_t base_checksum;
    uint32_t reserved[11];
} fz_ctrl_t;                      /* 128 bytes */

typedef struct {
    uint64_t run_seq;             /* the iteration it describes */
    uint32_t pid;
    uint32_t signal;              /* 0 for an assertion or a timeout */
    uint64_t rip;
    uint64_t addr;                /* the faulting address, for a page fault */
    uint64_t epoch, step, insn;   /* where the recording ends */
    uint32_t base_checksum;       /* the pinned keyframe's machine checksum */
    uint32_t exit_reason;
} fz_crash_t;

#define FZ_CASE_MAGIC   0x31304346u   /* "FC01" */
#define FZ_CASE_VERSION 1u
#define FZ_CASE_MAX_OVERRIDES 256u    /* per kind */

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t total_len;
    uint32_t payload_len;
    uint16_t n_preempt, n_clock, n_entropy, n_fault;
    uint32_t crc;
    uint32_t reserved;
} fz_case_hdr_t;                  /* 32 bytes */

typedef struct {
    uint32_t nr;
    uint32_t nth;                 /* 1: the first call in the iteration */
    int32_t  err;                 /* returned as -err */
    uint32_t reserved;
} fz_fault_t;

/* A decoded case: views into the buffer. */
typedef struct {
    const uint8_t*    payload;
    uint32_t          payload_len;
    const uint32_t*   preempt;
    uint32_t          n_preempt;
    const int64_t*    clock;
    uint32_t          n_clock;
    const uint64_t*   entropy;
    uint32_t          n_entropy;
    const fz_fault_t* fault;
    uint32_t          n_fault;
} fz_case_t;

uint32_t fz_crc32(uint32_t crc, const void* data, uint32_t len);

/* The encoded size of a case with these counts. */
uint32_t fz_case_size(uint32_t payload_len, uint32_t n_preempt, uint32_t n_clock,
                      uint32_t n_entropy, uint32_t n_fault);
/* Encode `c` into out (8-byte aligned); returns the bytes written, or 0 when
 * it does not fit or a count is over FZ_CASE_MAX_OVERRIDES. */
uint32_t fz_case_encode(const fz_case_t* c, uint8_t* out, uint32_t cap);
/* Decode and check a case of `len` bytes (8-byte aligned buffer). FZ_OK, or
 * FZ_ERR_CASE / FZ_ERR_LENGTH / FZ_ERR_CRC / FZ_ERR_VERSION. */
int      fz_case_decode(const uint8_t* buf, uint32_t len, fz_case_t* out);

/* The guest's check of a new run: the header (magic, version), run_seq
 * against the last done_seq, and input_len. FZ_OK or an FZ_ERR_*. */
int      fz_ctrl_check(const fz_ctrl_t* c, uint64_t last_done);

/* Nonzero bytes of a coverage map. */
uint32_t fz_cov_edges(const uint8_t* map, uint32_t len);

#endif /* FUZZ_PROTO_H */
