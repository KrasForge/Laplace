/* Laplace core: the fuzzing transport over ivshmem-plain (#268). See
 * include/core/fuzzshm.h and include/fuzz_proto.h. */

#include "core/fuzzshm.h"
#include "core/pci.h"
#include "core/mm.h"
#include "core/console.h"

void* memset(void* dst, int c, size_t n);
void* memcpy(void* dst, const void* src, size_t n);

static volatile uint8_t* g_shm;
static uint64_t          g_size;
static uint64_t          g_last_done;
static uint64_t          g_run;
static fzshm_stats_t     g_st;

#define CTRL ((volatile fz_ctrl_t*)(g_shm + FZ_CTRL_OFF))
#define barrier() __asm__ volatile("" ::: "memory")

bool fzshm_present(void) { return g_shm != 0; }
const fzshm_stats_t* fzshm_stats(void) { return &g_st; }
uint8_t* fzshm_cov(void) { return g_shm ? (uint8_t*)(g_shm + FZ_COV_OFF) : 0; }

bool fzshm_init(void) {
    for (uint32_t bus = 0; bus < 8; bus++) {
        for (uint32_t dev = 0; dev < 32; dev++) {
            uint32_t id = pci_read(bus, dev, 0, 0);
            if (id != ((0x1110u << 16) | 0x1AF4u)) continue;
            uint32_t lo = pci_read(bus, dev, 0, 0x18);
            if (lo & 1) continue;
            bool wide = ((lo >> 1) & 3) == 2;
            uint32_t hi = wide ? pci_read(bus, dev, 0, 0x1C) : 0;
            /* The BAR's size: all ones, read back, restored. */
            pci_write(bus, dev, 0, 0x18, 0xFFFFFFFFu);
            uint32_t mask = pci_read(bus, dev, 0, 0x18) & ~0xFu;
            pci_write(bus, dev, 0, 0x18, lo);
            uint64_t size = mask ? (uint64_t)(~mask + 1u) : 0;
            uint64_t base = ((uint64_t)hi << 32) | (lo & ~0xFu);
            if (!base || size < FZ_SHM_SIZE) {
                kprintf("boot: fuzz transport: ivshmem at %u:%u has %lu bytes, wants %u; not used\n",
                        bus, dev, size, FZ_SHM_SIZE);
                return false;
            }
            uint32_t cmd = pci_read(bus, dev, 0, 4);
            pci_write(bus, dev, 0, 4, (cmd & 0xFFFF0000u) | (cmd & 0xFFFF) | 0x2);   /* memory space */
            /* A BAR of 2 MiB or more, so aligned, owns its large page:
             * cached. Anything smaller would share it with other devices. */
            bool own = size >= (2u << 20) && !(base & ((2u << 20) - 1));
            g_shm = (volatile uint8_t*)(own ? mm_shared_ram(base, size) : mm_mmio(base, size));
            if (!g_shm) return false;
            g_size = size;
            g_last_done = CTRL->done_seq;
            CTRL->guest_version = FZ_VERSION;
            barrier();
            CTRL->guest_magic = FZ_MAGIC;
            kprintf("boot: fuzz transport: ivshmem-plain at %lx, %lu KiB (%s), protocol %u\n", base,
                    size >> 10, own ? "cached" : "uncached", FZ_VERSION);
            return true;
        }
    }
    return false;
}

static void answer(uint32_t reason, int32_t error, bool flushed) {
    CTRL->exit_reason = reason;
    CTRL->error = error;
    CTRL->flush_disk_flag = flushed ? 1 : 0;
    CTRL->edges = fz_cov_edges((const uint8_t*)(g_shm + FZ_COV_OFF), FZ_COV_SIZE);
    barrier();
    CTRL->done_seq = g_run;
    g_last_done = g_run;
}

int64_t fzshm_take(uint8_t* buf, uint32_t cap) {
    for (;;) {
        /* The host publishes run_seq last; a command to stop needs no run.
         * A host may store the word in pieces: take it only once two reads
         * agree. */
        uint64_t seq;
        for (;;) {
            if (CTRL->host_cmd == FZ_CMD_STOP) return -1;
            seq = CTRL->run_seq;
            if (seq != g_last_done) {
                __asm__ volatile("pause");
                if (CTRL->run_seq == seq) break;
            }
            __asm__ volatile("pause");
        }
        barrier();
        if (CTRL->host_cmd == FZ_CMD_STOP) return -1;
        fz_ctrl_t c;
        memcpy(&c, (const void*)CTRL, sizeof(c));
        c.run_seq = seq;
        g_run = c.run_seq;
        g_st.runs++;
        int err = fz_ctrl_check(&c, g_last_done);
        if (err == FZ_OK && c.input_len > cap) err = FZ_ERR_LENGTH;
        fz_case_t fc;
        if (err == FZ_OK) {
            memcpy(buf, (const void*)(g_shm + FZ_INPUT_OFF), c.input_len);
            err = fz_case_decode(buf, c.input_len, &fc);
        }
        memset((void*)(g_shm + FZ_COV_OFF), 0, FZ_COV_SIZE);
        if (err == FZ_OK) return c.input_len;
        g_st.protocol_errors++;
        kprintf("fuzz: fuzz_shm_protocol_error: run %lu (after %lu): error %d; not run\n", c.run_seq,
                g_last_done, err);
        if (err == FZ_ERR_STALE) {
            /* Answer the run the host thinks it published, and resynchronise
             * on it, so a lost answer cannot wedge the two sides. */
            g_run = c.run_seq;
        }
        answer(FZ_EXIT_PROTOCOL, err, false);
    }
}

void fzshm_note(uint64_t execs, uint64_t reset_ns, uint64_t pinned_epoch, uint32_t base_checksum) {
    if (!g_shm) return;
    CTRL->execs = execs;
    CTRL->reset_ns = reset_ns;
    CTRL->pinned_epoch = pinned_epoch;
    CTRL->base_checksum = base_checksum;
}

void fzshm_done(uint32_t exit_reason, bool flushed, const fz_crash_t* crash) {
    if (!g_shm) return;
    volatile fz_crash_t* m = (volatile fz_crash_t*)(g_shm + FZ_CRASH_OFF);
    if (crash) {
        memcpy((void*)m, crash, sizeof(*crash));
        m->run_seq = g_run;
    }
    answer(exit_reason, FZ_OK, flushed);
}
