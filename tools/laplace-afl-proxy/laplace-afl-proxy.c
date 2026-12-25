/* laplace-afl-proxy: stock AFL++ fuzzing a target inside Laplace (#270).
 *
 * The proxy follows AFL++'s utils/afl_proxy/afl-proxy.c: __afl_map_shm()
 * attaches AFL++'s coverage map, __afl_start_forkserver() answers the fork
 * server handshake, and __afl_next_testcase() / __afl_end_testcase() bracket
 * each test case. Nothing is forked: the "target" is one Laplace machine
 * that the proxy boots once (stock QEMU, the fuzzing transport of #268
 * attached as ivshmem-plain) and that resets in RAM between test cases (#267).
 *
 * Each test case becomes the payload of a fuzz-case.v1 in the shared region;
 * Laplace's 64 KiB coverage map is copied into AFL++'s. A crash or a failed
 * assertion is reported to AFL++ as the signal it was (SIGABRT for an
 * assertion). Laplace sets flush_disk_flag for it, and the proxy saves the
 * case and the disk image to OUT/raw_crashes/: a crash is not verified until
 * tools/laplace-triage has replayed that image on a cold boot and moved it
 * to OUT/verified_crashes/ (or OUT/quarantine/, non_reproducible_fuzz_case).
 *
 *   AFL_SKIP_BIN_CHECK=1 afl-fuzz -i seeds -o afl -t 30000 -- \
 *       build/laplace-afl-proxy --run musl_fuzztlv --out crashes
 *   tools/laplace-triage crashes
 *
 * Without AFL++ (no __AFL_SHM_ID), --test FILE... runs files as test cases.
 *
 * Options: --run LIST (the machine's run list), --out DIR, --kernel ELF,
 * --initrd CPIO (default build/rootfs.cpio, as laplace-triage), --append ARGS, --max-crashes N (raw crashes kept per exit
 * reason, default 8). QEMU: $QEMU (default qemu-system-x86_64); $QEMU_ACCEL=kvm.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "fuzz_proto.h"

/* From AFL++'s config.h (4.x). */
#define FORKSRV_FD          198
#define SHM_ENV_VAR         "__AFL_SHM_ID"
#define MAP_SIZE            65536u
#define FS_OPT_ENABLED      0x80000001u
#define FS_OPT_MAPSIZE      0x40000000u
#define FS_OPT_MAX_MAPSIZE  ((0x00fffffeu >> 1) + 1)
#define FS_OPT_SET_MAPSIZE(x) ((x) <= 1 || (x) > FS_OPT_MAX_MAPSIZE ? 0 : (((x) - 1) << 1))

static uint8_t* __afl_area_ptr;
static uint8_t  g_local_map[MAP_SIZE];
static uint32_t __afl_map_size = MAP_SIZE;
static int      g_afl;

static struct {
    const char* run;
    const char* out;
    const char* kernel;
    const char* initrd;
    const char* append;
    int         max_crashes;
} g_opt = { "musl_fuzzhttp", "laplace-crashes", "build/laplace.elf", 0, "", 8 };

static char             g_work[256];
static char             g_disk[300], g_shmpath[300], g_log[300];
static volatile uint8_t* g_shm;
static pid_t            g_qemu;
static int              g_disk_fd = -1;   /* the disk image, kept open once its name is gone */
static int              g_saved[8];
static unsigned long    g_execs;

#define CTRL ((volatile fz_ctrl_t*)(g_shm + FZ_CTRL_OFF))

static void die(const char* what) {
    fprintf(stderr, "laplace-afl-proxy: %s\n", what);
    if (g_qemu > 0) kill(-g_qemu, SIGKILL);
    exit(1);
}

/* ---- AFL++'s side ---- */

static void __afl_map_shm(void) {
    char* id = getenv(SHM_ENV_VAR);
    if (!id) {
        __afl_area_ptr = g_local_map;
        return;
    }
    __afl_area_ptr = shmat(atoi(id), 0, 0);
    if (__afl_area_ptr == (void*)-1) die("shmat of AFL++'s map failed");
    __afl_area_ptr[0] = 1;
    g_afl = 1;
}

static void __afl_start_forkserver(void) {
    uint32_t status = 0;
    if (__afl_map_size <= FS_OPT_MAX_MAPSIZE) status |= FS_OPT_SET_MAPSIZE(__afl_map_size) | FS_OPT_MAPSIZE;
    if (status) status |= FS_OPT_ENABLED;
    if (write(FORKSRV_FD + 1, &status, 4) != 4) g_afl = 0;   /* not under afl-fuzz */
}

static int32_t __afl_next_testcase(uint8_t* buf, uint32_t max) {
    int32_t status, res = 0xffffff;
    if (read(FORKSRV_FD, &status, 4) != 4) return -1;
    lseek(0, 0, SEEK_SET);
    status = (int32_t)read(0, buf, max);
    if (write(FORKSRV_FD + 1, &res, 4) != 4) return -1;
    return status < 0 ? 0 : status;
}

static void __afl_end_testcase(int status) {
    if (!status) status = -1;   /* afl-proxy.c: never a zero word */
    if (write(FORKSRV_FD + 1, &status, 4) != 4) exit(1);
}

/* ---- Laplace's side ---- */

static void boot(void) {
    snprintf(g_work, sizeof(g_work), "/tmp/laplace-afl-XXXXXX");
    if (!mkdtemp(g_work)) die("mkdtemp");
    snprintf(g_disk, sizeof(g_disk), "%s/disk.img", g_work);
    snprintf(g_shmpath, sizeof(g_shmpath), "%s/fuzz.shm", g_work);
    snprintf(g_log, sizeof(g_log), "%s/console.log", g_work);
    int fd = open(g_disk, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, 1LL << 30) != 0) die("cannot make the disk image");
    close(fd);
    fd = open(g_shmpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, FZ_SHM_SIZE) != 0) die("cannot make the shared region");
    g_shm = mmap(0, FZ_SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (g_shm == MAP_FAILED) die("mmap of the shared region");
    close(fd);
    CTRL->magic = FZ_MAGIC;
    CTRL->version = FZ_VERSION;

    char append[1024], drive[400], mem[400], seri[400];
    snprintf(append, sizeof(append), "run=%s %s exit", g_opt.run, g_opt.append);
    snprintf(drive, sizeof(drive), "file=%s,format=raw,if=ide,index=0", g_disk);
    snprintf(mem, sizeof(mem), "memory-backend-file,id=ivshmem,share=on,mem-path=%s,size=2M", g_shmpath);
    snprintf(seri, sizeof(seri), "file:%s", g_log);
    const char* qemu = getenv("QEMU") ? getenv("QEMU") : "qemu-system-x86_64";
    const char* argv[40];
    int n = 0;
    argv[n++] = qemu;
    if (getenv("QEMU_ACCEL") && strcmp(getenv("QEMU_ACCEL"), "kvm") == 0) {
        argv[n++] = "-enable-kvm"; argv[n++] = "-cpu"; argv[n++] = "host";
    }
    const char* fixed[] = { "-m", "256M", "-display", "none", "-no-reboot", "-nic", "none", "-device",
                            "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", g_opt.kernel, "-append", append,
                            "-drive", drive, "-object", mem, "-device", "ivshmem-plain,memdev=ivshmem",
                            "-serial", seri, "-serial", "null", "-serial", "null" };
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++) argv[n++] = fixed[i];
    if (g_opt.initrd) { argv[n++] = "-initrd"; argv[n++] = g_opt.initrd; }
    argv[n] = 0;
    g_qemu = fork();
    if (g_qemu < 0) die("fork");
    if (g_qemu == 0) {
        setsid();
        prctl(PR_SET_PDEATHSIG, SIGKILL);   /* afl-fuzz SIGKILLs the proxy: QEMU goes with it */
        int nul = open("/dev/null", O_RDWR);
        dup2(nul, 0); dup2(nul, 1); dup2(nul, 2);
        for (int f = 3; f < 1024; f++) if (f != FORKSRV_FD && f != FORKSRV_FD + 1) close(f);
        close(FORKSRV_FD); close(FORKSRV_FD + 1);
        execvp(qemu, (char* const*)argv);
        _exit(127);
    }
    for (int i = 0; i < 300000 && CTRL->guest_magic != FZ_MAGIC; i++) {
        if (waitpid(g_qemu, 0, WNOHANG) == g_qemu) die("QEMU exited before the target was pinned");
        usleep(1000);
    }
    if (CTRL->guest_magic != FZ_MAGIC) die("the guest's fuzz transport did not come up");
    /* QEMU has them open: nothing is left behind when the proxy is killed. */
    g_disk_fd = open(g_disk, O_RDONLY);
    if (!getenv("LAPLACE_KEEP_WORK")) {
        unlink(g_disk);
        unlink(g_shmpath);
        unlink(g_log);
        rmdir(g_work);
    }
    fprintf(stderr, "laplace-afl-proxy: machine up (run=%s), work dir %s\n", g_opt.run, g_work);
}

static void stop_machine(void) {
    if (g_qemu <= 0) return;
    CTRL->host_cmd = FZ_CMD_STOP;
    for (int i = 0; i < 3000 && waitpid(g_qemu, 0, WNOHANG) != g_qemu; i++) usleep(10000);
    kill(-g_qemu, SIGKILL);
    waitpid(g_qemu, 0, 0);
    g_qemu = 0;
}

static void on_term(int sig) {
    (void)sig;
    if (g_qemu > 0) kill(-g_qemu, SIGKILL);
    _exit(0);
}

/* A sparse copy: the disk image is 1 GiB, nearly all holes. */
static int copy_sparse(int in, const char* to) {
    int out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (in < 0 || out < 0) return -1;
    struct stat st;
    fstat(in, &st);
    static char buf[1 << 16];
    off_t off = 0;
    while (off < st.st_size) {
        off_t data = lseek(in, off, SEEK_DATA);
        if (data < 0) break;
        off_t hole = lseek(in, data, SEEK_HOLE);
        for (off_t p = data; p < hole;) {
            ssize_t k = pread(in, buf, (size_t)(hole - p < (off_t)sizeof(buf) ? hole - p : (off_t)sizeof(buf)), p);
            if (k <= 0) break;
            if (pwrite(out, buf, (size_t)k, p) != k) return -1;
            p += k;
        }
        off = hole;
    }
    int rc = ftruncate(out, st.st_size);
    close(out);
    return rc;
}

static void save_raw(const uint8_t* fc, uint32_t fclen, uint32_t reason, const fz_crash_t* m) {
    if (reason >= 8 || g_saved[reason] >= g_opt.max_crashes) return;
    char dir[600], path[700];
    snprintf(path, sizeof(path), "%s/raw_crashes", g_opt.out);
    mkdir(g_opt.out, 0755);
    mkdir(path, 0755);
    snprintf(dir, sizeof(dir), "%s/raw_crashes/afl-%lu-%s-%lx", g_opt.out, g_execs,
             reason == FZ_EXIT_ASSERT ? "assert" : reason == FZ_EXIT_TIMEOUT ? "timeout" : "crash",
             (unsigned long)m->rip);
    if (mkdir(dir, 0755) != 0) return;
    snprintf(path, sizeof(path), "%s/case.fc1", dir);
    FILE* f = fopen(path, "wb");
    if (f) { fwrite(fc, 1, fclen, f); fclose(f); }
    snprintf(path, sizeof(path), "%s/disk.img", dir);
    if (copy_sparse(g_disk_fd, path) != 0) fprintf(stderr, "laplace-afl-proxy: could not copy the disk image\n");
    snprintf(path, sizeof(path), "%s/meta.json", dir);
    f = fopen(path, "w");
    if (f) {
        fprintf(f, "{\"source\": \"afl++\", \"exec\": %lu, \"exit_reason\": %u, \"pid\": %u, \"signal\": %u, "
                   "\"rip\": %lu, \"addr\": %lu, \"epoch\": %lu, \"step\": %lu, \"insn\": %lu, "
                   "\"base_checksum\": %u, \"run\": \"%s\"}\n",
                g_execs, reason, m->pid, m->signal, (unsigned long)m->rip, (unsigned long)m->addr,
                (unsigned long)m->epoch, (unsigned long)m->step, (unsigned long)m->insn, m->base_checksum, g_opt.run);
        fclose(f);
    }
    g_saved[reason]++;
    fprintf(stderr, "laplace-afl-proxy: raw crash saved: %s\n", dir);
}

static uint8_t g_case[FZ_INPUT_MAX] __attribute__((aligned(8)));

/* Run one test case; returns the wait status AFL++ expects. */
static int run_case(const uint8_t* buf, uint32_t len) {
    fz_case_t c;
    memset(&c, 0, sizeof(c));
    c.payload = buf;
    c.payload_len = len;
    uint32_t n = fz_case_encode(&c, g_case, sizeof(g_case));
    if (!n) return 0;
    memcpy((void*)(g_shm + FZ_INPUT_OFF), g_case, n);
    CTRL->input_len = n;
    uint64_t seq = CTRL->done_seq + 1;
    __sync_synchronize();
    CTRL->run_seq = seq;
    while (CTRL->done_seq != seq) {
        if (waitpid(g_qemu, 0, WNOHANG) == g_qemu) die("the machine stopped");
        __asm__ volatile("pause");
    }
    __sync_synchronize();
    g_execs++;
    memcpy(__afl_area_ptr, (const void*)(g_shm + FZ_COV_OFF), MAP_SIZE < FZ_COV_SIZE ? MAP_SIZE : FZ_COV_SIZE);
    if (g_afl) __afl_area_ptr[0] |= 1;
    uint32_t reason = CTRL->exit_reason;
    if (reason == FZ_EXIT_DIVERGENCE) die("the machine failed its reset check (snapshot_reset_divergence)");
    if (reason != FZ_EXIT_CRASH && reason != FZ_EXIT_ASSERT) return 0;
    fz_crash_t m;
    memcpy(&m, (const void*)(g_shm + FZ_CRASH_OFF), sizeof(m));
    if (CTRL->flush_disk_flag) save_raw(g_case, n, reason, &m);
    return reason == FZ_EXIT_ASSERT ? SIGABRT : (int)(m.signal ? m.signal : SIGSEGV);
}

int main(int argc, char** argv) {
    int test = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--run") && i + 1 < argc) g_opt.run = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) g_opt.out = argv[++i];
        else if (!strcmp(argv[i], "--kernel") && i + 1 < argc) g_opt.kernel = argv[++i];
        else if (!strcmp(argv[i], "--initrd") && i + 1 < argc) g_opt.initrd = argv[++i];
        else if (!strcmp(argv[i], "--append") && i + 1 < argc) g_opt.append = argv[++i];
        else if (!strcmp(argv[i], "--max-crashes") && i + 1 < argc) g_opt.max_crashes = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--test")) { test = i + 1; break; }
        else { fprintf(stderr, "laplace-afl-proxy: unknown option %s\n", argv[i]); return 2; }
    }
    static uint8_t buf[FZ_INPUT_MAX - 4096];
    /* The seed image laplace-triage boots with by default: the recording
     * pins it, so a crash replays only with the same one. */
    if (!g_opt.initrd && access("build/rootfs.cpio", R_OK) == 0) g_opt.initrd = "build/rootfs.cpio";
    __afl_map_size = MAP_SIZE;
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    __afl_map_shm();
    boot();
    if (test) {
        for (int i = test; i < argc; i++) {
            FILE* f = fopen(argv[i], "rb");
            if (!f) continue;
            size_t len = fread(buf, 1, sizeof(buf), f);
            fclose(f);
            int st = run_case(buf, (uint32_t)len);
            printf("%s: %s (edges %u)\n", argv[i], st ? strsignal(st) : "ok", CTRL->edges);
        }
        stop_machine();
        return 0;
    }
    __afl_start_forkserver();
    if (!g_afl) {
        fprintf(stderr, "laplace-afl-proxy: not started by afl-fuzz (use --test FILE...)\n");
        stop_machine();
        return 2;
    }
    int32_t len;
    while ((len = __afl_next_testcase(buf, sizeof(buf))) >= 0) {
        int status = run_case(buf, (uint32_t)len);
        __afl_end_testcase(status);
    }
    fprintf(stderr, "laplace-afl-proxy: %lu test cases\n", g_execs);
    stop_machine();
    return 0;
}
