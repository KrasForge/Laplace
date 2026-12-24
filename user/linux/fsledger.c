/* A durable ledger on the machine's filesystem (#271).
 *
 *   musl_fsledger         append records forever: write rec.N (its number and
 *                         a checksum), fsync, then flip `latest` to N by
 *                         writing latest.tmp, fsync, and rename (the metadata
 *                         flip); a short sleep every 16 records
 *   musl_fsledger check   the invariant: `latest` names N, and rec.0..rec.N
 *                         all exist with the right contents (exit 0), or there
 *                         is no ledger at all (a machine with no recording,
 *                         exit 0); anything else exits 1
 *
 * The files live in the machine's filesystem, which is kernel state and
 * reaches the disk inside keyframes (#247): the ledger is exactly as durable as
 * the recording store's commit protocol. tools/laplace-powercut cuts the power
 * at mutated points of that store's write stream and runs `check` on what a
 * cold boot recovers.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DIR "/tmp/ledger"

static unsigned long sum(unsigned long n) { return (n * 2654435761UL) ^ 0x5A5A5A5AUL; }

static int put(const char* path, const char* text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(text);
    int ok = write(fd, text, len) == (ssize_t)len && fsync(fd) == 0;
    close(fd);
    return ok ? 0 : -1;
}

static int get(const char* path, char* buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return 0;
}

static int check(void) {
    char buf[128], path[64];
    if (get(DIR "/latest", buf, sizeof(buf)) != 0) {
        struct stat st;
        if (stat(DIR, &st) != 0) {
            printf("fsledger: no ledger (a machine with no recording)\n");
            return 0;
        }
        printf("fsledger: VIOLATION: the ledger exists but `latest` does not\n");
        return 1;
    }
    /* The file's size is metadata, its bytes are data: both must agree.
     * A data page that never reached the disk reads as zeros. */
    char* end;
    unsigned long latest = strtoul(buf, &end, 10);
    if (end == buf || strcmp(end, "\n") != 0) {
        printf("fsledger: VIOLATION: `latest` is torn (%zu bytes, not a number)\n", strlen(buf));
        return 1;
    }
    for (unsigned long i = 0; i <= latest; i++) {
        snprintf(path, sizeof(path), DIR "/rec.%lu", i);
        char want[64];
        snprintf(want, sizeof(want), "%lu %lu\n", i, sum(i));
        if (get(path, buf, sizeof(buf)) != 0 || strcmp(buf, want) != 0) {
            printf("fsledger: VIOLATION: latest is %lu but rec.%lu is missing or torn\n", latest, i);
            return 1;
        }
    }
    printf("fsledger: ok: %lu records, latest %lu\n", latest + 1, latest);
    return 0;
}

int main(int argc, char** argv) {
    if (argc > 1 && strcmp(argv[1], "check") == 0) return check();
    mkdir(DIR, 0755);
    char text[64], path[64];
    for (unsigned long i = 0;; i++) {
        snprintf(path, sizeof(path), DIR "/rec.%lu", i);
        snprintf(text, sizeof(text), "%lu %lu\n", i, sum(i));
        if (put(path, text) != 0) return 2;
        snprintf(text, sizeof(text), "%lu\n", i);
        if (put(DIR "/latest.tmp", text) != 0 || rename(DIR "/latest.tmp", DIR "/latest") != 0) return 2;
        if (i % 500 == 0) printf("fsledger: %lu records\n", i + 1);
        if (i % 16 == 15) {
            struct timespec ts = { 0, 1000000 };
            nanosleep(&ts, 0);
        }
    }
}
