/* A write-audit-publish store under power cuts (#289, #291).
 *
 *   ledger serve [skip=file|dir|rows]    node 1
 *   ledger feed BATCHES                  another node: its client, over TCP
 *
 * The client sends numbered batches of rows, and each again until it is
 * acknowledged. The server writes a batch to its own file, then publishes it:
 * a new manifest, written aside, synced, and renamed over
 * current_manifest.json; then it acknowledges. When it starts it audits what
 * its disk holds, and says so. The rules (Metron's, METRON-INV-01 and -02):
 *
 *   the manifest is whole: an old one or a new one
 *   every row acknowledged is there
 *
 * skip= leaves out one fsync, as real programs do: the manifest's file, the
 * directory after the rename, or the batch's rows. */

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PORT 7000
#define ROWS 64
#define MANIFEST "/data/current_manifest.json"

typedef struct { uint32_t batch, row[ROWS]; } batch_t;

static int g_file = 1, g_dir = 1, g_rows = 1;

static uint32_t sum(const void* p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ ((const uint8_t*)p)[i]) * 16777619u;
    return h;
}

static void need(int ok, const char* what) {
    if (ok) return;
    perror(what);
    exit(1);
}

static void put_file(const char* path, const void* p, size_t n, int sync) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    need(fd >= 0 && write(fd, p, n) == (ssize_t)n, path);
    if (sync) need(fsync(fd) == 0, "fsync");
    close(fd);
}

static void sync_dir(void) {
    int d = open("/data", O_RDONLY | O_DIRECTORY);
    need(d >= 0 && fsync(d) == 0, "fsync /data");
    close(d);
}

static uint32_t audit(void) {
    char text[4096], path[64];
    unsigned batches = 0, check = 0;
    int fd = open(MANIFEST, O_RDONLY);
    if (fd < 0) {
        printf("published batches=0\n");
        return 0;
    }
    ssize_t n = read(fd, text, sizeof(text) - 1);
    close(fd);
    text[n < 0 ? 0 : n] = 0;
    char* tail = strstr(text, "\"check\": ");
    if (sscanf(text, "{\"batches\": %u,", &batches) != 1 || !tail || sscanf(tail, "\"check\": %u}", &check) != 1 ||
        sum(text, (size_t)(tail - text)) != check) {
        printf("manifest TORN: %zd bytes\n", n);
        exit(3);
    }
    for (unsigned b = 1; b <= batches; b++) {
        batch_t x;
        uint32_t got[2];
        snprintf(path, sizeof(path), "/data/batch-%u", b);
        fd = open(path, O_RDONLY);
        int ok = fd >= 0 && read(fd, &x, sizeof(x)) == sizeof(x) && read(fd, got, 4) == 4 && got[0] == sum(&x, sizeof(x));
        if (fd >= 0) close(fd);
        if (!ok) {
            printf("rows LOST: batch=%u is published and not there\n", b);
            exit(4);
        }
    }
    printf("published batches=%u\n", batches);
    return batches;
}

static void publish(const batch_t* x) {
    char path[64], text[4096];
    uint32_t all[sizeof(*x) / 4 + 1];
    memcpy(all, x, sizeof(*x));
    all[sizeof(*x) / 4] = sum(x, sizeof(*x));
    snprintf(path, sizeof(path), "/data/batch-%u", x->batch);
    put_file(path, all, sizeof(all), g_rows);
    int n = snprintf(text, sizeof(text), "{\"batches\": %u, \"note\": \"", x->batch);
    while (n < 2000) text[n++] = "manifest"[n % 8];
    n += sprintf(text + n, "\", ");
    n += sprintf(text + n, "\"check\": %u}\n", sum(text, (size_t)n));
    put_file("/data/manifest.tmp", text, (size_t)n, g_file);
    need(rename("/data/manifest.tmp", MANIFEST) == 0, "rename");
    if (g_dir) sync_dir();
}

static int get_all(int s, void* p, size_t n) {
    for (size_t at = 0; at < n;) {
        ssize_t k = read(s, (char*)p + at, n - at);
        if (k <= 0) return 0;
        at += (size_t)k;
    }
    return 1;
}

static void serve(void) {
    /* What the audit reads may not be on the disk: if this process was killed
     * between the rename and the fsync, the new name is only in memory, and
     * acknowledging it would lose it to a power cut. (laplace-sim nightly found
     * this one; it was not planted.) */
    if (g_dir) sync_dir();
    uint32_t have = audit();
    int one = 1, l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT) };
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    need(bind(l, (struct sockaddr*)&a, sizeof(a)) == 0 && listen(l, 8) == 0, "listen");
    struct pollfd fds[17] = { { .fd = l, .events = POLLIN } };
    int n = 1;
    for (;;) {
        need(poll(fds, (nfds_t)n, -1) > 0, "poll");
        if (fds[0].revents && n < 17) {
            fds[n] = (struct pollfd){ .fd = accept(l, 0, 0), .events = POLLIN };
            need(fds[n++].fd >= 0, "accept");
            continue;
        }
        for (int i = 1; i < n; i++) {
            if (!fds[i].revents) continue;
            batch_t x;
            if (get_all(fds[i].fd, &x, sizeof(x))) {
                if (x.batch == have + 1) {
                    publish(&x);
                    have = x.batch;
                }
                if (write(fds[i].fd, &have, 4) == 4) continue;
            }
            close(fds[i].fd);
            fds[i--] = fds[--n];
        }
    }
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void nap(int ms) { struct timespec t = { ms / 1000, ms % 1000 * 1000000L }; nanosleep(&t, 0); }

/* A connection within a second, or -1. */
static int dial(void) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), e = 0;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr.s_addr = htonl(0x0A000001) };
    socklen_t n = sizeof(e);
    struct pollfd p = { .fd = s, .events = POLLOUT };
    connect(s, (struct sockaddr*)&a, sizeof(a));
    if (poll(&p, 1, 1000) == 1 && !getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n) && !e) {
        fcntl(s, F_SETFL, 0);
        return s;
    }
    close(s);
    return -1;
}

static void feed(uint32_t batches) {
    int s = -1;
    int64_t t0 = now_ms();
    for (uint32_t b = 1; b <= batches;) {
        batch_t x = { .batch = b };
        uint32_t have = 0;
        for (int i = 0; i < ROWS; i++) x.row[i] = b * 1000 + (uint32_t)i;
        if (s < 0) s = dial();
        struct pollfd p = { .fd = s, .events = POLLIN };
        if (s >= 0 && write(s, &x, sizeof(x)) == sizeof(x) && poll(&p, 1, 2000) == 1 && read(s, &have, 4) == 4) {
            if (have >= b) printf("acked batches=%u\n", have);
            if (have < b) {
                /* The server has less than it acknowledged before. */
                printf("server is at batch %u, and acknowledged %u\n", have, b - 1);
                if (have + 1 < b) exit(5);
                nap(100);
            }
            b = have + 1;
            nap(20);
            continue;
        }
        if (s >= 0) close(s);
        s = -1;
        nap(200);
    }
    printf("fed %u batches in %lld ms\n", batches, (long long)(now_ms() - t0));
}

int main(int argc, char** argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "feed")) {
        feed(argc > 2 ? (uint32_t)atoi(argv[2]) : 20);
        return 0;
    }
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "skip=file")) g_file = 0;
        if (!strcmp(argv[i], "skip=dir")) g_dir = 0;
        if (!strcmp(argv[i], "skip=rows")) g_rows = 0;
    }
    serve();
}
