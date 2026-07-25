// What does a 50 MB scatter-copy into a fresh shared file mapping actually
// cost on this box? Establishes the ceiling the write phase is chasing.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static size_t TOTAL = 50ul << 20;
static int NTHREAD = 16;
static char *src, *dst;
static size_t chunk;

static void *worker(void *arg) {
    long id = (long)arg;
    size_t start = id * chunk, end = start + chunk;
    if (end > TOTAL) end = TOTAL;
    // 64 KB pieces, like per-section copy jobs rather than one big memcpy.
    for (size_t off = start; off < end; off += 65536) {
        size_t n = end - off < 65536 ? end - off : 65536;
        memcpy(dst + off, src + off, n);
    }
    return NULL;
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    if (argc > 1) NTHREAD = atoi(argv[1]);
    const char *path = argc > 2 ? argv[2] : "/dev/shm/bwtest.bin";
    src = malloc(TOTAL);
    memset(src, 0x5a, TOTAL);
    for (int rep = 0; rep < 5; rep++) {
        unlink(path);
        int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (ftruncate(fd, TOTAL)) return 1;
        dst = mmap(NULL, TOTAL, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        chunk = (TOTAL + NTHREAD - 1) / NTHREAD;
        pthread_t th[256];
        double t0 = now();
        for (long i = 0; i < NTHREAD; i++) pthread_create(&th[i], NULL, worker, (void *)i);
        for (long i = 0; i < NTHREAD; i++) pthread_join(th[i], NULL);
        double t1 = now();
        // Second pass over the SAME, now-faulted mapping: the fault-free
        // floor, so the difference is exactly the fault tax.
        pthread_t th2[256];
        double t2 = now();
        for (long i = 0; i < NTHREAD; i++) pthread_create(&th2[i], NULL, worker, (void *)i);
        for (long i = 0; i < NTHREAD; i++) pthread_join(th2[i], NULL);
        double t3 = now();
        printf("threads=%d  cold %6.2f ms (%5.1f GB/s)   warm %6.2f ms (%5.1f GB/s)\n",
               NTHREAD, (t1 - t0) * 1e3, TOTAL / (t1 - t0) / 1e9,
               (t3 - t2) * 1e3, TOTAL / (t3 - t2) / 1e9);
        munmap(dst, TOTAL);
        close(fd);
        unlink(path);
    }
    return 0;
}
