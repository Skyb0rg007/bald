// What does the KERNEL cost to open and read N input files on macOS?
//
// Mirrors bald_input::mmap_input for a SMALL file (open, one pread into a
// staging buffer, close; only files above the 4 KB PROBE reach mmap). A floor
// measured with a different access pattern is not a floor.
//
// RUN IT FROM THE DIRECTORY THE PATHS ARE RELATIVE TO. Failed opens are
// skipped, so a wrong directory reports a meaningless sub-millisecond
// "floor". Check the printed file count.
//
//   cc -O2 -o floor input-open-read-floor-macos.c
//   cd <corpus dir> && ./floor 10 *.o
//
// On an M4: 11.7-12.0 ms for 2001 objects at 8-10 threads, against bald's
// 12.26 ms of per-file overhead on the same corpus.
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static char **paths;
static int npath, nthread, nopened;
static volatile unsigned long sink;

static void *worker(void *arg) {
    long id = (long)arg;
    unsigned long s = 0;
    int opened = 0;
    // 256 KB covers every object in the bench corpora; a short read is fine.
    static __thread char buf[262145];
    for (int i = id; i < npath; i += nthread) {
        int fd = open(paths[i], O_RDONLY);
        if (fd < 0) continue;
        opened++;
        ssize_t n = pread(fd, buf, sizeof buf, 0);
        // Touch a byte per page so the read is not optimised away and the
        // page-fault cost is included, as it is for a real parse.
        for (ssize_t k = 0; k < n; k += 4096) s += buf[k];
        close(fd);
    }
    __sync_fetch_and_add(&nopened, opened);
    sink += s;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <threads> <file>...\n", argv[0]);
        return 2;
    }
    nthread = atoi(argv[1]);
    if (nthread < 1) nthread = 1;
    if (nthread > 64) nthread = 64;
    paths = &argv[2];
    npath = argc - 2;

    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    pthread_t t[64];
    for (long i = 0; i < nthread; i++) pthread_create(&t[i], 0, worker, (void *)i);
    for (int i = 0; i < nthread; i++) pthread_join(t[i], 0);
    clock_gettime(CLOCK_MONOTONIC, &b);

    double ms = (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6;
    // Report opened vs listed: they must match, or the number is fiction.
    fprintf(stderr, "%d/%d files opened, %d threads: %.2f ms\n",
            nopened, npath, nthread, ms);
    return nopened == npath ? 0 : 1;
}
