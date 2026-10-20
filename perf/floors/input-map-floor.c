// How much of `expand` is the kernel? Opens + mmaps + touches every page of
// every file listed on stdin, with N threads.
//
// RUN IT FROM THE DIRECTORY THE PATHS ARE RELATIVE TO. A workload's response
// file may hold paths relative to its working directory (the historical
// W6/W8 ones were relative to mold's build directory); run this from
// anywhere else and every open fails, the loop measures an empty list, and
// it reports a beautiful sub-millisecond "floor" that is nothing at all.
// Round 100 published such a number before catching it. Sanity-check the
// implied bandwidth against the machine before believing any result.
//
// MAPTEST_UNMAP=1 adds a munmap per file — which bald does NOT do, since it
// keeps every input mapped for the life of the link. That unmap was most of
// the cost in the first version of this benchmark and pointed at the wrong
// conclusion, so it is opt-in and off by default.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char **paths;
static int npath, nthread;
static volatile long sink;

static void *worker(void *arg) {
    long id = (long)arg;
    for (int i = id; i < npath; i += nthread) {
        int fd = open(paths[i], O_RDONLY);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size > 0) {
            int extra = getenv("MAPTEST_POPULATE") ? MAP_POPULATE : 0;
            void *p = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE | extra, fd, 0);
            if (p != MAP_FAILED) {
                // Touch every page: parsing plus the copy phase ends up
                // reading most of an input object.
                for (long o = 0; o < st.st_size; o += 4096) sink += ((char *)p)[o];
                // No munmap: bald keeps every input mapped for the whole
                // link, and unmapping here would price in work it never does.
                if (getenv("MAPTEST_UNMAP")) munmap(p, st.st_size);
            }
        }
        close(fd);
    }
    return NULL;
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    nthread = argc > 1 ? atoi(argv[1]) : 16;
    paths = malloc(sizeof(char *) * 100000);
    char buf[4096];
    while (fgets(buf, sizeof buf, stdin)) {
        buf[strcspn(buf, "\n")] = 0;
        if (buf[0]) paths[npath++] = strdup(buf);
    }
    for (int rep = 0; rep < 5; rep++) {
        pthread_t th[256];
        double t0 = now();
        for (long i = 0; i < nthread; i++) pthread_create(&th[i], NULL, worker, (void *)i);
        for (long i = 0; i < nthread; i++) pthread_join(th[i], NULL);
        double t1 = now();
        if (rep == 4)
            printf("threads=%2d  %d files  %6.2f ms  (%4.1f us/file)\n", nthread, npath,
                   (t1 - t0) * 1e3, (t1 - t0) * 1e6 / npath);
    }
    return 0;
}
