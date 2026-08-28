// How should a linker get an image into the output file on macOS?
//
// The Mach-O writer is a serial memcpy into an anonymous buffer followed by a
// single write(2). That looks obviously improvable — parallelise the copy, or
// build straight in a mapping of the output the way the ELF writer does — and
// round 159 tried both. Both lose. This probe is why, in a form that can be
// re-run in seconds without rebuilding the linker.
//
//   cc -O2 -o owf output-write-floor-macos.c && ./owf
//
// TEST 1 — is the copy parallelisable?
//   Copies N chunks into disjoint slots of a fresh 60 MB buffer.
//   Measured on an M4: serial 3.7 ms, parallel 6.2 ms, and
//   pre-fault 3.0 + parallel 1.6 = 4.6 ms.
//   The copy is not memcpy-bound, it is FAULT-bound. Parallel copy into
//   already-faulted memory really is ~2.3x faster, but the faults on a fresh
//   buffer serialise in the kernel, and fusing fault+copy in one serial pass
//   beats separating them. Adding threads makes it worse, not better.
//
// TEST 2 — should the image be built in a mapping of the output?
//   A: anonymous buffer + write(2)   B: MAP_SHARED mapping of the file.
//   Measured on an M4: B is 12-20% SLOWER.
//   And correctness kills B outright regardless of speed: macOS will not
//   validate a code signature on a vnode written through a writable mapping,
//   so the binary is byte-correct, `codesign`-valid and SIGKILLed on exec.
//   Renaming a temp file into place does not clear it; copying the bytes to a
//   fresh inode does. See the comment on `bald_output_io::write_file`.
//
// Numbers here are for the machine you run it on. Re-measure before changing
// the writer.
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define N 300
#define CH (200 * 1024)

static char *dst, *src;
static int nthread;

static void *worker(void *a) {
    long id = (long)a;
    for (int i = id; i < N; i += nthread)
        memcpy(dst + (size_t)i * CH, src + (size_t)i * CH, CH);
    return 0;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

static char *fresh(size_t n) {
    return mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static void spawn(int n) {
    pthread_t t[16];
    nthread = n;
    for (long i = 0; i < n; i++) pthread_create(&t[i], 0, worker, (void *)i);
    for (int i = 0; i < n; i++) pthread_join(t[i], 0);
}

int main(void) {
    size_t total = (size_t)N * CH;
    src = fresh(total);
    memset(src, 0xAB, total);

    puts("TEST 1: copy into a fresh buffer");
    for (int rep = 0; rep < 3; rep++) {
        dst = fresh(total);
        double a = now();
        nthread = 1;
        worker(0);
        double serial = now() - a;
        munmap(dst, total);

        dst = fresh(total);
        a = now();
        spawn(10);
        double par = now() - a;
        munmap(dst, total);

        dst = fresh(total);
        a = now();
        memset(dst, 0, total);
        double pf = now() - a;
        a = now();
        spawn(10);
        double warm = now() - a;
        munmap(dst, total);

        printf("  serial %6.2f | parallel %6.2f | prefault %6.2f + parallel %6.2f ms\n",
               serial, par, pf, warm);
    }

    puts("TEST 2: getting the bytes into the file");
    for (int rep = 0; rep < 3; rep++) {
        unlink("owf_a.bin");
        double a = now();
        char *buf = fresh(total);
        for (int i = 0; i < N; i++)
            memcpy(buf + (size_t)i * CH, src + (size_t)i * CH, CH);
        int f = open("owf_a.bin", O_RDWR | O_CREAT | O_TRUNC, 0755);
        ssize_t off = 0;
        while (off < (ssize_t)total) {
            ssize_t n = write(f, buf + off, total - off);
            if (n <= 0) break;
            off += n;
        }
        close(f);
        munmap(buf, total);
        double A = now() - a;

        unlink("owf_b.bin");
        a = now();
        int g = open("owf_b.bin", O_RDWR | O_CREAT | O_TRUNC, 0755);
        if (ftruncate(g, total) != 0) return 1;
        char *m = mmap(0, total, PROT_READ | PROT_WRITE, MAP_SHARED, g, 0);
        for (int i = 0; i < N; i++)
            memcpy(m + (size_t)i * CH, src + (size_t)i * CH, CH);
        msync(m, total, MS_SYNC);
        munmap(m, total);
        close(g);
        double B = now() - a;

        printf("  anon+write %7.2f | MAP_SHARED %7.2f ms  (mapping is %+.0f%%)\n",
               A, B, 100 * (B / A - 1));
    }
    unlink("owf_a.bin");
    unlink("owf_b.bin");
    return 0;
}
