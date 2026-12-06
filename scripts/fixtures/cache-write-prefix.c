/* Linux/x86-64 test interposer for test-relink-crash-prefixes.py. The tested
 * small, single-writer transactions update the selected cache with pwrite64. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static struct stat cache;
static long long step;
static size_t prefix;
static long long cut;

__attribute__((constructor))
static void select_cache(void) {
    if (stat(getenv("CRASH_TEST_CACHE"), &cache) != 0)
        _exit(2);
    prefix = strtoull(getenv("CRASH_TEST_PREFIX"), NULL, 10);
    cut = atoll(getenv("CRASH_TEST_WRITE")); /* -1 traces an uninterrupted commit */
}

static int is_cache(int fd) {
    struct stat st;
    return fd >= 0 && fstat(fd, &st) == 0 && st.st_dev == cache.st_dev && st.st_ino == cache.st_ino;
}

/* A writable shared mapping would bypass the write counter. Fail the
 * control run if a future linker starts using one for these fixtures. */
void *mmap64(void *addr, size_t len, int prot, int flags, int fd, off64_t offset) {
    if ((prot & PROT_WRITE) && (flags & MAP_SHARED) && is_cache(fd)) {
        dprintf(STDERR_FILENO, "crash test encountered a writable cache mapping\n");
        _exit(2);
    }
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, offset);
}

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset) {
    return mmap64(addr, len, prot, flags, fd, offset);
}

ssize_t pwrite64(int fd, const void *buf, size_t len, off64_t offset) {
    if (!is_cache(fd))
        return syscall(SYS_pwrite64, fd, buf, len, offset);

    dprintf(STDERR_FILENO, "cache-write %lld %zu\n", (long long)offset, len);
    if (step++ == cut) {
        if (prefix > len)
            _exit(2);
        if (prefix && syscall(SYS_pwrite64, fd, buf, prefix, offset) != (ssize_t)prefix)
            _exit(2);
        _exit(86); /* No destructors, rollback, teardown or later writes. */
    }
    ssize_t n = syscall(SYS_pwrite64, fd, buf, len, offset);
    if (n != (ssize_t)len)
        _exit(2);
    return n;
}
