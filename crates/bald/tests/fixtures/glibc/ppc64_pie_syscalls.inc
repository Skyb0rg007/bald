typedef unsigned long u64;
typedef struct { long tag; u64 val; } Dyn;
typedef struct { u64 offset, info; long addend; } Rela;

extern const Dyn _DYNAMIC[] __attribute__((visibility("hidden")));
extern const char __ehdr_start[] __attribute__((visibility("hidden")));

static long sys_write(long fd, const void *buf, u64 len) {
    register long r0 __asm__("r0") = 4;
    register long r3 __asm__("r3") = fd;
    register long r4 __asm__("r4") = (long)buf;
    register long r5 __asm__("r5") = (long)len;
    __asm__ volatile("sc" : "+r"(r0), "+r"(r3), "+r"(r4), "+r"(r5) : : "memory", "cr0", "r6",
                     "r7", "r8", "r9", "r10", "r11", "r12");
    return r3;
}

static void sys_exit(long code) {
    register long r0 __asm__("r0") = 1;
    register long r3 __asm__("r3") = code;
    __asm__ volatile("sc" : : "r"(r0), "r"(r3));
    __builtin_unreachable();
}