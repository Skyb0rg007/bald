/* 32-bit ARM (EABI, hard float) freestanding harness: calls the cell's
 * observe(), prints "V <hex>" and exits 0. Built twice: with STATIC_START it
 * also sets up static TLS (variant 1: TP, an 8-byte TCB rounded up to the
 * TLS alignment, then the block; TP through the set_tls syscall), applies
 * IRELATIVE records and provides the __tls_get_addr that ARM general- and
 * local-dynamic code keeps calling in a static link (module 1). */
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;
extern u32 observe(void);

static long sys3(long n, long a, long b, long c) {
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a;
  register long r1 __asm__("r1") = b;
  register long r2 __asm__("r2") = c;
  __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory");
  return r0;
}

#ifdef STATIC_START
static char tlsbuf[1 << 16] __attribute__((aligned(4096)));
static u32 tls_block;

struct phdr { u32 type, off, vaddr, paddr, filesz, memsz, flags, align; };

static void setup_static_tls(u32 phdr, u32 phnum) {
  struct phdr *p = (struct phdr *)phdr;
  for (u32 i = 0; i < phnum; i++) {
    if (p[i].type != 7) continue;
    u32 align = p[i].align ? p[i].align : 1;
    u32 tcb = (8 + align - 1) & ~(align - 1);
    u32 tp = ((u32)tlsbuf + 4095) & ~4095U;
    u8 *dst = (u8 *)(tp + tcb);
    u8 *src = (u8 *)p[i].vaddr;
    for (u32 j = 0; j < p[i].filesz; j++) dst[j] = src[j];
    for (u32 j = p[i].filesz; j < p[i].memsz; j++) dst[j] = 0;
    tls_block = tp + tcb;
    sys3(0xf0005, (long)tp, 0, 0); /* __ARM_NR_set_tls */
    return;
  }
}

struct tls_index { u32 module, offset; };
void *__tls_get_addr(struct tls_index *ti) { return (void *)(tls_block + ti->offset); }

struct rel { u32 off, info; };
extern const struct rel __rel_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const struct rel __rel_iplt_end[] __attribute__((weak, visibility("hidden")));
static void apply_irelative(void) {
  for (const struct rel *r = __rel_iplt_start; r < __rel_iplt_end; r++)
    if ((r->info & 0xff) == 160) *(u32 *)r->off = ((u32(*)(void)) * (u32 *)r->off)();
}
#endif

static void out(u32 v, int code) {
  char buf[24] = "V ";
  u64 w = v;
  for (int i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(w >> (60 - 4 * i)) & 15];
  buf[18] = '\n';
  sys3(4, 1, (long)buf, 19);
  sys3(248, code, 0, 0); /* exit_group */
}

__attribute__((visibility("hidden"), used)) void cmain(u32 *sp) {
  long argc = (long)sp[0];
  u32 *p = sp + 1 + argc + 1;
  while (*p) p++;
  p++;
  u32 phdr = 0, phnum = 0, base = 0;
  for (; p[0]; p += 2) {
    if (p[0] == 3) phdr = p[1];
    if (p[0] == 5) phnum = p[1];
    if (p[0] == 7) base = p[1];
  }
#ifdef STATIC_START
  if (!base) {
    setup_static_tls(phdr, phnum);
    apply_irelative();
  }
#else
  (void)phdr, (void)phnum, (void)base;
#endif
  out(observe(), 0);
}

__asm__(".globl _start\n.type _start,%function\n.arm\n"
        "_start: mov fp, #0\n mov lr, #0\n mov r0, sp\n bic sp, sp, #7\n bl cmain\n b .\n");
