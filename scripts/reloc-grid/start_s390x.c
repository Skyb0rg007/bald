/* s390x freestanding harness: calls the cell's observe(), prints "V <hex>"
 * and exits 0. Built twice: with STATIC_START it also sets up static TLS
 * (variant 2: the thread pointer, in access registers a0:a1, at the end of
 * the block), applies IRELATIVE records and provides the
 * __tls_get_offset that general- and local-dynamic code a static link keeps
 * calls (module 1). */
typedef unsigned long u64;
typedef unsigned char u8;
extern u64 observe(void);

static long sys3(long n, long a, long b, long c) {
  register long r1 __asm__("r1") = n;
  register long r2 __asm__("r2") = a;
  register long r3 __asm__("r3") = b;
  register long r4 __asm__("r4") = c;
  __asm__ volatile("svc 0" : "+r"(r2) : "r"(r1), "r"(r3), "r"(r4) : "memory");
  return r2;
}

#ifdef STATIC_START
static char tlsbuf[1 << 16] __attribute__((aligned(4096)));
static u64 tls_block, tls_tp;

struct phdr { unsigned int type, flags; u64 off, vaddr, paddr, filesz, memsz, align; };

static void setup_static_tls(u64 phdr, u64 phnum) {
  struct phdr *p = (struct phdr *)phdr;
  for (u64 i = 0; i < phnum; i++) {
    if (p[i].type != 7) continue;
    u64 align = p[i].align ? p[i].align : 1;
    u64 size = (p[i].memsz + align - 1) & ~(align - 1);
    u64 tp = (((u64)tlsbuf + 4095) & ~4095UL) + 0x8000;
    u8 *dst = (u8 *)(tp - size);
    u8 *src = (u8 *)p[i].vaddr;
    for (u64 j = 0; j < p[i].filesz; j++) dst[j] = src[j];
    for (u64 j = p[i].filesz; j < p[i].memsz; j++) dst[j] = 0;
    *(u64 *)tp = tp; /* the TCB's self pointer */
    tls_block = (u64)dst;
    tls_tp = tp;
    __asm__ volatile("sar %%a1, %0\n srlg %0, %0, 32\n sar %%a0, %0" : "+r"(tp));
    return;
  }
}

/* r2: the GOT offset of a tls_index, r12: the GOT. Returns the variable's
 * offset from the thread pointer. */
__attribute__((used)) u64 tls_get_offset_c(u64 *ti) { return tls_block + ti[1] - tls_tp; }
__asm__(".globl __tls_get_offset\n.type __tls_get_offset,@function\n"
        "__tls_get_offset:\n la %r2, 0(%r2,%r12)\n jg tls_get_offset_c\n");

struct rela { u64 off, info; long add; };
extern const struct rela __rela_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const struct rela __rela_iplt_end[] __attribute__((weak, visibility("hidden")));
static void apply_irelative(void) {
  for (const struct rela *r = __rela_iplt_start; r < __rela_iplt_end; r++)
    if ((r->info & 0xffffffff) == 61) *(u64 *)r->off = ((u64(*)(void))r->add)();
}
#endif

static void out(u64 v, int code) {
  char buf[24] = "V ";
  for (int i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
  buf[18] = '\n';
  sys3(4, 1, (long)buf, 19);
  sys3(248, code, 0, 0);
}

__attribute__((visibility("hidden"), used)) void cmain(u64 *sp) {
  long argc = (long)sp[0];
  u64 *p = sp + 1 + argc + 1;
  while (*p) p++;
  p++;
  u64 phdr = 0, phnum = 0, base = 0;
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

__asm__(".globl _start\n.type _start,@function\n"
        "_start:\n lgr %r2, %r15\n nill %r15, 0xfff8\n aghi %r15, -160\n"
        " xc 0(8,%r15), 0(%r15)\n brasl %r14, cmain\n j .\n");
