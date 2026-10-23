/* sparc64 (SPARC V9) freestanding harness: calls the cell's observe(),
 * prints "V <hex>" and exits 0. Built twice: with STATIC_START it also sets
 * up static TLS (variant 2: %g7 at the end of the block, pointing at
 * itself), applies IRELATIVE records and provides the __tls_get_addr that
 * general- and local-dynamic code a static link keeps calls (module 1). */
typedef unsigned long u64;
typedef unsigned char u8;
extern u64 observe(void);

static long sys3(long n, long a, long b, long c) {
  register long g1 __asm__("g1") = n;
  register long o0 __asm__("o0") = a;
  register long o1 __asm__("o1") = b;
  register long o2 __asm__("o2") = c;
  __asm__ volatile("ta 0x6d" : "+r"(o0) : "r"(g1), "r"(o1), "r"(o2) : "memory", "cc");
  return o0;
}

#ifdef STATIC_START
static char tlsbuf[1 << 16] __attribute__((aligned(4096)));
static u64 tls_block;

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
    *(u64 *)tp = tp;
    tls_block = (u64)dst;
    __asm__ volatile("mov %0, %%g7" : : "r"(tp));
    return;
  }
}

struct tls_index { u64 module, offset; };
void *__tls_get_addr(struct tls_index *ti) { return (void *)(tls_block + ti->offset); }

struct rela { u64 off, info; long add; };
extern const struct rela __rela_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const struct rela __rela_iplt_end[] __attribute__((weak, visibility("hidden")));
static void apply_irelative(void) {
  for (const struct rela *r = __rela_iplt_start; r < __rela_iplt_end; r++)
    if ((r->info & 0xff) == 249) *(u64 *)r->off = ((u64(*)(void))r->add)();
}
#endif

static void out(u64 v, int code) {
  char buf[24] = "V ";
  for (int i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
  buf[18] = '\n';
  sys3(4, 1, (long)buf, 19);
  sys3(188, code, 0, 0);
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
        "_start:\n clr %fp\n add %sp, 2175, %o0\n call cmain\n sub %sp, 64, %sp\n"
        " ta 5\n");
