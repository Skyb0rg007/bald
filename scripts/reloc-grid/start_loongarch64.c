/* loongarch64 freestanding harness: calls the cell's observe(), prints
 * "V <hex>" and exits 0. Built twice: with STATIC_START it also sets up
 * static TLS (variant 1, $tp at the block start), applies IRELATIVE records
 * and provides the __tls_get_addr that general-dynamic code a static link
 * keeps calls (module 1). */
typedef unsigned long u64;
typedef unsigned char u8;
extern u64 observe(void);

static long sys3(long n, long a, long b, long c) {
  register long a7 __asm__("$a7") = n;
  register long a0 __asm__("$a0") = a;
  register long a1 __asm__("$a1") = b;
  register long a2 __asm__("$a2") = c;
  __asm__ volatile("syscall 0" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2)
                   : "memory", "$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$t8");
  return a0;
}

#ifdef STATIC_START
static char tlsbuf[1 << 16] __attribute__((aligned(4096)));

struct phdr { unsigned int type, flags; u64 off, vaddr, paddr, filesz, memsz, align; };

static void setup_static_tls(u64 phdr, u64 phnum) {
  struct phdr *p = (struct phdr *)phdr;
  for (u64 i = 0; i < phnum; i++) {
    if (p[i].type != 7) continue;
    u8 *dst = (u8 *)(((u64)tlsbuf + 4095) & ~4095UL);
    u8 *src = (u8 *)p[i].vaddr;
    for (u64 j = 0; j < p[i].filesz; j++) dst[j] = src[j];
    for (u64 j = p[i].filesz; j < p[i].memsz; j++) dst[j] = 0;
    __asm__ volatile("move $tp, %0" : : "r"(dst));
    return;
  }
}

struct tls_index { u64 module, offset; };
void *__tls_get_addr(struct tls_index *ti) {
  u8 *tp;
  __asm__("move %0, $tp" : "=r"(tp));
  return tp + ti->offset;
}

struct rela { u64 off, info; long add; };
extern const struct rela __rela_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const struct rela __rela_iplt_end[] __attribute__((weak, visibility("hidden")));
static void apply_irelative(void) {
  for (const struct rela *r = __rela_iplt_start; r < __rela_iplt_end; r++)
    if ((r->info & 0xffffffff) == 12) *(u64 *)r->off = ((u64(*)(void))r->add)();
}
#endif

static void out(u64 v, int code) {
  char buf[24] = "V ";
  for (int i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
  buf[18] = '\n';
  sys3(64, 1, (long)buf, 19);
  sys3(94, code, 0, 0);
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
        "_start:\n move $a0, $sp\n bstrins.d $sp, $zero, 3, 0\n bl cmain\n1: b 1b\n");
