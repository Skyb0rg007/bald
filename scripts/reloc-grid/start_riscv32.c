/* riscv32 (ilp32d) freestanding harness, start_riscv64.c at 32 bits (the
 * value prints zero-extended). The riscv64 one: */
/* riscv64 freestanding harness: calls the cell's observe(), prints "V <hex>"
 * and exits 0. _start sets gp from __global_pointer$ (linkers relax to it).
 * Built twice: with STATIC_START it also sets up static TLS (variant 1, TP at
 * the block start), applies IRELATIVE records and provides the
 * __tls_get_addr that RISC-V general-dynamic code keeps calling in a static
 * link (module 1, offsets biased by 0x800). */
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;
extern u32 observe(void);

static long sys3(long n, long a, long b, long c) {
  register long a7 __asm__("a7") = n;
  register long a0 __asm__("a0") = a;
  register long a1 __asm__("a1") = b;
  register long a2 __asm__("a2") = c;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
  return a0;
}

#ifdef STATIC_START
static char tlsbuf[1 << 16] __attribute__((aligned(4096)));

struct phdr { u32 type, off, vaddr, paddr, filesz, memsz, flags, align; };

static void setup_static_tls(u32 phdr, u32 phnum) {
  struct phdr *p = (struct phdr *)phdr;
  for (u32 i = 0; i < phnum; i++) {
    if (p[i].type != 7) continue;
    u8 *dst = (u8 *)(((u32)tlsbuf + 4095) & ~4095U);
    u8 *src = (u8 *)p[i].vaddr;
    for (u32 j = 0; j < p[i].filesz; j++) dst[j] = src[j];
    for (u32 j = p[i].filesz; j < p[i].memsz; j++) dst[j] = 0;
    __asm__ volatile("mv tp, %0" : : "r"(dst));
    return;
  }
}

struct tls_index { u32 module, offset; };
void *__tls_get_addr(struct tls_index *ti) {
  u8 *tp;
  __asm__("mv %0, tp" : "=r"(tp));
  return tp + ti->offset + 0x800;
}

struct rela { u32 off, info; long add; };
extern const struct rela __rela_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const struct rela __rela_iplt_end[] __attribute__((weak, visibility("hidden")));
static void apply_irelative(void) {
  for (const struct rela *r = __rela_iplt_start; r < __rela_iplt_end; r++)
    if ((r->info & 0xff) == 58) *(u32 *)r->off = ((u32(*)(void))r->add)();
}
#endif

static void out(u32 v32, int code) {
  u64 v = v32;
  char buf[24] = "V ";
  for (int i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
  buf[18] = '\n';
  sys3(64, 1, (long)buf, 19);
  sys3(93, code, 0, 0);
}

void cmain(u32 *sp) {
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

__asm__(".globl _start\n.type _start,@function\n"
        "_start:\n.option push\n.option norelax\n lla gp, __global_pointer$\n.option pop\n"
        " mv a0, sp\n call cmain\n1: j 1b\n");
