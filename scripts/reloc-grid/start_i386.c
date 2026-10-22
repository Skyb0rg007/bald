/* i386 freestanding harness: calls the cell's observe(), prints "V <hex>"
 * and exits 0. Built twice: with STATIC_START it also sets up static TLS
 * (variant 2: the block ends at TP, whose first word points to itself; %gs
 * through set_thread_area) and applies IRELATIVE records, as glibc's static
 * start does. */
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;
extern u32 observe(void);

static long sys3(long n, long a, long b, long c) {
  long r;
  __asm__ volatile("push %%ebx\n mov %2, %%ebx\n int $0x80\n pop %%ebx"
                   : "=a"(r) : "a"(n), "r"(a), "c"(b), "d"(c) : "memory");
  return r;
}

#ifdef STATIC_START
static char tlsbuf[1 << 16] __attribute__((aligned(4096)));

struct phdr { u32 type, off, vaddr, paddr, filesz, memsz, flags, align; };
struct user_desc { u32 entry, base, limit, flags; };

static void setup_static_tls(u32 phdr, u32 phnum) {
  struct phdr *p = (struct phdr *)phdr;
  for (u32 i = 0; i < phnum; i++) {
    if (p[i].type != 7) continue;
    u32 align = p[i].align ? p[i].align : 1;
    u32 size = (p[i].memsz + align - 1) & ~(align - 1);
    u32 start = ((u32)tlsbuf + 4095) & ~4095U;
    u8 *dst = (u8 *)start;
    u8 *src = (u8 *)p[i].vaddr;
    for (u32 j = 0; j < p[i].filesz; j++) dst[j] = src[j];
    for (u32 j = p[i].filesz; j < size; j++) dst[j] = 0;
    u32 tp = start + size;
    *(u32 *)tp = tp;
    struct user_desc d = {0xffffffffU, tp, 0xfffff, 0x51}; /* seg_32bit, pages, useable */
    sys3(243, (long)&d, 0, 0); /* set_thread_area */
    u32 sel = d.entry * 8 + 3;
    __asm__ volatile("mov %0, %%gs" : : "r"(sel));
    return;
  }
}

struct rel { u32 off, info; };
extern const struct rel __rel_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const struct rel __rel_iplt_end[] __attribute__((weak, visibility("hidden")));
static void apply_irelative(void) {
  for (const struct rel *r = __rel_iplt_start; r < __rel_iplt_end; r++)
    if ((r->info & 0xff) == 42) *(u32 *)r->off = ((u32(*)(void)) * (u32 *)r->off)();
}
#endif

static void out(u32 v, int code) {
  char buf[24] = "V ";
  u64 w = v;
  for (int i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(w >> (60 - 4 * i)) & 15];
  buf[18] = '\n';
  sys3(4, 1, (long)buf, 19);
  sys3(252, code, 0, 0);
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

__asm__(".globl _start\n.type _start,@function\n"
        "_start: xor %ebp, %ebp\n mov %esp, %eax\n and $-16, %esp\n sub $12, %esp\n"
        " push %eax\n call cmain\n hlt\n");
