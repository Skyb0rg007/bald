/* x86-64 freestanding harness: sets up static TLS when there is no loader, calls
 * the cell's observe(), prints "V <hex>" and exits 0. */
typedef unsigned long u64;
typedef unsigned char u8;
extern u64 observe(void);

static long sys3(long n, long a, long b, long c) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
  return r;
}

static char tlsbuf[1 << 16] __attribute__((aligned(4096)));

struct phdr { unsigned int type, flags; u64 off, vaddr, paddr, filesz, memsz, align; };

static void setup_static_tls(u64 phdr, u64 phnum) {
  struct phdr *p = (struct phdr *)phdr;
  for (u64 i = 0; i < phnum; i++) {
    if (p[i].type != 7) continue;
    u64 align = p[i].align ? p[i].align : 1;
    u64 size = (p[i].memsz + align - 1) & ~(align - 1);
    u64 start = ((u64)tlsbuf + 4095) & ~4095UL;
    u8 *dst = (u8 *)start;
    u8 *src = (u8 *)p[i].vaddr;
    for (u64 j = 0; j < p[i].filesz; j++) dst[j] = src[j];
    for (u64 j = p[i].filesz; j < size; j++) dst[j] = 0;
    u64 tp = start + size;
    *(u64 *)tp = tp;
    sys3(158, 0x1002, (long)tp, 0); /* arch_prctl(ARCH_SET_FS) */
    return;
  }
}

/* Calls a TLS descriptor (rax = descriptor); returns the TP offset. */
u64 tlsdesc_call(u64 *desc);
__asm__(".globl tlsdesc_call\n.type tlsdesc_call,@function\n"
        "tlsdesc_call: mov %rdi, %rax\n call *(%rax)\n ret\n");

static u64 tp(void) { u64 t; __asm__("mov %%fs:0, %0" : "=r"(t)); return t; }

/* Emulates one APX instruction at insn (the relocated field at insn+pfx)
 * after whatever the linker rewrote it to. mode: 0 = GOT/address, 1 = TP
 * offset (result is an address), 2 = TLS descriptor lea (result address). */
u64 apx_emul(u8 *insn, long pfx, long mode) {
  u8 op = insn[pfx - 2];
  u8 modrm = insn[pfx - 1];
  int disp = *(int *)(insn + pfx);
  /* field is the last 4 bytes: next ip = field + 4 for these forms */
  u8 *next = insn + pfx + 4;
  u64 v;
  if ((modrm & 0xc7) == 0x05) {      /* rip-relative memory operand */
    if (op == 0x8d) {                /* lea */
      if (mode == 2) return tp() + tlsdesc_call((u64 *)(next + disp));
      v = (u64)(next + disp);
    } else if (op == 0x8b || op == 0x03) { /* mov / add (dest starts 0) */
      v = *(u64 *)(next + disp);
    } else {
      return 0xbad00000000 | op;
    }
  } else if ((modrm & 0xc0) == 0xc0 && (op == 0xc7 || op == 0x81)) {
    v = (u64)(long)disp;             /* mov $imm / add $imm */
  } else {
    return 0xbad10000000 | (op << 8) | modrm;
  }
  return mode == 0 ? v : tp() + v;
}

static void out(u64 v, int code) {
  char buf[24] = "V ";
  for (int i = 0; i < 16; i++) buf[2 + i] = "0123456789abcdef"[(v >> (60 - 4 * i)) & 15];
  buf[18] = '\n';
  sys3(1, 1, (long)buf, 19);
  sys3(60, code, 0, 0);
}

#ifdef STATIC_START
/* Static executables: apply IRELATIVE records, as glibc's static start does. */
struct rela { u64 off, info; long add; };
extern const struct rela __rela_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const struct rela __rela_iplt_end[] __attribute__((weak, visibility("hidden")));
static void apply_irelative(void) {
  for (const struct rela *r = __rela_iplt_start; r < __rela_iplt_end; r++)
    if ((r->info & 0xffffffff) == 37) *(u64 *)r->off = ((u64(*)(void))r->add)();
}
#endif

void cmain(u64 *sp) {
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
#endif
  out(observe(), 0);
}

__asm__(".globl _start\n.type _start,@function\n"
        "_start: xor %ebp, %ebp\n mov %rsp, %rdi\n and $-16, %rsp\n call cmain\n hlt\n");
