
typedef unsigned long u64;
extern char __ehdr_start[] __attribute__((visibility("hidden")));
extern u64 _DYNAMIC[] __attribute__((visibility("hidden")));
struct rela { u64 off, info; long add; };
extern int g_ifunc(void), ds(void);
void *volatile va, *volatile vb;
int (*tg)(void) = g_ifunc, (*td)(void) = ds;
__attribute__((noreturn)) static void sys_exit(long c) {
 register long a0 __asm__("a0") = c;
 register long a7 __asm__("a7") = 93;
 __asm__ volatile("syscall 0" ::"r"(a0), "r"(a7));
 __builtin_unreachable();
}
static void apply(u64 base, struct rela *r, u64 size) {
  for (u64 i = 0; i < size / sizeof *r; i++) {
    u64 type = r[i].info & 0xffffffff, *p = (u64 *)(base + r[i].off);
    if (type == 3) *p = base + r[i].add;
    else if (type == 12) *p = ((u64(*)(void))(base + r[i].add))();
    else sys_exit(3);
  }
}
void _start(void) {
  u64 base = (u64)__ehdr_start, rela = 0, relasz = 0, jmprel = 0, pltrelsz = 0;
  for (u64 *d = _DYNAMIC; *d; d += 2) {
    if (d[0] == 7) rela = d[1];
    if (d[0] == 8) relasz = d[1];
    if (d[0] == 23) jmprel = d[1];
    if (d[0] == 2) pltrelsz = d[1];
  }
  apply(base, (struct rela *)(base + rela), relasz);
  apply(base, (struct rela *)(base + jmprel), pltrelsz);
  va = (void *)g_ifunc;
  vb = (void *)ds;
  if (va == vb) sys_exit(1);
  if (tg == td) sys_exit(5);
  if ((void *)tg != va) sys_exit(6);
  sys_exit(g_ifunc() == 4 && ds() == 4 ? 0 : 2);
}
