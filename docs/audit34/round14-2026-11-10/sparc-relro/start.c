extern long other(void);
extern volatile long wtab[4];
__attribute__((section(".data.rel.ro"))) long constant = 7;
void _start(void) {
  long first = other();
  wtab[0] = 13;
  long result = first + wtab[0];
  __asm__ volatile("mov %0, %%o0\nmov 1, %%g1\nta 0x6d" :: "r"(result) : "o0", "g1");
  __builtin_unreachable();
}
