__attribute__((section(".wtab"))) long wtab[4] = {1, 2, 3, 4};
__attribute__((section(".data.rel.ro"))) long constant = 1;
long normal = 5;
long *get(void) { return wtab; }
void _start(void) { for (;;) {} }
