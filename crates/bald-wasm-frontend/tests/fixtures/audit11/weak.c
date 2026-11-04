__attribute__((weak)) extern int hook(int);
int run(int x) { return hook ? hook(x) : -1; }
void *addr(void) { return (void *)hook; }
