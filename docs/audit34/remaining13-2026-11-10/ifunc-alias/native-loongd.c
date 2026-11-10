
static int impl(void) { return 4; }
static void *resolve(void) { return (void *)impl; }
int g_ifunc(void) __attribute__((ifunc("resolve")));

int ds(void) __attribute__((alias("g_ifunc")));
