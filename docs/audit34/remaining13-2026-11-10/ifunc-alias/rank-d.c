
static int impl(void) { return 4; }
static void *resolve(void) { return (void *)impl; }
int g_ifunc(void) __attribute__((ifunc("resolve")));

static int himpl(void) { return 9; }
static void *hres(void) { return (void *)himpl; }
int h_ifunc(void) __attribute__((ifunc("hres")));
