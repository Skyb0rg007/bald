
static int g_impl(void) { return 42; }
static void *g_res(void) { return (void *)g_impl; }
int g(void) __attribute__((ifunc("g_res")));
extern int ds(void);
int (*dsp)(void) = ds;
