__thread int lib_tls = 100;
static __thread int lib_local = 7;
int lib_data = 5;
int (*saved)(int);
int lib_add(int x) { return x + lib_data + lib_tls + lib_local; }
int lib_call(int (*f)(int), int x) { saved = f; return saved(x); }
extern int exe_var;
int read_exe(void) { return exe_var; }
static int impl1(void) { return 11; }
static int impl2(void) { return 22; }
static void *resolve(void) { return lib_data == 5 ? (void *)impl1 : (void *)impl2; }
int picked(void) __attribute__((ifunc("resolve")));
