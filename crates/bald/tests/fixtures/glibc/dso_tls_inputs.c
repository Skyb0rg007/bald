__thread int lib_tls = 9;
__thread int lib_tls_local __attribute__((visibility("hidden"))) = 10;
extern int exe_callback(int);
extern __thread int ext_tls;
int *lib_ptr = &lib_data;
static int helper(int x) { return x * 2; }
int (*lib_fp)(int) = helper;
int lib_fn(int x) { return helper(x) + lib_data + exe_callback(x); }
int lib_get_tls(void) { return lib_tls + lib_tls_local + ext_tls; }
int *lib_tls_addr(void) { return &lib_tls; }