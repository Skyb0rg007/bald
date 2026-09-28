#include <pthread.h>
#include <string.h>
__thread int lib_tls = 40;
static __thread int lib_local_tls = 7;
__thread char lib_tls_buf[16] = "tls";
int lib_data = 1234;
int lib_counter;
const char *lib_name = "LIBNAME";
int (*lib_cb)(int);
int lib_add(int a, int b) { return a + b + lib_data; }
int lib_calls_back(int x) { return lib_cb ? lib_cb(x) : -1; }
int lib_tls_sum(void) {
  lib_local_tls++;
  return lib_tls + lib_local_tls + (int)strlen(lib_tls_buf);
}
int *lib_tls_addr(void) { return &lib_tls; }
static void unlock(int *p) { lib_counter += *p; }
void lib_exit_through(int v) {
  int token __attribute__((cleanup(unlock))) = v;
  pthread_exit((void *)(long)(v + 1));
}
