#include <pthread.h>
#include <stdio.h>
#include <string.h>
extern __thread int lib_tls __attribute__((tls_model("initial-exec")));
extern __thread char lib_tls_buf[16];
extern int lib_data, lib_counter;
extern const char *lib_name;
extern int (*lib_cb)(int);
int lib_add(int, int);
int lib_calls_back(int);
int lib_tls_sum(void);
int *lib_tls_addr(void);
void lib_exit_through(int);
extern int missing_weak(void) __attribute__((weak));
__thread int main_tls = 5;
static int twice(int x) { return 2 * x; }
int (*fp)(int, int) = lib_add;
int *dp = &lib_data;
static int cleaned;
static void mark(int *p) { cleaned += *p; }
static void *thread_fn(void *arg) {
  int token __attribute__((cleanup(mark))) = 100;
  main_tls += 1;
  lib_exit_through((int)(long)arg);
  return NULL;
}
int main(void) {
  int ok = 1;
  lib_cb = twice;
  ok &= lib_add(1, 2) == 1237;
  ok &= fp(3, 4) == 1241;
  ok &= *dp == 1234 && dp == &lib_data;
  ok &= lib_calls_back(21) == 42;
  ok &= strcmp(lib_name, "LIBNAME") == 0;
  ok &= lib_tls == 40 && lib_tls_addr() == &lib_tls;
  ok &= lib_tls_sum() == 40 + 8 + 3;
  ok &= strcmp(lib_tls_buf, "tls") == 0;
  ok &= main_tls == 5;
  ok &= &missing_weak == 0;
  pthread_t t;
  void *ret;
  pthread_create(&t, NULL, thread_fn, (void *)7L);
  pthread_join(t, &ret);
  ok &= (long)ret == 8 && lib_counter == 7 && cleaned == 100;
  printf("%s %d %d %ld\n", ok ? "ok" : "FAIL", lib_counter, cleaned, (long)ret);
  return !ok;
}
