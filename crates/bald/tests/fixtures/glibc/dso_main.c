#include <stdio.h>
extern __thread int lib_tls;
__thread int exe_tls = 9;
extern int lib_data;
int exe_var = 77;
int lib_add(int), lib_call(int (*)(int), int), read_exe(void), picked(void);
static int twice(int x) { return 2 * x; }
static int one(void) { return 1; }
static void *pick_one(void) { return (void *)one; }
int local_ifunc(void) __attribute__((ifunc("pick_one")));
int main(void) {
    printf("%d %d %d %d %d %d %d %d\n", lib_add(1), lib_call(twice, 21), read_exe(),
           lib_tls, lib_data, picked(), local_ifunc(), exe_tls);
    lib_data = 6;
    printf("%d %d\n", lib_data, lib_add(0));
    return 0;
}
