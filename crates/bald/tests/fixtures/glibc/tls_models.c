#include <stdio.h>
__thread int a = 1;
__thread int b[4] = {2, 3, 4, 5};
static __thread int c = 6;
__thread int z;
int *addr_a(void) { return &a; }
int sum(void) { return a + b[3] + c + z; }
int main(void) {
  z = 10;
  c++;
  printf("tls %d %d\n", sum(), *addr_a());
  return 0;
}
