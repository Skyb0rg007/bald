#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
int g = 3;
int *gp = &g;
int main(void) {
  int v[] = {5, 1, 4, 2, 3};
  qsort(v, 5, sizeof v[0], cmp);
  char *s = strdup("ARCH");
  printf("%s ok %d%d%d%d%d %d\n", s, v[0], v[1], v[2], v[3], v[4], *gp);
  free(s);
  return 0;
}
