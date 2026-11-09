#include <dlfcn.h>
#include <stdio.h>
__thread long ext = 37;
long bonus(void) { return 1; }
int main(int argc, char **argv) {
  if (argc != 2) return 90;
  void *handle = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
  if (!handle) { fprintf(stderr,"%s\n", dlerror()); return 91; }
  long (*read_tls)(void) = (long (*)(void))dlsym(handle,"read_tls");
  if (!read_tls) return 92;
  long initial = read_tls();
  ext = 73;
  long edited = read_tls();
  printf("%ld %ld\n",initial,edited);
  return initial != 51 || edited != 87;
}
