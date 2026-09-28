#include <stdio.h>
#include <stdlib.h>
static __thread int counter = 40;
int main(int argc, char **argv) {
    char *p = malloc(16);
    counter += argc;
    printf("ARCH ok %d %d\n", counter, p != NULL);
    return 0;
}
