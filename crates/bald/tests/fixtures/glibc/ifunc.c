#include <stdio.h>
#include <string.h>
static int impl_a(int x) { return x + 1; }
static int impl_b(int x) { return x + 2; }
int choose(void) { return 1; }
static int (*pick(void))(int) { return choose() ? impl_a : impl_b; }
int twiddle(int x) __attribute__((ifunc("resolve_twiddle")));
static void *resolve_twiddle(void) { return (void *)pick(); }
int (*fp)(int) = twiddle;
int main(void) {
    char buf[32];
    strcpy(buf, "ifunc");
    int a = twiddle(40);
    int b = fp(40);
    int (*volatile q)(int) = twiddle;
    int c = q(40);
    printf("%s %d %d %d %d\n", buf, a, b, c, fp == q);
    return (a == 41 && b == 41 && c == 41 && fp == q) ? 0 : 1;
}
