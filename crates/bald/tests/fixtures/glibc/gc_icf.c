#include <stdio.h>
__attribute__((noinline)) int used(int x) { return x * 3; }
__attribute__((noinline)) int unused(int x) { return x * 5; }
__attribute__((noinline)) int twin1(int x) { return x * 7 + 11; }
__attribute__((noinline)) int twin2(int x) { return x * 7 + 11; }
int (*volatile pick)(int) = twin2;
int main(void) { printf("%d %d\n", used(2), twin1(1) + pick(2)); return 0; }
