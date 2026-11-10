#include <stdio.h>
__attribute__((section(".ins.text"), noinline)) int ins_fn(int x) { return x * 6; }
__attribute__((section(".ins.ro"))) const int ins_tab[4] = {1, 2, 3, 4};
int main(void) { printf("%d %d\n", ins_fn(7), ins_tab[3]); return 0; }
