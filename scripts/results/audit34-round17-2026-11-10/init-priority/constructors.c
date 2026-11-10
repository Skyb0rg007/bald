#include <stdio.h>
__attribute__((constructor(300))) static void c300(void) { putchar('c'); }
__attribute__((constructor(101))) static void c101(void) { putchar('a'); }
__attribute__((constructor(200))) static void c200(void) { putchar('b'); }
__attribute__((constructor)) static void cdef(void) { putchar('d'); }
__attribute__((destructor(200))) static void d200(void) { putchar('B'); }
__attribute__((destructor(300))) static void d300(void) { putchar('C'); }
__attribute__((destructor(101))) static void d101(void) { putchar('A'); putchar('\n'); }
int main(void) { putchar('|'); return 0; }
