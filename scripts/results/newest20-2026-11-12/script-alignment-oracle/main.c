#include <stdio.h>
extern const char __tbl_start[], __tbl_end[];
const char msg[] = "ro";
int main(void) { printf("%s %d\n", msg, (int)(__tbl_end - __tbl_start)); return 0; }
